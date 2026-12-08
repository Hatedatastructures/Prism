/** @file ReplayIo.cpp @brief 有界候选捕获、重放、提交与关闭权限实现。 */
#include <Prism/Network/Transport/Detail/IoLease.hpp>
#include <Prism/Network/Transport/Detail/PrefixRelayStream.hpp>
#include <Prism/Network/Transport/Detail/Tls/Direct.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/ReplayIo.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstring>
#include <expected>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Transport
{
    /** @brief 为回放层管理可撤销的中继预约。 */
    class ReplayIo::RelayLease final : public Detail::IoLease<IoTransport::IoSequence>
    {
    public:
        using Base = Detail::IoLease<IoTransport::IoSequence>;
        using Base::Base;
    };

    auto ReplayIo::Create(const SharedIoTransport& Inner, ReplayOptions Options)
        -> std::expected<std::shared_ptr<ReplayIo>, Fault::Failure>
    {
        if (!Inner || !Options.Bytes || Options.MaxBytes == 0)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Options.MaxBytes > Options.Bytes->BlockSize())
            return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg});
        return std::shared_ptr<ReplayIo>(new ReplayIo(Inner, std::move(Options)));
    }

    auto ReplayIo::Rewind() noexcept
        -> ControlResult
    {
        if (!CanRewind())
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        Offset_ = 0;
        return {};
    }

    auto ReplayIo::Commit() noexcept
        -> void
    {
        Committed_ = true;
        if (Offset_ == Cache_.Size())
        {
            Cache_.Release();
            Offset_ = 0;
        }
    }

    auto ReplayIo::Release()
        -> SharedIoTransport
    {
        if (!Committed_ || RelayBorrowed_ || DirectWriteBorrowed_ || Offset_ != Cache_.Size())
            return {};
        return std::move(Inner_);
    }

    /**
     * @brief 先交付尚未消费的前缀，再驱动下层字节流。
     * @details Close 撤销预约，在途操作退出后归还。
     */
    class ReplayIo::RelayByteStream final
        : public Detail::PrefixRelayByteStream<ReplayIo, ReplayIo::RelayLease, ReplayIo::RelayByteStream>
    {
    public:
        using Base = Detail::PrefixRelayByteStream<ReplayIo, ReplayIo::RelayLease, ReplayIo::RelayByteStream>;
        using Base::Base;

        static auto OnDestroy(ReplayIo& Owner) noexcept
            -> void
        {
            Owner.RelayLease_.reset();
            Owner.DirectWriteBorrowed_ = false;
            Owner.RelayBorrowed_ = false;
        }

        [[nodiscard]] static auto TryReadPrefix(ReplayIo& Owner, std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>
        {
            if (Owner.Offset_ < Owner.Cache_.Size())
            {
                const auto Count = (std::min)(Buffer.size(), Owner.Cache_.Size() - Owner.Offset_);
                std::memcpy(Buffer.data(), Owner.Cache_.Bytes().data() + Owner.Offset_, Count);
                Owner.Offset_ += Count;
                if (Owner.Committed_ && Owner.Offset_ == Owner.Cache_.Size())
                {
                    Owner.Cache_.Release();
                    Owner.Offset_ = 0;
                }
                return Prism::IoResult{Count, {}};
            }
            if (Owner.StoredFailure_.Failed())
                return Prism::IoResult{0, Owner.StoredFailure_};
            return std::nullopt;
        }

        [[nodiscard]] static auto PrepareWrite(ReplayIo& Owner) noexcept
            -> bool
        {
            if (!Owner.Committed_)
                return false;
            Owner.Wrote_ = true;
            return true;
        }

        [[nodiscard]] static auto CanShutdownWrite(const ReplayIo& Owner) noexcept
            -> bool
        {
            return Owner.OwnsClose();
        }

        static auto SetWriteOnly(ReplayIo& Owner) noexcept
            -> void
        {
            Owner.DirectWriteBorrowed_ = true;
            Owner.RelayBorrowed_ = false;
        }

        [[nodiscard]] static auto CanUpgradeToDuplex(const ReplayIo& Owner) noexcept
            -> bool
        {
            return Owner.Committed_ && Owner.DirectWriteBorrowed_ && !Owner.RelayBorrowed_ &&
                Owner.IoIdle() && Owner.Offset_ == Owner.Cache_.Size() && !Owner.StoredFailure_.Failed();
        }

        static auto SetDuplex(ReplayIo& Owner) noexcept
            -> void
        {
            Owner.DirectWriteBorrowed_ = false;
            Owner.RelayBorrowed_ = true;
        }

        [[nodiscard]] static auto AcquireSequence(ReplayIo& Owner)
            -> std::expected<IoTransport::IoSequence, Fault::Failure>
        {
            return Owner.AcquireIoSequence();
        }
    };

    auto ReplayIo::AcquireRelayStream()
        -> std::unique_ptr<ByteStream>
    {
        try
        {
            if (!Committed_ || RelayBorrowed_ || DirectWriteBorrowed_ || !Inner_ ||
                !Detail::IsPrefixStreamWorker(Executor()) || !IoIdle())
                return {};
            auto Owner = std::static_pointer_cast<ReplayIo>(weak_from_this().lock());
            if (!Owner)
                return {};
            auto Sequence = AcquireIoSequence();
            if (!Sequence)
                return {};
            auto InnerStream = Inner_->AcquireRelayStream();
            if (!InnerStream || InnerStream->Executor() != Executor())
                return {};
            auto Lease = std::make_shared<RelayLease>(std::move(*Sequence));
            auto Stream = std::make_unique<RelayByteStream>(std::move(Owner), Lease, std::move(InnerStream));
            RelayLease_ = Lease;
            RelayBorrowed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }

    /** @brief 读取完成时尝试捕获数据并交付结果。
     * @note 载体和借用缓冲须保持有效至本回调完成。 */
    class ReplayIo::CaptureCompletion final : public Detail::AssociatedCompletion<Completion>
    {
    public:
        /** @brief 回放载体使用的关联执行器类型。 */
        using executor_type = ExecutorType;

        /**
         * @brief 保存回放载体、读取缓冲和完成回调。
         * @param Owner 借用的回放载体，须保持有效至本回调完成。
         * @param Buffer 借用的读取缓冲，须保持有效至本回调完成。
         * @param Handler 接收读取结果的完成回调。
         */
        CaptureCompletion(ReplayIo* Owner, std::span<std::byte> Buffer, Completion Handler)
            : AssociatedCompletion(std::move(Handler)), Owner_(Owner), Buffer_(Buffer)
        {
        }

        /**
         * @brief 获取回放载体的执行器。
         * @return 载体使用的执行器。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Owner_->Executor();
        }

        /**
         * @brief 保存已读字节及终态，再投递读取结果。
         * @param Result 下层读取的字节数和失败原因；超出缓冲时改为参数错误。
         */
        auto operator()(IoResult Result)
            -> void
        {
            if (Result.Bytes > Buffer_.size())
                Result = {0, {Fault::Code::InvalidArgument}};
            if (Result.Bytes != 0)
            {
                const auto Size = Owner_->Cache_.Size();
                const auto Resized = Owner_->Cache_.Resize(Size + Result.Bytes);
                if (!Resized)
                {
                    Result.Failure = Resized.error();
                    Prism::IoTransport::PostResult(Owner_->Executor(), std::move(Handler_), Result);
                    return;
                }
                std::memcpy(Owner_->Cache_.WritableBytes().data() + Size, Buffer_.data(), Result.Bytes);
                Owner_->Offset_ += Result.Bytes;
            }
            if (Result.Failure.Failed() && Result.Failure.Code != Fault::Code::Canceled)
                Owner_->StoredFailure_ = Result.Failure;
            Prism::IoTransport::PostResult(Owner_->Executor(), std::move(Handler_), Result);
        }

    private:
        /** @brief 执行回调期间借用的回放载体。 */
        ReplayIo* Owner_;
        /** @brief 执行回调期间借用的接收缓冲。 */
        std::span<std::byte> Buffer_;
    };

    auto ReplayIo::CloseUnderlying()
        -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Self = std::static_pointer_cast<ReplayIo>(shared_from_this());
        if (Self->ClosingUnderlying_.exchange(true, std::memory_order_acq_rel))
            co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});

        /** @brief 在作用域退出时清除升级活动标志。 */
        struct EscalationGuard final
        {
            /** @brief 关闭下层操作的并发占用标志。 */
            std::atomic_bool& Active;

            /** @brief 关闭操作退出时清除占用标志。 */
            ~EscalationGuard()
            {
                Active.store(false, std::memory_order_release);
            }
        } Guard{Self->ClosingUnderlying_};

        co_await Net::dispatch(Self->Executor(), Net::use_awaitable);

        const auto ExistingClose = co_await Self->CloseReceipt()->AwaitCloseDispatch();
        if (!ExistingClose)
            co_return std::unexpected(ExistingClose.error());

        if (!Self->UnderlyingCloseDelivered_ && Self->Inner_)
        {
            const auto Closed = Self->Inner_->Close();
            if (!Closed)
                co_return Closed;
            const auto ChildClose = co_await Self->Inner_->CloseReceipt()->AwaitCloseDispatch();
            if (!ChildClose)
                co_return std::unexpected(ChildClose.error());
            Self->Activity_.RequireChildDrain();
            Self->UnderlyingCloseDelivered_ = true;
        }
        Self->Mode_ = ReplayMode::Owned;
        const auto Closed = Self->IoTransport::Close();
        if (!Closed)
            co_return Closed;
        const auto CloseDispatch = co_await Self->CloseReceipt()->AwaitCloseDispatch();
        if (!CloseDispatch)
            co_return std::unexpected(CloseDispatch.error());
        co_return Closed;
    }

    auto ReplayIo::OwnsClose() const noexcept
        -> bool
    {
        return Committed_ || Mode_ == ReplayMode::Owned;
    }

    auto ReplayIo::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Inner_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        if (Buffer.empty())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
            return;
        }
        if (Offset_ < Cache_.Size())
        {
            const auto Count = (std::min)(Buffer.size(), Cache_.Size() - Offset_);
            std::memcpy(Buffer.data(), Cache_.Bytes().data() + Offset_, Count);
            Offset_ += Count;
            if (Committed_ && Offset_ == Cache_.Size())
            {
                Cache_.Release();
                Offset_ = 0;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Count, {}});
            return;
        }
        if (StoredFailure_.Failed())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, StoredFailure_});
            return;
        }
        if (Committed_ || Wrote_)
        {
            Cache_.Release();
            Offset_ = 0;
            Inner_->ReadSome(Buffer, std::move(Handler));
            return;
        }
        if (Cache_.Size() >= MaxBytes_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::OversizedMsg}});
            return;
        }
        if (Cache_.Capacity() == 0)
        {
            auto Bytes = Bytes_->TryAcquire(0);
            if (!Bytes)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, Bytes.error()});
                return;
            }
            Cache_ = std::move(*Bytes);
        }
        const auto Window = Buffer.first((std::min)(Buffer.size(), MaxBytes_ - Cache_.Size()));
        Inner_->ReadSome(Window, CaptureCompletion(this, Window, std::move(Handler)));
    }

    auto ReplayIo::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Inner_ || (!Committed_ && !WritesEnabled_))
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Wrote_ = true;
        Inner_->WriteSome(Buffer, std::move(Handler));
    }

    auto ReplayIo::StartWriteShutdown(Completion Handler)
        -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!OwnsClose() || !Inner_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Inner_->WriteShutdown(std::move(Handler));
    }

    auto ReplayIo::OnClose()
        -> ControlResult
    {
        if (auto Lease = RelayLease_.lock())
            Lease->Revoke();
        if (!Inner_)
            return {};
        if (!OwnsClose())
        {
            return {};
        }
        if (UnderlyingCloseDelivered_)
            return {};
        const auto Result = Inner_->Close();
        if (Result)
        {
            Activity_.RequireChildDrain();
            UnderlyingCloseDelivered_ = true;
        }
        return Result;
    }

    auto ReplayIo::OnCancel()
        -> ControlResult
    {
        if (OwnsClose() && Inner_)
            return Inner_->Cancel();
        return {};
    }

    ReplayIo::ReplayIo(SharedIoTransport Inner, ReplayOptions Options)
        : IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Bytes_(std::move(Options.Bytes)),
          MaxBytes_(Options.MaxBytes), Mode_(Options.Mode),
          Activity_(IoTransport::Activity(), Inner_->Activity())
    {
        if (Mode_ == ReplayMode::Owned)
            WritesEnabled_ = true;
    }

} // namespace Prism::Transport
