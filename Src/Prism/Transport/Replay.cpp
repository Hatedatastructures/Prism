/** @file Replay.cpp @brief 有界候选捕获、重放、提交与关闭权限实现。 */
#include <Prism/Transport/Detail/DirectTlsByteStream.hpp>
#include <Prism/Transport/Detail/RevocableIoLease.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Replay.hpp>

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
    namespace
    {
        /** @brief 判断当前线程是否运行在 Replay 叶 executor 的串行域。 */
        [[nodiscard]] auto IsReplayWorker(const Net::any_io_executor& Executor) noexcept -> bool
        {
            if (const auto* Strand = Executor.target<Net::strand<Net::any_io_executor>>())
                return Strand->running_in_this_thread();
            if (const auto* Strand = Executor.target<Net::strand<Net::io_context::executor_type>>())
                return Strand->running_in_this_thread();
            if (const auto* Io = Executor.target<Net::io_context::executor_type>())
                return Io->running_in_this_thread();
            return false;
        }
    } // namespace

    class ReplayTransmission::RelayLease final : public Detail::RevocableIoLease<Transmission::IoSequence>
    {
    public:
        using Base = Detail::RevocableIoLease<Transmission::IoSequence>;
        using Base::Base;
    };

    auto ReplayTransmission::Create(const SharedTransmission& Inner, ReplayOptions Options)
        -> std::expected<std::shared_ptr<ReplayTransmission>, Fault::Failure>
    {
        if (!Inner || !Options.Bytes || Options.MaxBytes == 0)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Options.MaxBytes > Options.Bytes->BlockSize())
            return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg});
        return std::shared_ptr<ReplayTransmission>(new ReplayTransmission(Inner, std::move(Options)));
    }

    auto ReplayTransmission::Rewind() noexcept -> ControlResult
    {
        if (!CanRewind())
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        Offset_ = 0;
        return {};
    }

    auto ReplayTransmission::Commit() noexcept -> void
    {
        Committed_ = true;
        if (Offset_ == Cache_.Size())
        {
            Cache_.Release();
            Offset_ = 0;
        }
    }

    auto ReplayTransmission::Release() -> SharedTransmission
    {
        if (!Committed_ || RelayBorrowed_ || DirectWriteBorrowed_ || Offset_ != Cache_.Size())
            return {};
        return std::move(Inner_);
    }

    /**
     * @brief 先交付 Replay 尚未消费的握手前缀，再直接驱动下层 byte stream。
     * @details 适配器借用本层和下层的可撤销活动预约；Close 到达后空闲预约立即释放，在途方向退出后
     *          归还活动槽；不拥有关闭权，也不绕过 sticky 捕获失败。
     */
    class ReplayTransmission::RelayByteStream final : public IByteStream, public Detail::DirectTlsByteStream
    {
    public:
        RelayByteStream(std::shared_ptr<ReplayTransmission> Owner, std::shared_ptr<RelayLease> Lease,
            std::unique_ptr<IByteStream> Inner)
            : Owner_(std::move(Owner)), Lease_(std::move(Lease)), Inner_(std::move(Inner))
        {
        }

        ~RelayByteStream() override
        {
            Owner_->RelayLease_.reset();
            Owner_->DirectWriteBorrowed_ = false;
            Owner_->RelayBorrowed_ = false;
            if (DuplexPinned_)
            {
                Inner_.reset();
                Lease_->End();
            }
        }

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (ReadActive_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            ReadActive_ = true;
            Lease_->Begin();
            BusyReset Reset{ReadActive_, *Lease_};
            if (Buffer.empty())
                co_return Prism::IoResult{};
            if (Owner_->Offset_ < Owner_->Cache_.Size())
            {
                const auto Count = (std::min)(Buffer.size(), Owner_->Cache_.Size() - Owner_->Offset_);
                std::memcpy(Buffer.data(), Owner_->Cache_.Bytes().data() + Owner_->Offset_, Count);
                Owner_->Offset_ += Count;
                if (Owner_->Committed_ && Owner_->Offset_ == Owner_->Cache_.Size())
                {
                    Owner_->Cache_.Release();
                    Owner_->Offset_ = 0;
                }
                co_return Prism::IoResult{Count, {}};
            }
            if (Owner_->StoredFailure_.Failed())
                co_return Prism::IoResult{0, Owner_->StoredFailure_};
            if (!Inner_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            co_return co_await Inner_->ReadSome(Buffer);
        }

        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (WriteActive_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (!Owner_->Committed_ || !Inner_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            Owner_->Wrote_ = true;
            co_return co_await Inner_->WriteSome(Buffer);
        }

        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            if (Lease_->IsRevoked())
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            if (WriteActive_)
                co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (!Owner_->OwnsClose() || !Inner_)
                co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
            co_return co_await Inner_->ShutdownWrite();
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }
        [[nodiscard]] auto Leaf() noexcept -> Reliable* override
        {
            auto* Inner = dynamic_cast<Detail::DirectTlsByteStream*>(Inner_.get());
            return Inner ? Inner->Leaf() : nullptr;
        }
        [[nodiscard]] auto PrepareWriteOnlyLease() noexcept -> bool override
        {
            if (Lease_->IsRevoked())
                return false;
            auto* Inner = dynamic_cast<Detail::DirectTlsByteStream*>(Inner_.get());
            if (!Inner || !Inner->PrepareWriteOnlyLease())
                return false;
            Lease_->ReleaseReservation();
            Owner_->DirectWriteBorrowed_ = true;
            Owner_->RelayBorrowed_ = false;
            return true;
        }
        [[nodiscard]] auto TryUpgradeToDuplex() noexcept -> bool override
        {
            try
            {
                if (!Owner_->Committed_ || !Owner_->DirectWriteBorrowed_ || Owner_->RelayBorrowed_ ||
                    !Owner_->IoIdle() || Owner_->Offset_ != Owner_->Cache_.Size() ||
                    Owner_->StoredFailure_.Failed() || !Lease_->CanRestoreReservation())
                    return false;
                auto Reservation = Owner_->AcquireIoSequence();
                auto* Inner = dynamic_cast<Detail::DirectTlsByteStream*>(Inner_.get());
                if (!Reservation || !Inner || !Inner->TryUpgradeToDuplex()) return false;
                Lease_->RestoreReservation(std::move(*Reservation));
                Lease_->Begin();
                DuplexPinned_ = true;
                Owner_->DirectWriteBorrowed_ = false;
                Owner_->RelayBorrowed_ = true;
                return true;
            }
            catch (...) { return false; }
        }
        [[nodiscard]] auto IsDuplexValid() const noexcept -> bool override
        {
            const auto* Inner = dynamic_cast<const Detail::DirectTlsByteStream*>(Inner_.get());
            return DuplexPinned_ && !Lease_->IsRevoked() && Inner && Inner->IsDuplexValid();
        }
        [[nodiscard]] auto AcquireOperationLease() -> std::shared_ptr<void> override
        {
            auto* Inner = dynamic_cast<Detail::DirectTlsByteStream*>(Inner_.get());
            if (Lease_->IsRevoked() || !Inner)
                return {};
            auto Own = Owner_->AcquireIoSequence();
            if (!Own)
                return {};
            auto Child = Inner->AcquireOperationLease();
            if (!Child)
                return {};
            return std::make_shared<OperationActivity>(std::move(*Own), std::move(Child));
        }

    private:
        class OperationActivity final
        {
        public:
            OperationActivity(Transmission::IoSequence Own, std::shared_ptr<void> Child)
                : Own_(std::move(Own)), Child_(std::move(Child))
            {
            }

        private:
            Transmission::IoSequence Own_;
            std::shared_ptr<void> Child_;
        };

        struct BusyReset final
        {
            bool& Active;
            RelayLease& Lease;
            ~BusyReset()
            {
                Active = false;
                Lease.End();
            }
        };

        std::shared_ptr<ReplayTransmission> Owner_;
        std::shared_ptr<RelayLease> Lease_;
        std::unique_ptr<IByteStream> Inner_;
        bool DuplexPinned_{false};
        bool ReadActive_{false};
        bool WriteActive_{false};
    };

    auto ReplayTransmission::AcquireRelayStream() -> std::unique_ptr<IByteStream>
    {
        try
        {
            if (!Committed_ || RelayBorrowed_ || DirectWriteBorrowed_ || !Inner_ ||
                !IsReplayWorker(Executor()) || !IoIdle())
                return {};
            auto Owner = std::static_pointer_cast<ReplayTransmission>(weak_from_this().lock());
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

    class ReplayTransmission::CaptureCompletion final : public Detail::AssociatedCompletion<Completion>
    {
    public:
        using executor_type = ExecutorType;
        CaptureCompletion(ReplayTransmission* Owner, std::span<std::byte> Buffer, Completion Handler)
            : AssociatedCompletion(std::move(Handler)), Owner_(Owner), Buffer_(Buffer)
        {
        }
        [[nodiscard]] auto get_executor() const noexcept -> executor_type
        {
            return Owner_->Executor();
        }
        auto operator()(IoResult Result) -> void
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
                    Prism::Transmission::PostResult(Owner_->Executor(), std::move(Handler_), Result);
                    return;
                }
                std::memcpy(Owner_->Cache_.WritableBytes().data() + Size, Buffer_.data(), Result.Bytes);
                Owner_->Offset_ += Result.Bytes;
            }
            Owner_->StoredFailure_ = Result.Failure;
            Prism::Transmission::PostResult(Owner_->Executor(), std::move(Handler_), Result);
        }

    private:
        ReplayTransmission* Owner_;
        std::span<std::byte> Buffer_;
    };

    auto ReplayTransmission::CloseUnderlying() -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Self = std::static_pointer_cast<ReplayTransmission>(shared_from_this());
        if (Self->ClosingUnderlying_.exchange(true, std::memory_order_acq_rel))
            co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
        struct EscalationGuard final
        {
            std::atomic_bool& Active;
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
        const auto Closed = Self->Transmission::Close();
        if (!Closed)
            co_return Closed;
        const auto CloseDispatch = co_await Self->CloseReceipt()->AwaitCloseDispatch();
        if (!CloseDispatch)
            co_return std::unexpected(CloseDispatch.error());
        co_return Closed;
    }

    auto ReplayTransmission::OwnsClose() const noexcept -> bool
    {
        return Committed_ || Mode_ == ReplayMode::Owned;
    }

    auto ReplayTransmission::StartRead(std::span<std::byte> Buffer, Completion Handler) -> void
    {
        if (RelayBorrowed_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Inner_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        if (Buffer.empty())
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {});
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
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {Count, {}});
            return;
        }
        if (StoredFailure_.Failed())
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, StoredFailure_});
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
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::OversizedMsg}});
            return;
        }
        if (Cache_.Capacity() == 0)
        {
            auto Bytes = Bytes_->TryAcquire(0);
            if (!Bytes)
            {
                Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, Bytes.error()});
                return;
            }
            Cache_ = std::move(*Bytes);
        }
        const auto Window = Buffer.first((std::min)(Buffer.size(), MaxBytes_ - Cache_.Size()));
        Inner_->ReadSome(Window, CaptureCompletion(this, Window, std::move(Handler)));
    }

    auto ReplayTransmission::StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Inner_ || (!Committed_ && !WritesEnabled_))
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Wrote_ = true;
        Inner_->WriteSome(Buffer, std::move(Handler));
    }

    auto ReplayTransmission::StartWriteShutdown(Completion Handler) -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!OwnsClose() || !Inner_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Inner_->WriteShutdown(std::move(Handler));
    }

    auto ReplayTransmission::OnClose() -> ControlResult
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

    auto ReplayTransmission::OnCancel() -> ControlResult
    {
        if (OwnsClose() && Inner_)
            return Inner_->Cancel();
        return {};
    }

    ReplayTransmission::ReplayTransmission(SharedTransmission Inner, ReplayOptions Options)
        : Transmission(Inner->Executor()), Inner_(std::move(Inner)), Bytes_(std::move(Options.Bytes)),
          MaxBytes_(Options.MaxBytes), Mode_(Options.Mode),
          Activity_(Transmission::Activity(), Inner_->Activity())
    {
        if (Mode_ == ReplayMode::Owned)
            WritesEnabled_ = true;
    }

} // namespace Prism::Transport
