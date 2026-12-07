/** @file PreviewIo.cpp @brief 预读前缀、粘滞终态与 child drain 的 owning transport 实现。 */
#include <Prism/Network/Transport/Detail/IoLease.hpp>
#include <Prism/Network/Transport/Detail/Tls/Direct.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/PreviewIo.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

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
        /**
         * @brief 判断当前线程是否运行在预读载体的执行域。
         * @param Executor 待检查的类型擦除执行器。
         * @return 当前线程属于受支持的 strand 或 io_context 时为 true，否则为 false。
         */
        [[nodiscard]] auto IsPreviewWorker(const Net::any_io_executor& Executor) noexcept
            -> bool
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

    /** @brief 为预读层管理可撤销的中继预约。 */
    class PreviewIo::RelayLease final : public Detail::IoLease<IoTransport::IoSequence>
    {
    public:
        using Base = Detail::IoLease<IoTransport::IoSequence>;
        using Base::Base;
    };

    auto PreviewIo::Create(const SharedIoTransport& Inner, PrefixInput Input)
        -> std::expected<SharedIoTransport, Fault::Failure>
    {
        if (!Inner || !Input.Bytes)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Input.Data.empty())
        {
            if (Input.Terminal.Failed())
            {
                return SharedIoTransport(new PreviewIo(Inner, OwnedPrefix{{}, Input.Terminal}));
            }
            return Inner;
        }
        auto Bytes = Input.Bytes->TryAcquireCompact(Input.Data.size());
        if (!Bytes)
            return std::unexpected(Bytes.error());
        std::memcpy(Bytes->WritableBytes().data(), Input.Data.data(), Input.Data.size());
        return SharedIoTransport(new PreviewIo(Inner, OwnedPrefix{std::move(*Bytes), Input.Terminal}));
    }

    auto PreviewIo::Release()
        -> SharedIoTransport
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_ || !IoIdle() || Offset_ != Preread_.Size() ||
            Terminal_.Failed())
        {
            return {};
        }
        return std::move(Inner_);
    }

    /** @brief 预读 owner 的可撤销借用流；先交付原前缀和终态，再委托下层直接 socket。 */
    class PreviewIo::RelayByteStream final : public ByteStream, public Detail::TlsDirect
    {
    public:
        /**
         * @brief 接管预读载体的中继租约和下层字节流。
         * @param Owner 在借用期间持有的预读载体。
         * @param Lease 管理预读层预约和撤销状态的租约。
         * @param Inner 已取得的下层字节流。
         */
        RelayByteStream(std::shared_ptr<PreviewIo> Owner, std::shared_ptr<RelayLease> Lease,
            std::unique_ptr<ByteStream> Inner)
            : Owner_(std::move(Owner)), Lease_(std::move(Lease)), Inner_(std::move(Inner))
        {
        }

        /** @brief 清除载体的借用标记并释放已固定的双向下层流。 */
        ~RelayByteStream() override
        {
            Owner_->RelayLease_.reset();
            Owner_->DirectWriteBorrowed_ = false;
            Owner_->RelayBorrowed_ = false;
            if (DuplexPinned_)
            {
                Inner_.reset();
            }
        }

        /**
         * @brief 优先交付预读前缀和已保存终态，否则读取下层字节流。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至操作完成。
         * @return 等待读取后交付字节数和失败；撤销或并发读取分别报告 Canceled 或 WouldBlock。
         * @note 最后一段预读字节可以与保存的终态一起交付。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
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
            if (Owner_->Offset_ < Owner_->Preread_.Size())
            {
                const auto Count = (std::min)(Buffer.size(), Owner_->Preread_.Size() - Owner_->Offset_);
                std::memcpy(Buffer.data(), Owner_->Preread_.Bytes().data() + Owner_->Offset_, Count);
                Owner_->Offset_ += Count;
                Prism::IoResult Result{Count, {}};
                if (Owner_->Offset_ == Owner_->Preread_.Size())
                {
                    Result.Failure = Owner_->Terminal_;
                    Owner_->Preread_.Release();
                    Owner_->Offset_ = 0;
                }
                co_return Result;
            }
            if (Owner_->Terminal_.Failed())
                co_return Prism::IoResult{0, Owner_->Terminal_};
            if (!Inner_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            co_return co_await Inner_->ReadSome(Buffer);
        }

        /**
         * @brief 向下层字节流写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至操作完成。
         * @return 等待写入后交付字节数和失败；撤销或并发写入分别报告 Canceled 或 WouldBlock。
         */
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
            if (!Inner_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            co_return co_await Inner_->WriteSome(Buffer);
        }

        /**
         * @brief 向下层提交写半关闭。
         * @return 等待下层结果；撤销、并发写入或下层不存在时返回错误。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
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
            if (!Inner_)
                co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
            co_return co_await Inner_->ShutdownWrite();
        }

        /**
         * @brief 获取预读载体的执行器。
         * @return 载体使用的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

        /**
         * @brief 获取下层直通能力的 TCP 叶子。
         * @return 下层直通能力提供的叶子；不支持或无叶子时为空。
         */
        [[nodiscard]] auto Leaf() noexcept
            -> Reliable* override
        {
            auto* Inner = dynamic_cast<Detail::TlsDirect*>(Inner_.get());
            if (Inner)
            {
                return Inner->Leaf();
            }
            return nullptr;
        }

        /**
         * @brief 将中继租约调整为仅写借用。
         * @return 租约有效且下层准备成功时为 true，否则为 false。
         */
        [[nodiscard]] auto PrepareWriteOnlyLease() noexcept
            -> bool override
        {
            if (Lease_->IsRevoked())
                return false;
            auto* Inner = dynamic_cast<Detail::TlsDirect*>(Inner_.get());
            if (!Inner || !Inner->PrepareWriteOnlyLease())
                return false;
            Lease_->ReleaseReservation();
            Owner_->DirectWriteBorrowed_ = true;
            Owner_->RelayBorrowed_ = false;
            return true;
        }

        /**
         * @brief 尝试从仅写借用升级为双向中继借用。
         * @return 本层预约和下层均升级成功时为 true，否则为 false。
         * @note 前缀未消费完、存在终态或操作在途时不升级。
         */
        [[nodiscard]] auto TryUpgradeToDuplex() noexcept
            -> bool override
        {
            try
            {
                if (!Owner_->DirectWriteBorrowed_ || Owner_->RelayBorrowed_ || !Owner_->IoIdle() ||
                    Owner_->Offset_ != Owner_->Preread_.Size() || Owner_->Terminal_.Failed() ||
                    !Lease_->CanRestoreReservation())
                    return false;
                auto Reservation = Owner_->AcquireIoSequence();
                auto* Inner = dynamic_cast<Detail::TlsDirect*>(Inner_.get());
                if (!Reservation || !Inner || !Inner->TryUpgradeToDuplex())
                    return false;
                Lease_->RestoreReservation(std::move(*Reservation));
                DuplexPinned_ = true;
                Owner_->DirectWriteBorrowed_ = false;
                Owner_->RelayBorrowed_ = true;
                return true;
            }
            catch (...)
            {
                return false;
            }
        }

        /**
         * @brief 查询双向借用及下层直通能力是否仍有效。
         * @return 双向借用未撤销且下层有效时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDuplexValid() const noexcept
            -> bool override
        {
            const auto* Inner = dynamic_cast<const Detail::TlsDirect*>(Inner_.get());
            return DuplexPinned_ && !Lease_->IsRevoked() && Inner && Inner->IsDuplexValid();
        }

        /**
         * @brief 同时取得预读层和下层的操作预约。
         * @return 成功时返回共享保活的组合预约；任一预约失败或租约撤销时为空。
         */
        [[nodiscard]] auto AcquireOperationLease()
            -> std::shared_ptr<void> override
        {
            auto* Inner = dynamic_cast<Detail::TlsDirect*>(Inner_.get());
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
        /** @brief 共同持有预读层与下层操作的活动预约。 */
        class OperationActivity final
        {
        public:
            /**
             * @brief 接管预读层和下层的操作预约。
             * @param Own 按值移交的预读层预约。
             * @param Child 按值持有的下层预约。
             */
            OperationActivity(IoTransport::IoSequence Own, std::shared_ptr<void> Child)
                : Own_(std::move(Own)), Child_(std::move(Child))
            {
            }

        private:
            /** @brief 保活预读层操作的预约。 */
            IoTransport::IoSequence Own_;
            /** @brief 保活下层操作的预约。 */
            std::shared_ptr<void> Child_;
        };

        /** @brief 在操作退出时复位忙状态并通知租约。 */
        struct BusyReset final
        {
            /** @brief 本次操作占用的方向标记。 */
            bool& Active;
            /** @brief 在操作退出时通知的租约。 */
            RelayLease& Lease;

            /** @brief 清除方向占用并归还租约中的在途计数。 */
            ~BusyReset()
            {
                Active = false;
                Lease.End();
            }
        };

        /** @brief 借用流持有的预读载体。 */
        std::shared_ptr<PreviewIo> Owner_;
        /** @brief 记录撤销及在途操作的预读租约。 */
        std::shared_ptr<RelayLease> Lease_;
        /** @brief 借用的下层字节流。 */
        std::unique_ptr<ByteStream> Inner_;
        /** @brief 是否已固定双向直通借用。 */
        bool DuplexPinned_{false};
        /** @brief 是否有读取操作在途。 */
        bool ReadActive_{false};
        /** @brief 是否有写入或写半关闭操作在途。 */
        bool WriteActive_{false};
    };

    auto PreviewIo::AcquireRelayStream()
        -> std::unique_ptr<ByteStream>
    {
        try
        {
            if (RelayBorrowed_ || DirectWriteBorrowed_ || !Inner_ || !IsPreviewWorker(Executor()) ||
                !IoIdle())
            {
                return {};
            }
            auto Owner = std::static_pointer_cast<PreviewIo>(weak_from_this().lock());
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

    auto PreviewIo::ReadForwardingPrefix(std::span<std::byte> Buffer) noexcept
        -> std::size_t
    {
        const auto Count = (std::min)(Buffer.size(), Preread_.Size() - Offset_);
        if (Count == 0)
            return 0;
        std::memcpy(Buffer.data(), Preread_.Bytes().data() + Offset_, Count);
        Offset_ += Count;
        if (Offset_ == Preread_.Size())
        {
            Preread_.Release();
            Offset_ = 0;
        }
        return Count;
    }

    auto PreviewIo::AcquireTransferNext() noexcept
        -> SharedIoTransport
    {
        if (RelayBorrowed_)
            return {};
        return Inner_;
    }

    auto PreviewIo::SnapshotTransferRead() const noexcept
        -> std::optional<TransferReadState>
    {
        if (RelayBorrowed_)
            return std::nullopt;
        return TransferReadState{Preread_.Bytes().subspan(Offset_), Terminal_,
            TransferTerminalDelivery::WithLastPrefix};
    }

    auto PreviewIo::CommitTransferRead() noexcept
        -> void
    {
        Preread_.Release();
        Offset_ = 0;
        Terminal_ = {};
    }

    auto PreviewIo::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (Buffer.empty())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
            return;
        }
        if (Offset_ < Preread_.Size())
        {
            const auto Count = (std::min)(Buffer.size(), Preread_.Size() - Offset_);
            std::memcpy(Buffer.data(), Preread_.Bytes().data() + Offset_, Count);
            Offset_ += Count;
            IoResult Result{Count, {}};
            if (Offset_ == Preread_.Size())
            {
                Result.Failure = Terminal_;
                Preread_.Release();
                Offset_ = 0;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Result);
            return;
        }
        if (Terminal_.Failed())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, Terminal_});
            return;
        }
        if (!Inner_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Inner_->ReadSome(Buffer, std::move(Handler));
    }

    auto PreviewIo::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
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
        Inner_->WriteSome(Buffer, std::move(Handler));
    }

    auto PreviewIo::StartWriteShutdown(Completion Handler)
        -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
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
        Inner_->WriteShutdown(std::move(Handler));
    }

    auto PreviewIo::OnClose()
        -> ControlResult
    {
        if (auto Lease = RelayLease_.lock())
            Lease->Revoke();
        if (!Inner_)
            return {};
        const auto Result = Inner_->Close();
        if (Result)
            Activity_.RequireChildDrain();
        return Result;
    }

    auto PreviewIo::OnCancel()
        -> ControlResult
    {
        if (Inner_)
            return Inner_->Cancel();
        return {};
    }

    PreviewIo::PreviewIo(SharedIoTransport Inner, OwnedPrefix Input)
        : IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Preread_(std::move(Input.Bytes)),
          Terminal_(Input.Terminal), Activity_(IoTransport::Activity(), Inner_->Activity())
    {
    }
} // namespace Prism::Transport
