/** @file Preview.cpp @brief 预读前缀、粘滞终态与 child drain 的 owning transport 实现。 */
#include <Prism/Transport/Detail/DirectTlsByteStream.hpp>
#include <Prism/Transport/Detail/RevocableIoLease.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Preview.hpp>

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
        /** @brief 判断当前线程是否运行在 Preview 叶 executor 的串行域。 */
        [[nodiscard]] auto IsPreviewWorker(const Net::any_io_executor& Executor) noexcept -> bool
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

    class PreviewTransport::RelayLease final : public Detail::RevocableIoLease<Transmission::IoSequence>
    {
    public:
        using Base = Detail::RevocableIoLease<Transmission::IoSequence>;
        using Base::Base;
    };

    auto PreviewTransport::Create(const SharedTransmission& Inner, PrefixInput Input)
        -> std::expected<SharedTransmission, Fault::Failure>
    {
        if (!Inner || !Input.Bytes)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Input.Data.empty())
        {
            if (Input.Terminal.Failed())
            {
                return SharedTransmission(new PreviewTransport(Inner, OwnedPrefix{{}, Input.Terminal}));
            }
            return Inner;
        }
        auto Bytes = Input.Bytes->TryAcquireCompact(Input.Data.size());
        if (!Bytes)
            return std::unexpected(Bytes.error());
        std::memcpy(Bytes->WritableBytes().data(), Input.Data.data(), Input.Data.size());
        return SharedTransmission(
            new PreviewTransport(Inner, OwnedPrefix{std::move(*Bytes), Input.Terminal}));
    }

    auto PreviewTransport::Release() -> SharedTransmission
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_ || !IoIdle() || Offset_ != Preread_.Size() ||
            Terminal_.Failed())
        {
            return {};
        }
        return std::move(Inner_);
    }

    /** @brief 预读 owner 的可撤销借用流；先交付原前缀和终态，再委托下层直接 socket。 */
    class PreviewTransport::RelayByteStream final : public IByteStream, public Detail::DirectTlsByteStream
    {
    public:
        RelayByteStream(std::shared_ptr<PreviewTransport> Owner, std::shared_ptr<RelayLease> Lease,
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
            if (!Inner_)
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
                if (!Owner_->DirectWriteBorrowed_ || Owner_->RelayBorrowed_ || !Owner_->IoIdle() ||
                    Owner_->Offset_ != Owner_->Preread_.Size() || Owner_->Terminal_.Failed() ||
                    !Lease_->CanRestoreReservation())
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

        std::shared_ptr<PreviewTransport> Owner_;
        std::shared_ptr<RelayLease> Lease_;
        std::unique_ptr<IByteStream> Inner_;
        bool DuplexPinned_{false};
        bool ReadActive_{false};
        bool WriteActive_{false};
    };

    auto PreviewTransport::AcquireRelayStream() -> std::unique_ptr<IByteStream>
    {
        try
        {
            if (RelayBorrowed_ || DirectWriteBorrowed_ || !Inner_ || !IsPreviewWorker(Executor()) ||
                !IoIdle())
            {
                return {};
            }
            auto Owner = std::static_pointer_cast<PreviewTransport>(weak_from_this().lock());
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

    auto PreviewTransport::ReadForwardingPrefix(std::span<std::byte> Buffer) noexcept -> std::size_t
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

    auto PreviewTransport::AcquireTransferNext() noexcept -> SharedTransmission
    {
        if (RelayBorrowed_)
            return {};
        return Inner_;
    }

    auto PreviewTransport::SnapshotTransferRead() const noexcept -> std::optional<TransferReadState>
    {
        if (RelayBorrowed_)
            return std::nullopt;
        return TransferReadState{Preread_.Bytes().subspan(Offset_), Terminal_,
            TransferTerminalDelivery::WithLastPrefix};
    }

    auto PreviewTransport::CommitTransferRead() noexcept -> void
    {
        Preread_.Release();
        Offset_ = 0;
        Terminal_ = {};
    }

    auto PreviewTransport::StartRead(std::span<std::byte> Buffer, Completion Handler) -> void
    {
        if (RelayBorrowed_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (Buffer.empty())
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {});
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
            Prism::Transmission::PostResult(Executor(), std::move(Handler), Result);
            return;
        }
        if (Terminal_.Failed())
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, Terminal_});
            return;
        }
        if (!Inner_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Inner_->ReadSome(Buffer, std::move(Handler));
    }

    auto PreviewTransport::StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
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
        Inner_->WriteSome(Buffer, std::move(Handler));
    }

    auto PreviewTransport::StartWriteShutdown(Completion Handler) -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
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
        Inner_->WriteShutdown(std::move(Handler));
    }

    auto PreviewTransport::OnClose() -> ControlResult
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

    auto PreviewTransport::OnCancel() -> ControlResult
    {
        if (Inner_)
            return Inner_->Cancel();
        return {};
    }

    PreviewTransport::PreviewTransport(SharedTransmission Inner, OwnedPrefix Input)
        : Transmission(Inner->Executor()), Inner_(std::move(Inner)), Preread_(std::move(Input.Bytes)),
          Terminal_(Input.Terminal), Activity_(Transmission::Activity(), Inner_->Activity())
    {
    }
} // namespace Prism::Transport
