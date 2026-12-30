/**
 * @file PreviewIo.cpp
 * @brief 预读前缀、粘滞终态与 child drain 的 owning transport 实现。
 */
#include <Prism/Network/Transport/Detail/IoLease.hpp>
#include <Prism/Network/Transport/Detail/PrefixRelayStream.hpp>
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
    class PreviewIo::RelayByteStream final
        : public Detail::PrefixRelayByteStream<PreviewIo, PreviewIo::RelayLease, PreviewIo::RelayByteStream>
    {
    public:
        using Base = Detail::PrefixRelayByteStream<PreviewIo, PreviewIo::RelayLease, PreviewIo::RelayByteStream>;
        using Base::Base;

        static auto OnDestroy(PreviewIo& Owner) noexcept
            -> void
        {
            Owner.RelayLease_.reset();
            Owner.DirectWriteBorrowed_ = false;
            Owner.RelayBorrowed_ = false;
        }

        [[nodiscard]] static auto TryReadPrefix(PreviewIo& Owner, std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>
        {
            if (Owner.Offset_ < Owner.Preread_.Size())
            {
                const auto Count = (std::min)(Buffer.size(), Owner.Preread_.Size() - Owner.Offset_);
                std::memcpy(Buffer.data(), Owner.Preread_.Bytes().data() + Owner.Offset_, Count);
                Owner.Offset_ += Count;
                Prism::IoResult Result{Count, {}};
                if (Owner.Offset_ == Owner.Preread_.Size())
                {
                    Result.Failure = Owner.Terminal_;
                    Owner.Preread_.Release();
                    Owner.Offset_ = 0;
                }
                return Result;
            }
            if (Owner.Terminal_.Failed())
                return Prism::IoResult{0, Owner.Terminal_};
            return std::nullopt;
        }

        [[nodiscard]] static auto PrepareWrite(PreviewIo&) noexcept
            -> bool
        {
            return true;
        }

        [[nodiscard]] static auto CanShutdownWrite(PreviewIo&) noexcept
            -> bool
        {
            return true;
        }

        static auto SetWriteOnly(PreviewIo& Owner) noexcept
            -> void
        {
            Owner.DirectWriteBorrowed_ = true;
            Owner.RelayBorrowed_ = false;
        }

        [[nodiscard]] static auto CanUpgradeToDuplex(const PreviewIo& Owner) noexcept
            -> bool
        {
            return Owner.DirectWriteBorrowed_ && !Owner.RelayBorrowed_ && Owner.IoIdle() &&
                Owner.Offset_ == Owner.Preread_.Size() && !Owner.Terminal_.Failed();
        }

        static auto SetDuplex(PreviewIo& Owner) noexcept
            -> void
        {
            Owner.DirectWriteBorrowed_ = false;
            Owner.RelayBorrowed_ = true;
        }

        [[nodiscard]] static auto AcquireSequence(PreviewIo& Owner)
            -> std::expected<IoTransport::IoSequence, Fault::Failure>
        {
            return Owner.AcquireIoSequence();
        }
    };

    auto PreviewIo::AcquireRelayStream()
        -> std::unique_ptr<ByteStream>
    {
        try
        {
            if (RelayBorrowed_ || DirectWriteBorrowed_ || !Inner_ ||
                !Detail::IsPrefixStreamWorker(Executor()) || !IoIdle())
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
