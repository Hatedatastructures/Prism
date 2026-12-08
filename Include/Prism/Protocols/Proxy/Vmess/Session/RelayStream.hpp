/**
 * @file RelayStream.hpp
 * @brief VMess 连接异步操作的模板定义。
 */
#pragma once

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/Session.hpp>

namespace Prism::Vmess
{
    template <Prism::Memory::Restrict Memory>
    inline Conn<Memory>::RelayAdapter::RelayAdapter(std::shared_ptr<Conn> Owner, IoSequence Sequence,
        std::unique_ptr<Prism::Transport::ByteStream> Lower)
        : Owner_(std::move(Owner)), Sequence_(std::move(Sequence)), Lower_(std::move(Lower))
    {
        if (Lower_)
            Owner_->Io_.AttachRelayStream(Lower_.get());
    }

    template <Prism::Memory::Restrict Memory>
    inline Conn<Memory>::RelayAdapter::~RelayAdapter()
    {
        Owner_->Io_.DetachRelayStream(Lower_.get());
        Owner_->RelayArmed_ = false;
    }

    template <Prism::Memory::Restrict Memory>
    inline auto Conn<Memory>::RelayAdapter::IsCanceled() const noexcept
        -> bool
    {
        return Owner_->RelayCanceled_;
    }

    template <Prism::Memory::Restrict Memory>
    inline auto Conn<Memory>::RelayAdapter::Executor() const
        -> Net::any_io_executor
    {
        return Owner_->Executor();
    }

    template <Prism::Memory::Restrict Memory>
    inline auto Conn<Memory>::RelayAdapter::ReadSome(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        return Owner_->Chunk_.ReadSome(Buffer);
    }

    template <Prism::Memory::Restrict Memory>
    inline auto Conn<Memory>::RelayAdapter::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        return Owner_->Chunk_.WriteSome(Buffer);
    }

    template <Prism::Memory::Restrict Memory>
    inline auto Conn<Memory>::RelayAdapter::ShutdownWrite()
        -> Net::awaitable<ControlResult>
    {
        if (Lower_)
            co_return co_await Lower_->ShutdownWrite();
        const auto Upstream = Owner_->Io_.Underlying();
        if (!Upstream)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
        co_return co_await Upstream->WriteShutdown();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::WriteHandshakeOwned(HandshakeWriteRequest Request)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Request.Owner)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        if (Request.Owner->RelayArmed_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        std::shared_ptr<Prism::Contract::TransportAction> Child;
        if (Request.Upstream)
        {
            Child = Request.Upstream->Activity();
        }
        Request.Owner->Activity_->AttachChild(std::move(Child));
        co_return co_await Request.Owner->Handshake_.WriteHandshake(std::move(Request.Upstream),
            *Request.Target, static_cast<std::uint8_t>(Request.CommandValue));
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::ReadHandshakeOwned(HandshakeReadRequest Request)
        -> Net::awaitable<std::expected<Message, Prism::Fault::Failure>>
    {
        if (!Request.Owner)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        if (Request.Owner->RelayArmed_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        std::shared_ptr<Prism::Contract::TransportAction> Child;
        if (Request.Upstream)
        {
            Child = Request.Upstream->Activity();
        }
        Request.Owner->Activity_->AttachChild(std::move(Child));
        co_return co_await Request.Owner->Handshake_.ReadHandshake(std::move(Request.Upstream),
            Request.EnableUdp, Request.EnableMux);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::SendDatagramOwned(std::shared_ptr<Conn> Owner, std::span<const std::uint8_t> Payload)
        -> Net::awaitable<Prism::Contract::Io::PacketResult>
    {
        if (!Owner)
            co_return Prism::Contract::Io::PacketResult{0, 0, {Prism::Fault::Code::IoError}};
        if (Owner->RelayArmed_)
            co_return Prism::Contract::Io::PacketResult{0, 0, {Prism::Fault::Code::WouldBlock}};
        co_return co_await Owner->Chunk_.AsyncSendDatagram(Payload);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::ReceiveDatagramOwned(std::shared_ptr<Conn> Owner, std::vector<std::uint8_t>& Payload)
        -> Net::awaitable<Prism::Contract::Io::PacketResult>
    {
        if (!Owner)
            co_return Prism::Contract::Io::PacketResult{0, 0, {Prism::Fault::Code::IoError}};
        if (Owner->RelayArmed_)
            co_return Prism::Contract::Io::PacketResult{0, 0, {Prism::Fault::Code::WouldBlock}};
        co_return co_await Owner->Chunk_.AsyncReceiveDatagram(Payload);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        try
        {
            const auto Domain = Executor();
            if (Prism::Executor::IsStrand(Domain) && !Prism::Executor::RunningInThisThread(Domain))
                return {};
            if (RelayArmed_ || !IsValid() || !Chunk_.IsConfigured() || !IsOpen() || !IoIdle())
                return {};
            auto Owner = std::static_pointer_cast<Conn>(IoTransport::weak_from_this().lock());
            if (!Owner)
                return {};
            auto Sequence = AcquireIoSequence();
            if (!Sequence)
                return {};
            std::unique_ptr<Prism::Transport::ByteStream> Lower;
            if (auto* Next = Io_.NextLayer())
            {
                Lower = Next->AcquireRelayStream();
                if (Lower && Lower->Executor() != Executor())
                    Lower.reset();
            }
            auto Stream = std::make_unique<RelayByteStream>(std::in_place, std::move(Owner),
                std::move(*Sequence), std::move(Lower));
            RelayCanceled_ = false;
            RelayArmed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }
} // namespace Prism::Vmess
