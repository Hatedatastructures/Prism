/**
 * @file ConnOps.hpp
 * @brief VMess 连接异步操作的模板定义。
 */
#pragma once

#include <Prism/Protocols/Vmess/Connection/Conn.hpp>

namespace Prism::Vmess
{
    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::RelayByteStream::ReadSome(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Owner_->RelayCanceled_ || !!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        if (ReadFailure_)
            co_return Prism::IoResult{0, *ReadFailure_};
        if (ReadActive_)
            co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
        ReadActive_ = true;
        ActiveReset Reset{ReadActive_};
        try
        {
            co_return co_await Owner_->Chunk_.ReadSome(Buffer);
        }
        catch (...)
        {
            ReadFailure_ = CurrentFailure();
        }
        co_return Prism::IoResult{0, *ReadFailure_};
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::RelayByteStream::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Owner_->RelayCanceled_ || !!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        if (WriteFailure_)
            co_return Prism::IoResult{0, *WriteFailure_};
        if (WriteActive_ || WriteClosed_)
            co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
        WriteActive_ = true;
        ActiveReset Reset{WriteActive_};
        try
        {
            co_return co_await Owner_->Chunk_.WriteSome(Buffer);
        }
        catch (...)
        {
            WriteFailure_ = CurrentFailure();
        }
        co_return Prism::IoResult{0, *WriteFailure_};
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::RelayByteStream::ShutdownWrite()
        -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Owner_->RelayCanceled_ || !!Cancellation.cancelled())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        if (WriteFailure_)
            co_return std::unexpected(*WriteFailure_);
        if (WriteClosed_)
            co_return ControlResult{};
        if (WriteActive_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        WriteActive_ = true;
        ActiveReset Reset{WriteActive_};
        const auto Upstream = Owner_->Io_.Underlying();
        if (!Upstream)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        try
        {
            const auto Result = co_await Upstream->WriteShutdown();
            if (Result)
                WriteClosed_ = true;
            else
                WriteFailure_ = Result.error();
            co_return Result;
        }
        catch (...)
        {
            WriteFailure_ = CurrentFailure();
        }
        co_return std::unexpected(*WriteFailure_);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::RelayByteStream::CurrentFailure() noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            throw;
        }
        catch (const std::bad_alloc&)
        {
            return {Prism::Fault::Code::ResourceUnavailable};
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::WriteHandshakeOwned(HandshakeWriteRequest Request)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Request.Owner)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        if (Request.Owner->RelayArmed_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        std::shared_ptr<Prism::Contract::CarrAct> Child;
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
        std::shared_ptr<Prism::Contract::CarrAct> Child;
        if (Request.Upstream)
        {
            Child = Request.Upstream->Activity();
        }
        Request.Owner->Activity_->AttachChild(std::move(Child));
        co_return co_await Request.Owner->Handshake_.ReadHandshake(std::move(Request.Upstream),
            Request.EnableUdp, Request.EnableMux);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::SendDatagramOwned(std::shared_ptr<Conn> Owner,
        std::span<const std::uint8_t> Payload)
        -> Net::awaitable<Prism::Contract::Io::PktXferRes>
    {
        if (!Owner)
            co_return Prism::Contract::Io::PktXferRes{0, 0, {Prism::Fault::Code::IoError}};
        if (Owner->RelayArmed_)
            co_return Prism::Contract::Io::PktXferRes{0, 0, {Prism::Fault::Code::WouldBlock}};
        co_return co_await Owner->Chunk_.AsyncSendDatagram(Payload);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::ReceiveDatagramOwned(
        std::shared_ptr<Conn> Owner, std::vector<std::uint8_t> &Payload)
        -> Net::awaitable<Prism::Contract::Io::PktXferRes>
    {
        if (!Owner)
            co_return Prism::Contract::Io::PktXferRes{
                0, 0, {Prism::Fault::Code::IoError}};
        if (Owner->RelayArmed_)
            co_return Prism::Contract::Io::PktXferRes{
                0, 0, {Prism::Fault::Code::WouldBlock}};
        co_return co_await Owner->Chunk_.AsyncReceiveDatagram(Payload);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        try
        {
            const auto Domain = Executor();
            const auto* Strand = Domain.template target<Net::strand<Net::any_io_executor>>();
            if (Strand && !Strand->running_in_this_thread())
                return {};
            if (RelayArmed_ || !IsValid() || !Chunk_.IsConfigured() || !IsOpen() || !IoIdle())
                return {};
            auto Owner = std::static_pointer_cast<Conn>(IoCarrier::weak_from_this().lock());
            if (!Owner)
                return {};
            auto Sequence = AcquireIoSequence();
            if (!Sequence)
                return {};
            auto Stream = std::make_unique<RelayByteStream>(std::move(Owner), std::move(*Sequence));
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
