/**
 * @file Handshake.hpp
 * @brief VLESS 服务端握手及载体生命周期实现。
 */
#pragma once

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Vless/Session.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>

namespace Prism::Vless
{
    namespace Detail
    {
        /**
         * @brief 解析本次握手读取，完整请求优先于同次读取终态。
         * @param RequestParser 增量请求解析器。
         * @param Read 本次读取的字节数与终止状态。
         * @param Chunk 读取缓冲；Read.Bytes 不得超过其长度。
         * @return 成功返回本次输入消耗的字节数；解析或读取失败时返回错误。
         */
        [[nodiscard]] inline auto ConsumeServerHandshakeRead(Parser& RequestParser,
            const Prism::IoResult& Read, std::span<const std::uint8_t> Chunk)
            -> std::expected<std::size_t, Prism::Fault::Failure>
        {
            if (Read.Bytes > Chunk.size())
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            std::error_code ParseError;
            const auto Consumed = RequestParser.Put(Net::const_buffer(Chunk.data(), Read.Bytes), ParseError);
            if (ParseError && ParseError != make_error_code(Error::NeedMore))
            {
                const auto ParserError = static_cast<Error>(ParseError.value());
                return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(ParserError));
            }
            if (RequestParser.IsDone())
            {
                if (Consumed > Read.Bytes)
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            else if (Read.Failure.Failed())
            {
                auto Failure = Prism::Protocol::Common::FailureFromIo(Read);
                if (Failure.Code == Prism::Fault::Code::InvalidArgument)
                    Failure.Code = Prism::Fault::Code::IoError;
                return std::unexpected(Failure);
            }
            else if (Read.Bytes == 0)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
            return Consumed;
        }
    } // namespace Detail

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::ReadHandshake(bool EnableTcp, bool EnableUdp, bool EnableMux)
        -> Net::awaitable<std::expected<RequestHeader, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        auto Owner = std::static_pointer_cast<Conn>(IoTransport::weak_from_this().lock());
        if (!Owner)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        co_return co_await Net::co_spawn(Executor(),
            Owner->ReadHandshakeOnExecutor(EnableTcp, EnableUdp, EnableMux), Net::use_awaitable);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::ReadHandshakeOnExecutor(bool EnableTcp, bool EnableUdp, bool EnableMux)
        -> Net::awaitable<std::expected<RequestHeader, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto InitialCancellation = co_await Net::this_coro::cancellation_state;
        if (!!InitialCancellation.cancelled())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        auto Sequence = AcquireIoSequence();
        if (!Sequence)
            co_return std::unexpected(Sequence.error());
        // 认证器只负责凭据映射；wire 结构和命令边界统一由共享 Parser 解析。
        Parser RequestParser(Uuid_, !AuthOwner_);
        std::array<std::uint8_t, 1024> Chunk{};
        while (!RequestParser.IsDone())
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            const auto Buffer = std::as_writable_bytes(std::span(Chunk));
            Prism::IoResult Read;
            if (Used_ > 0 || ReadTerminal_ || !NextLayer_)
                Read = TakePending(Buffer);
            else
            {
                auto Next = NextLayer_;
                Read = co_await Next->ReadSome(Buffer);
                if (Read.Failure.Failed() && !ReadTerminal_)
                    ReadTerminal_ = Read.Failure;
            }
            const auto Consumed = Detail::ConsumeServerHandshakeRead(RequestParser, Read, Chunk);
            if (!Consumed)
                co_return std::unexpected(Consumed.error());
            if (RequestParser.IsDone())
            {
                Buf_.assign(Chunk.begin() + *Consumed, Chunk.begin() + Read.Bytes);
                Used_ = Read.Bytes - *Consumed;
            }
        }

        const auto Parsed = RequestParser.Get();
        const auto Cmd = static_cast<Command>(Parsed.cmd);
        if ((Cmd == Command::Tcp && !EnableTcp) || (Cmd == Command::Udp && !EnableUdp) ||
            (Cmd == Command::Mux && !EnableMux))
        {
            co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::Unsupported));
        }

        RequestHeader RequestValue;
        RequestValue.Version = ProtocolVersion;
        RequestValue.Uuid = Parsed.uuid;
        RequestValue.Cmd = Cmd;
        RequestValue.Target = Parsed.dst;

        if (const auto* Authenticator = AuthOwner_.get())
        {
            auto AuthenticationResult =
                Authenticator->Authenticate(Prism::AuthenticationRequest{.AccountId = {},
                    .Identity = {},
                    .Credential = Prism::Account::CredentialView{Prism::Account::CredentialKind::Uuid,
                        std::as_bytes(std::span<const std::uint8_t>(RequestValue.Uuid))},
                    .Rate = {}});
            if (!AuthenticationResult && Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
            {
                auto Retry = [Owner = AuthOwner_, Uuid = RequestValue.Uuid]() -> Prism::AuthenticationResult
                {
                    return Owner->Authenticate(Prism::AuthenticationRequest{
                        .Credential = {Prism::Account::CredentialKind::Uuid,
                            std::as_bytes(std::span<const std::uint8_t>(Uuid))}});
                };
                AuthenticationResult = co_await Prism::Account::RetryAuthentication(std::move(Retry),
                    AuthenticationResult.error());
            }
            if (!AuthenticationResult)
            {
                if (AuthenticationResult.error().Code == Prism::Fault::Code::Canceled ||
                    Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
                    co_return std::unexpected(AuthenticationResult.error());
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }
            AuthLease_ = std::move(*AuthenticationResult);
            AccountId_ = AuthLease_.AccountId();
            Identity_ = std::string(AuthLease_.Identity());
        }

        // 发送 2 字节响应 [Version 0x00][Addons Length 0x00]
        const auto Resp = MakeResponse();
        if (auto* Raw = dynamic_cast<Prism::Transport::Reliable*>(NextLayer_.get()); Raw && Raw->IsOpen())
        {
            boost::system::error_code Error;
            const auto Written = co_await Net::async_write(Raw->NativeSocket(), Net::buffer(Resp),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error || Written != Resp.size())
            {
                if (Error)
                {
                    co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                }
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            }
        }
        else
        {
            const auto Written = co_await Prism::Protocol::Common::WriteAllIo(NextLayer_, Resp);
            if (Written.Failure.Failed())
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromIo(Written));
            }
        }

        Parsed_ = RequestValue;
        Handshaken_ = true;
        co_return RequestValue;
    }

} // namespace Prism::Vless
