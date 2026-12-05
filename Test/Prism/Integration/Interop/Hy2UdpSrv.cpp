/**
 * @file Hy2UdpSrv.cpp
 * @brief Hysteria2 认证后的 UDP 转发与活动排空互操作。
 */

#include "Hy2Support.hpp"

#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <algorithm>
#include <exception>
#include <memory>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Protocols/Http3/NativeSrv.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Hysteria2/Hysteria2.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>
#include <Prism/Protocols/Quic/Native.hpp>
#include "../../../TestSupport/Prism/QuicFact.hpp"

namespace Prism::Testing::Integration::Hysteria2::Interop
{
    using Udp = Net::ip::udp;

    namespace
    {
        using UdpNotifyChannel = Net::experimental::channel<void(boost::system::error_code)>;

        /** @brief 保存 UDP 场景的认证会话和认证完成通知。 */
        struct UdpEventRequest final
        {
            std::shared_ptr<Prism::Hysteria2::Http3Auth> AuthSession;
            std::shared_ptr<UdpNotifyChannel> Authenticated;
        };

        auto HandleUdpEvent(UdpEventRequest Request, Prism::Http3::ServerEvent Event)
            -> Net::awaitable<Prism::Http3::SessionAction>
        {
            if (auto *HttpRequest = std::get_if<Prism::Http3::RequestEvent>(&Event))
            {
                auto Response = Request.AuthSession->HandleRequest(std::move(*HttpRequest));
                if (Response)
                {
                    (void)Request.Authenticated->try_send(boost::system::error_code{});
                    co_return Prism::Http3::SessionAction(std::move(*Response));
                }
            }
            co_return Prism::Http3::SessionAction{};
        }

        /** @brief 持有 UDP 场景会话任务的完成通知、异常和结果。 */
        struct SessionOwner final
        {
            std::shared_ptr<UdpNotifyChannel> Done;
            std::shared_ptr<std::exception_ptr> Failure;
            std::shared_ptr<SessionRunResult> Result;
        };

        auto StartSession(Net::any_io_executor Executor,
                          std::shared_ptr<Prism::Http3::NativeSrv> Session)
            -> SessionOwner
        {
            SessionOwner Owner{
                std::make_shared<UdpNotifyChannel>(Executor, 1),
                std::make_shared<std::exception_ptr>(),
                std::make_shared<SessionRunResult>()};
            Net::co_spawn(
                Executor,
                Session->Run(),
                [Owner](std::exception_ptr ErrorValue, SessionRunResult Result)
                {
                    *Owner.Result = std::move(Result);
                    if (ErrorValue && !*Owner.Failure)
                    {
                        *Owner.Failure = ErrorValue;
                    }
                    (void)Owner.Done->try_send(boost::system::error_code{});
                });
            return Owner;
        }

        auto WaitSession(SessionOwner Owner)
            -> Net::awaitable<SessionRunResult>
        {
            boost::system::error_code ErrorCode;
            (void)co_await Owner.Done->async_receive(
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                throw std::system_error(ErrorCode);
            }
            if (*Owner.Failure)
            {
                std::rethrow_exception(*Owner.Failure);
            }
            co_return std::move(*Owner.Result);
        }

        /** @brief 保存排空 UDP 场景所需的会话、QUIC 和数据报对象。 */
        struct UdpDrainRequest final
        {
            std::shared_ptr<Prism::Http3::NativeSrv> Session;
            SessionOwner SessionState;
            std::shared_ptr<Prism::Quic::Server> QuicServer;
            Prism::Hysteria2::SharedDgram Datagram;
        };

        /** @brief 保存 UDP 服务端数据处理所需的选项与会话状态。 */
        struct UdpServerDataRequest final
        {
            Options OptionsValue;
            std::shared_ptr<Prism::Http3::NativeSrv> Session;
            SessionOwner SessionState;
            std::shared_ptr<Prism::Quic::Server> QuicServer;
            std::shared_ptr<UdpNotifyChannel> Authenticated;
        };

        /**
         * @brief 请求关闭数据报、HTTP/3 会话和 QUIC 服务端并等待收口。
         * @param Request 按值持有的会话状态、服务端和可选数据报。
         * @return 返回首个已记录失败；没有其他失败时返回会话结果，可能为 Canceled。
         * @note 数据报活动的 Drain 异常未在此处捕获。
         */
        auto DrainUdpSession(UdpDrainRequest Request)
            -> Net::awaitable<SessionRunResult>
        {
            Prism::Fault::Failure FirstFailure;
            if (Request.Datagram)
            {
                try
                {
                    const auto Closed = Request.Datagram->Close();
                    if (!Closed && FirstFailure.Succeeded()) FirstFailure = Closed.error();
                }
                catch (...)
                {
                    if (FirstFailure.Succeeded())
                        FirstFailure = Prism::Contract::InboundAdm::ExceptionFailure(
                            std::current_exception());
                }
            }
            try
            {
                const auto Closed = Request.Session->Close();
                if (!Closed && FirstFailure.Succeeded()) FirstFailure = Closed.error();
            }
            catch (...)
            {
                if (FirstFailure.Succeeded())
                    FirstFailure = Prism::Contract::InboundAdm::ExceptionFailure(
                        std::current_exception());
            }
            try
            {
                Request.QuicServer->Close();
            }
            catch (...)
            {
                if (FirstFailure.Succeeded())
                    FirstFailure = Prism::Contract::InboundAdm::ExceptionFailure(
                        std::current_exception());
            }
            SessionRunResult SessionResult;
            try
            {
                SessionResult = co_await WaitSession(Request.SessionState);
            }
            catch (...)
            {
                if (FirstFailure.Succeeded())
                {
                    FirstFailure = Prism::Contract::InboundAdm::ExceptionFailure(
                        std::current_exception());
                }
            }
            std::optional<SessionRunResult> QuicDrain;
            try
            {
                QuicDrain.emplace(co_await Request.QuicServer->Drain());
            }
            catch (...)
            {
                if (FirstFailure.Succeeded())
                {
                    FirstFailure = Prism::Contract::InboundAdm::ExceptionFailure(
                        std::current_exception());
                }
            }
            if (QuicDrain && !*QuicDrain && SessionResult && FirstFailure.Succeeded())
            {
                FirstFailure = QuicDrain->error();
            }
            if (!SessionResult && SessionResult.error().Code != Prism::Fault::Code::Canceled &&
                FirstFailure.Succeeded())
            {
                FirstFailure = SessionResult.error();
            }
            if (Request.Datagram)
            {
                const auto Activity = Request.Datagram->Activity();
                if (!Activity)
                {
                    if (FirstFailure.Succeeded())
                        FirstFailure = {Prism::Fault::Code::ResourceUnavailable};
                }
                else
                {
                    CaptureDrainFailure(FirstFailure,
                        co_await Activity->Drain());
                    if (!Activity->IsRetired() && FirstFailure.Succeeded())
                        FirstFailure = {Prism::Fault::Code::Blocked};
                }
            }
            try
            {
                CaptureDrainFailure(FirstFailure, co_await Request.Session->Drain());
            }
            catch (...)
            {
                if (FirstFailure.Succeeded())
                    FirstFailure = Prism::Contract::InboundAdm::ExceptionFailure(
                        std::current_exception());
            }
            if (FirstFailure.Failed()) co_return std::unexpected(FirstFailure);
            co_return SessionResult;
        }

        /**
         * @brief 等待认证，转发一个 UDP 数据报并返回目标的回复。
         * @param Request 按值持有的服务端、会话状态和认证通知。
         * @return 认证、收发及收口成功返回 0；检查失败返回 1，异常可向上传播。
         */
        auto RunUdpServerData(UdpServerDataRequest Request)
            -> Net::awaitable<int>
        {
            boost::system::error_code AuthError;
            auto AuthOperation = Request.Authenticated->async_receive(
                Net::redirect_error(Net::use_awaitable, AuthError));
            co_await std::move(AuthOperation);
            if (AuthError)
            {
                const auto DrainResult = co_await DrainUdpSession(
                    UdpDrainRequest{Request.Session, Request.SessionState, Request.QuicServer, {}});
                if (!DrainResult)
                {
                    ReportSessionRunFailure("Hysteria2 UDP session drain", DrainResult.error());
                }
                co_return 1;
            }

            auto Provider = Request.QuicServer->Datagram();
            if (!Provider)
            {
                const auto DrainResult = co_await DrainUdpSession(
                    UdpDrainRequest{Request.Session, Request.SessionState, Request.QuicServer, {}});
                if (!DrainResult)
                {
                    ReportSessionRunFailure("Hysteria2 UDP session drain", DrainResult.error());
                }
                co_return 1;
            }
            auto Dgram = std::make_shared<Prism::Hysteria2::Dgram<>>(
                std::make_shared<Prism::Quic::DgramLink>(std::move(Provider)));
            Prism::Hysteria2::Address Source;
            Prism::Hysteria2::DatagramPayload Payload;
            std::uint32_t SessionId = 0;
            auto ReceiveOperation = Dgram->AsyncReceiveFrom(Source, Payload, SessionId);
            const auto ReceiveError = co_await std::move(ReceiveOperation);
            auto SendError = Prism::Fault::Failure{};
            if (ReceiveError == Prism::Error::None)
            {
                auto TargetHost = Prism::Network::ParseHost(Source.Host);
                auto TargetAddress = std::optional<Net::ip::address>{};
                if (TargetHost)
                {
                    TargetAddress = Prism::Network::IpAddress(*TargetHost);
                }
                if (!TargetHost || !TargetAddress || Source.Port == 0)
                {
                    SendError = Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::BadAddress));
                }
                else
                {
                    const auto Executor = co_await Net::this_coro::executor;
                    Udp::socket TargetSocket(Executor);
                    boost::system::error_code TargetError;
                    if (TargetAddress->is_v4())
                    {
                        (void)TargetSocket.open(Udp::v4(), TargetError);
                    }
                    else
                    {
                        (void)TargetSocket.open(Udp::v6(), TargetError);
                    }
                    std::array<std::byte, 65536> Buffer{};
                    std::size_t Count = 0;
                    if (!TargetError)
                    {
                        (void)co_await TargetSocket.async_send_to(
                            Net::buffer(Payload.data(), Payload.size()),
                            Udp::endpoint(*TargetAddress, Source.Port),
                            Net::redirect_error(Net::use_awaitable, TargetError));
                    }
                    if (!TargetError)
                    {
                        Udp::endpoint ReplySource;
                        Count = co_await TargetSocket.async_receive_from(
                            Net::buffer(Buffer), ReplySource,
                            Net::redirect_error(Net::use_awaitable, TargetError));
                    }
                    if (!TargetError)
                    {
                        std::vector<std::uint8_t> Reply(Count);
                        std::transform(Buffer.begin(),
                            Buffer.begin() + static_cast<std::ptrdiff_t>(Count),
                            Reply.begin(), [](const std::byte Byte)
                            {
                                return std::to_integer<std::uint8_t>(Byte);
                            });
                        SendError = co_await Dgram->AsyncSendTo(
                            Source, std::span<const std::uint8_t>(Reply), SessionId);
                    }
                    else
                    {
                        SendError = Prism::Fault::FromNative(static_cast<std::error_code>(TargetError));
                        (void)TargetSocket.close(TargetError);
                    }
                }
            }
            if (ReceiveError != Prism::Error::None || SendError.Failed())
            {
                const auto DrainResult = co_await DrainUdpSession(
                    UdpDrainRequest{Request.Session, Request.SessionState, Request.QuicServer, Dgram});
                if (!DrainResult)
                {
                    ReportSessionRunFailure("Hysteria2 UDP session drain", DrainResult.error());
                }
                co_return 1;
            }
            const auto SessionResult = co_await DrainUdpSession(
                UdpDrainRequest{Request.Session, Request.SessionState, Request.QuicServer, Dgram});
            if (!SessionResult)
            {
                ReportSessionRunFailure("Hysteria2 UDP session", SessionResult.error());
                co_return 1;
            }
            std::printf("PASS: Prism Hysteria2 UDP authenticated echo (%zu bytes)\n", Payload.size());
            co_return 0;
        }
    }

    auto RunUdpServer(Options OptionsValue)
        -> Net::awaitable<int>
    {
        const auto Listen = SplitHostPort(OptionsValue.Address);
        if (!Listen)
        {
            std::fprintf(stderr, "FAIL: malformed Hysteria2 UDP listen address\n");
            co_return 2;
        }
        boost::system::error_code AddressError;
        const auto Address = Net::ip::make_address(Listen->Host, AddressError);
        if (AddressError)
        {
            std::fprintf(stderr, "FAIL: Hysteria2 UDP listen address is not an IP literal\n");
            co_return 2;
        }
        auto Tls = MakeServerTls();
        if (!Tls)
        {
            std::fprintf(stderr, "FAIL: cannot create Hysteria2 self-signed certificate\n");
            co_return 1;
        }

        const auto Executor = co_await Net::this_coro::executor;
        auto Socket = std::make_shared<Udp::socket>(Executor, Udp::endpoint(Address, Listen->Port));
        auto QuicServer = std::make_shared<Prism::Quic::Server>(Prism::Quic::ServerOptions{
            .Executor = Executor,
            .ProtocolExecutor = Executor,
            .Socket = Socket,
            .TlsContext = Tls,
            .Sender = Prism::Testing::Quic::MakeSender(Socket),
        });
        QuicServer->Start();
        std::printf("READY: Prism Hysteria2 UDP server on %s\n", OptionsValue.Address.c_str());
        std::fflush(stdout);
        const auto HandshakeOk = co_await WaitQuicHandshakeOrDrain(QuicServer);
        if (!HandshakeOk)
        {
            co_return 1;
        }

        auto Authenticated = std::make_shared<UdpNotifyChannel>(Executor, 1);
        const auto Auth = MakeAuthenticator(OptionsValue.Password);
        auto AuthSession = std::make_shared<Prism::Hysteria2::Http3Auth>(
            Prism::Hysteria2::Http3AuthSessionOptions{Executor, Auth.Authenticator});
        Prism::Http3::NativeServerSessionOptions SessionOptions;
        SessionOptions.Executor = Executor;
        const UdpEventRequest EventRequest{AuthSession, Authenticated};
        SessionOptions.OnEvent = [EventRequest](Prism::Http3::ServerEvent Event)
        {
            return HandleUdpEvent(EventRequest, std::move(Event));
        };
        SessionOptions.OpenUnidirectional = [QuicServer]() -> Net::awaitable<QuicStreamResult>
        {
            co_return co_await QuicServer->OpenUnidirectionalStream();
        };
        SessionOptions.AcceptUnidirectional = [QuicServer]() -> Net::awaitable<QuicStreamResult>
        {
            co_return co_await QuicServer->AcceptUnidirectionalStream();
        };
        SessionOptions.AcceptBidirectional = [QuicServer]() -> Net::awaitable<QuicStreamResult>
        {
            co_return co_await QuicServer->AcceptBidirectionalStream();
        };
        auto Session = std::make_shared<Prism::Http3::NativeSrv>(std::move(SessionOptions));
        auto SessionState = StartSession(Executor, Session);

        co_return co_await RunUdpServerData(
            UdpServerDataRequest{std::move(OptionsValue), Session, SessionState, QuicServer, Authenticated});
    }
}
