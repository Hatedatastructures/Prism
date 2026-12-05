#pragma once

/**
 * @file DgramHelp.hpp
 * @brief TrustTunnel HTTP/2 transport 测试共享队列与 ingress fixture。
 */

#include "TlsHelp.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <array>
#include <chrono>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Account/Account.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Protocols/Trusttunnel/Http2/Protocol.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/H2Carrier.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/ClientDrv.hpp>
#include <Prism/Protocols/Trusttunnel/IngressFac.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/Http2Accept.hpp>
#include <Prism/Protocols/Trusttunnel/Detail/Http2/Client.hpp>
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
#include <gtest/gtest.h>

#include "DgramKit.hpp"

namespace
{    /** @brief 组织真实 TLS 和 HTTP/2 握手、认证绑定及接入测试资源。 */
    struct WireAdmissionFixture final
    {
        /** @brief 保存客户端连接的 TLS、HTTP/2 状态、载体与失败结果。 */
        struct ClientConnection final
        {
            /** @brief 连接建立和后续操作保留的首个失败。 */
            Prism::Fault::Failure Failure{Prism::Fault::Code::IoError};
            /** @brief 客户端 TLS 握手使用的共享上下文。 */
            std::shared_ptr<Ssl::context> Tls;
            /** @brief 客户端 HTTP/2 驱动使用的共享状态。 */
            std::shared_ptr<Trusttunnel::Detail::Http2ClientState> State;
            /** @brief 握手成功后的共享测试传输。 */
            Prism::SharedIoCarrier Transport;
        };

        /** @brief 创建回环 TLS/HTTP2 acceptor、账户绑定和完成信号。 */
        WireAdmissionFixture()
            : Acceptor(IoContext, Tcp::endpoint(Tcp::v4(), 0)), ServerTls(Ssl::context::tlsv13_server),
              AuthA(MakeAuthFixture(Prism::AccountId{4101}, "wire-user:wire-password")),
              AuthB(MakeAuthFixture(Prism::AccountId{4102}, "other-user:other-password")),
              BindingA(Trusttunnel::MakeWireAuthBinding(
                  Trusttunnel::ServerConfig{"wire-user", "wire-password"}, AuthA.Authenticator)),
              BindingB(Trusttunnel::MakeWireAuthBinding(
                  Trusttunnel::ServerConfig{"other-user", "other-password"}, AuthB.Authenticator)),
              FactoryA(Trusttunnel::IngressOptions{BindingA}),
              FactoryB(Trusttunnel::IngressOptions{BindingB}),
              Done(std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
                  IoContext.get_executor(), 1)),
              TlsReady(LoadSelfSigned(ServerTls))
        {
            if (TlsReady)
            {
                SSL_CTX_set_alpn_select_cb(ServerTls.native_handle(), SelectH2, nullptr);
            }
        }

        /**
         * @brief 取得 acceptor 当前绑定的本机端口。
         * @return acceptor 本地端点端口。
         */
        [[nodiscard]] auto Port() const
            -> std::uint16_t
        {
            return Acceptor.local_endpoint().port();
        }

        /**
         * @brief 按连接序号返回客户端认证配置。
         * @param Index 零基连接序号；2 使用错误密码，其余使用同账户密码。
         * @return 本次客户端连接使用的用户名和密码。
         */
        [[nodiscard]] auto ConfigFor(const int Index) const
            -> Trusttunnel::ClientConfig
        {
            if (Index == 2)
                return Trusttunnel::ClientConfig{"wire-user", "wrong-password"};
            return Trusttunnel::ClientConfig{"wire-user", "wire-password"};
        }

        /**
         * @brief 接受一个原始 TCP 连接并包装为可靠载体。
         * @return 等待 accept 结束；成功返回共享载体，accept 失败时计数并返回空载体。
         */
        auto AcceptRaw()
            -> Net::awaitable<Prism::SharedIoCarrier>
        {
            boost::system::error_code AcceptError;
            auto Socket =
                co_await Acceptor.async_accept(Net::redirect_error(Net::use_awaitable, AcceptError));
            if (AcceptError)
            {
                ++Observation.ServerAcceptErrors;
                co_return Prism::SharedIoCarrier{};
            }
            co_return std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        }

        /**
         * @brief 顺序处理三个端到端连接场景。
         * @return 等待三次 accept 和对应连接处理结束；任一 accept 失败时提前结束。
         */
        auto RunServer()
            -> Net::awaitable<void>
        {
            for (int Index = 0; Index < 3; ++Index)
            {
                auto Raw = co_await AcceptRaw();
                if (!Raw)
                {
                    co_return;
                }
                co_await ServeConnection(Index, std::move(Raw));
            }
        }

        /**
         * @brief 按序号把原始连接交给同账户、跨账户或错误凭据处理路径。
         * @param Index 零基连接序号。
         * @param Raw 已接受并移入场景的共享原始传输。
         * @return 等待对应场景处理结束。
         */
        auto ServeConnection(const int Index, Prism::SharedIoCarrier Raw)
            -> Net::awaitable<void>
        {
            if (Index == 0)
            {
                co_await ServeWinner(std::move(Raw));
            }
            else if (Index == 1)
            {
                co_await ServeMismatched(std::move(Raw));
            }
            else
            {
                co_await ServeWrongBasic(std::move(Raw));
            }
        }

        /**
         * @brief 执行同账户 TLS、HTTP2、接入和双向数据验证。
         * @param Raw 已接受的共享原始传输。
         * @return 等待握手、接入、数据交换和驱动退休检查结束。
         */
        auto ServeWinner(Prism::SharedIoCarrier Raw)
            -> Net::awaitable<void>
        {
            auto Accepted = co_await Trusttunnel::AcceptHttp2(Trusttunnel::Http2AcceptRequest{
                std::move(Raw), ServerTls, BindingA});
            if (!Accepted)
            {
                Observation.SameHandshake = Accepted.error();
                co_return;
            }
            Observation.SameHandshake = {};
            Observation.SameTarget = Accepted->Target;
            auto Carrier = std::move(Accepted->Transport);
            auto Proof = std::dynamic_pointer_cast<Trusttunnel::AuthenticatedTransport>(Carrier);
            std::shared_ptr<Trusttunnel::Detail::CarrierLifecycle> Lifecycle;
            if (Proof)
            {
                Lifecycle = Trusttunnel::Detail::Http2Accept::GetLifecycleForTest(*Proof);
            }
            std::weak_ptr<const Trusttunnel::Detail::Http2DriverParameters> WeakDriverState;
            if (Lifecycle)
                WeakDriverState = Lifecycle->DriverState;
            auto Outcome = co_await FactoryA.Accept(
                Prism::Contract::StreamAcceptInput{.Inbound = std::move(Carrier),
                                                   .Metadata = {},
                                                   .Bytes = std::make_shared<Prism::Memory::BytePool>()});
            if (!Outcome)
            {
                Observation.SameAdmission = Outcome.error();
                co_return;
            }
            Observation.SameAdmission = {};
            {
                auto Plane = std::move(*Outcome);
                Observation.SameAccepted = true;
                Observation.SameStream = Plane.IsStream();
                Observation.SameAuthenticated = Plane.ProtocolAuthenticated;
                Observation.SameAccountId = Plane.AccountId;
                Observation.SameActiveDuring = AuthA.Record->Runtime()->ActiveConnections();
                auto* Stream = Plane.Stream();
                if (Stream && Stream->Transport)
                {
                    std::array<std::byte, WirePayload.size()> Request{};
                    const auto RequestBytes = std::span<const std::byte>(
                        reinterpret_cast<const std::byte*>(WirePayload.data()), WirePayload.size());
                    const auto PayloadRead = co_await ReadExact(Stream->Transport, Request);
                    Observation.ServerPayloadRead = PayloadRead && *PayloadRead;
                    if (!PayloadRead && Observation.ServerDataFailure.Succeeded())
                        Observation.ServerDataFailure = PayloadRead.error();
                    Observation.ServerPayloadEqual = Observation.ServerPayloadRead &&
                        std::memcmp(Request.data(), RequestBytes.data(), RequestBytes.size()) == 0;
                    const auto ResponseBytes = std::span<const std::byte>(
                        reinterpret_cast<const std::byte*>(WireResponse.data()), WireResponse.size());
                    const auto ResponseWritten = co_await WriteAll(Stream->Transport, ResponseBytes);
                    Observation.ServerResponseWritten = ResponseWritten && *ResponseWritten;
                    if (!ResponseWritten && Observation.ServerDataFailure.Succeeded())
                        Observation.ServerDataFailure = ResponseWritten.error();
                    if (Proof)
                    {
                        const auto HalfClose = co_await Proof->WriteShutdown();
                        Observation.ServerHalfClose = static_cast<bool>(HalfClose);
                        if (!HalfClose && Observation.ServerDataFailure.Succeeded())
                            Observation.ServerDataFailure = HalfClose.error();
                    }
                }
            }
            Observation.SameActiveAfter = AuthA.Record->Runtime()->ActiveConnections();
            Observation.DriverClosed = co_await WaitForDriverClosed(Proof);
            Observation.DriverStateExpired = WeakDriverState.expired();
            const auto Retirement = co_await DrainAuthenticatedCarrier(Proof);
            Observation.SameDrainSucceeded = Retirement.DrainSucceeded;
            Observation.SameRetired = Retirement.Retired;
        }

        /**
         * @brief 执行同服务器绑定但不同工厂账户的接入验证。
         * @param Raw 已接受的共享原始传输。
         * @return 等待握手、跨账户接入和退休检查结束。
         */
        auto ServeMismatched(Prism::SharedIoCarrier Raw)
            -> Net::awaitable<void>
        {
            auto Accepted = co_await Trusttunnel::AcceptHttp2(Trusttunnel::Http2AcceptRequest{
                std::move(Raw), ServerTls, BindingA});
            if (!Accepted)
            {
                Observation.CrossHandshake = Accepted.error();
                co_return;
            }
            Observation.CrossHandshake = {};
            auto Carrier = std::move(Accepted->Transport);
            auto Proof = std::dynamic_pointer_cast<Trusttunnel::AuthenticatedTransport>(Carrier);
            auto Outcome = co_await FactoryB.Accept(
                Prism::Contract::StreamAcceptInput{.Inbound = std::move(Carrier),
                                                   .Metadata = {},
                                                   .Bytes = std::make_shared<Prism::Memory::BytePool>()});
            Observation.CrossAdmission = {};
            if (!Outcome)
                Observation.CrossAdmission = Outcome.error();
            Observation.CrossActiveAfter = AuthB.Record->Runtime()->ActiveConnections();
            if (Proof)
            {
                Observation.CrossDriverClosed = co_await WaitForDriverClosed(Proof);
                const auto Retirement = co_await DrainAuthenticatedCarrier(Proof);
                Observation.CrossDrainSucceeded = Retirement.DrainSucceeded;
                Observation.CrossRetired = Retirement.Retired;
            }
        }

        /**
         * @brief 执行错误基本凭据的握手与退休验证。
         * @param Raw 已接受的共享原始传输。
         * @return 等待握手和可用载体的退休检查结束。
         */
        auto ServeWrongBasic(Prism::SharedIoCarrier Raw)
            -> Net::awaitable<void>
        {
            auto Accepted = co_await Trusttunnel::AcceptHttp2(Trusttunnel::Http2AcceptRequest{
                std::move(Raw), ServerTls, BindingA});
            if (!Accepted)
            {
                Observation.WrongHandshake = Accepted.error();
                co_return;
            }
            Observation.WrongHandshake = {};
            auto Carrier = std::move(Accepted->Transport);
            Observation.WrongTransport = static_cast<bool>(Carrier);
            if (Carrier)
            {
                auto Proof = std::dynamic_pointer_cast<Trusttunnel::AuthenticatedTransport>(Carrier);
                if (!Proof)
                {
                    Observation.WrongHandshake = {Prism::Fault::Code::NotSupported};
                    co_return;
                }
                const auto Retirement = co_await DrainAuthenticatedCarrier(Proof);
                if (Retirement.Failure.Failed())
                    Observation.WrongHandshake = Retirement.Failure;
                else if (!Retirement.Retired)
                    Observation.WrongHandshake = {Prism::Fault::Code::Blocked};
            }
        }

        /**
         * @brief 建立一次本机 TLS/HTTP2 客户端连接。
         * @param Index 零基连接序号，用于选择认证配置。
         * @return 等待连接建立结束，并返回上下文、状态、载体和首个失败。
         */
        auto OpenClient(const int Index)
            -> Net::awaitable<ClientConnection>
        {
            ClientConnection Result;
            Tcp::socket Socket(co_await Net::this_coro::executor);
            boost::system::error_code ConnectError;
            co_await Socket.async_connect(Tcp::endpoint(Net::ip::address_v4::loopback(), Port()),
                                          Net::redirect_error(Net::use_awaitable, ConnectError));
            if (ConnectError)
            {
                ++Observation.ClientConnectErrors;
                co_return Result;
            }
            auto Raw = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
            Result.Tls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
            Result.Tls->set_verify_mode(Ssl::verify_none);
            auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(Raw);
            if (!Prepared)
            {
                Result.Failure = Prepared.error();
                co_return Result;
            }
            auto Admission = std::move(*Prepared);
            auto Stream = co_await Trusttunnel::Detail::ConnectHttp2Tls(
                Trusttunnel::Detail::Http2TlsClientRequest{.Raw = std::move(Raw),
                                                           .SslContext = *Result.Tls,
                                                           .ServerName = "example.com"},
                Admission);
            if (!Stream)
            {
                Result.Failure = Stream.error();
                co_return Result;
            }
            auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(std::move(*Stream));
            auto Endpoint = co_await Prism::Transport::Encrypted::Activate(Encrypted);
            if (!Endpoint)
            {
                Result.Failure = co_await Admission.Retire(Endpoint.error());
                co_return Result;
            }
            Result.State = Trusttunnel::Detail::MakeHttp2ClientState(Encrypted, std::move(*Endpoint));
            const auto Tracked = Admission.Track(std::static_pointer_cast<Prism::IoCarrier>(Encrypted));
            if (!Tracked)
            {
                Result.Failure = co_await Admission.Retire(Tracked.error());
                co_return Result;
            }
            const auto DriverStart = Trusttunnel::Detail::StartHttp2ClientDriver(Result.State);
            if (DriverStart.Failed())
            {
                Result.Failure = co_await Trusttunnel::Detail::RetireHttp2ClientFactory(
                    Admission, Result.State, DriverStart);
                co_return Result;
            }
            Result.State->Session->SendSettings();
            const auto StreamResult = Result.State->Session->OpenStream(
                {{":method", "CONNECT"},
                 {":authority", "example.com:443"},
                 {"proxy-authorization",
                  Trusttunnel::BasicAuth(ConfigFor(Index).username, ConfigFor(Index).password)}},
                false);
            if (!StreamResult)
            {
                Result.Failure = co_await Admission.Retire(StreamResult.error());
                co_return Result;
            }
            const auto StreamId = *StreamResult;
            if (StreamId < 0)
            {
                Result.Failure =
                    co_await Admission.Retire(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                co_return Result;
            }
            Result.State->Transport->BindStream(StreamId);
            const auto Flushed = co_await Trusttunnel::Detail::FlushHttp2ClientFrames(Result.State);
            if (!Flushed)
            {
                Result.Failure = co_await Admission.Retire(Flushed.error());
                co_return Result;
            }
            boost::system::error_code ResponseError;
            const auto Accepted = co_await Result.State->Response->async_receive(
                Net::redirect_error(Net::use_awaitable, ResponseError));
            if (ResponseError)
            {
                Result.Failure = Prism::Fault::FromNative(static_cast<std::error_code>(ResponseError));
            }
            else if (!Accepted)
            {
                Result.Failure = Accepted.error();
            }
            else
            {
                Result.Failure = {};
            }
            if (Result.Failure.Succeeded() && !ResponseError && Accepted)
            {
                Admission.Release();
                Result.Transport = Result.State->Transport;
            }
            else
            {
                Result.Failure = co_await Admission.Retire(Result.Failure);
            }
            co_return Result;
        }

        /**
         * @brief 关闭客户端状态并等待其排空与退休。
         * @param Connection 要关闭并更新失败结果的客户端连接。
         * @return 等待状态关闭、排空和退休检查结束。
         */
        auto CloseClient(ClientConnection& Connection)
            -> Net::awaitable<void>
        {
            if (!Connection.State)
                co_return;
            const auto Closed = Connection.State->Close();
            if (!Closed && Connection.Failure.Succeeded())
                Connection.Failure = Closed.error();
            const auto Drained = co_await Connection.State->Drain();
            if (!Drained && Connection.Failure.Succeeded())
                Connection.Failure = Drained.error();
            if (!Connection.State->IsRetired() && Connection.Failure.Succeeded())
                Connection.Failure = {Prism::Fault::Code::Blocked};
        }

        /**
         * @brief 在同账户连接上执行载荷、半关闭、响应和 TLS 收尾。
         * @param Connection 要消费并更新的客户端连接。
         * @return 等待数据交换与关闭结束。
         */
        auto ConsumeWinner(ClientConnection& Connection)
            -> Net::awaitable<void>
        {
            Observation.ClientSame = Connection.Failure;
            if (Connection.Failure.Failed() || !Connection.Transport || !Connection.State)
            {
                co_await CloseClient(Connection);
                Observation.ClientSame = Connection.Failure;
                co_return;
            }
            const auto RequestBytes = std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(WirePayload.data()), WirePayload.size());
            const auto PayloadWritten = co_await WriteAll(Connection.Transport, RequestBytes);
            Observation.ClientPayloadWritten = PayloadWritten && *PayloadWritten;
            if (!PayloadWritten && Observation.ClientDataFailure.Succeeded())
                Observation.ClientDataFailure = PayloadWritten.error();
            const auto FinishResult = co_await Connection.Transport->WriteShutdown();
            Observation.ClientHalfClose = static_cast<bool>(FinishResult);
            if (!FinishResult && Observation.ClientDataFailure.Succeeded())
                Observation.ClientDataFailure = FinishResult.error();
            std::array<std::byte, WireResponse.size()> ResponseBuffer{};
            const auto ResponseBytes = std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(WireResponse.data()), WireResponse.size());
            const auto ResponseRead = co_await ReadExact(Connection.Transport, ResponseBuffer);
            Observation.ClientResponseRead = ResponseRead && *ResponseRead;
            if (!ResponseRead && Observation.ClientDataFailure.Succeeded())
                Observation.ClientDataFailure = ResponseRead.error();
            Observation.ClientResponseEqual = Observation.ClientResponseRead &&
                std::memcmp(ResponseBuffer.data(), ResponseBytes.data(), ResponseBytes.size()) == 0;
            std::array<std::byte, 1> EndStreamBuffer{};
            const auto EndStream = co_await Connection.Transport->ReadSome(EndStreamBuffer);
            Observation.ClientResponseEndStream =
                EndStream.Bytes == 0U && EndStream.Failure.Code == Prism::Fault::Code::Eof;
            const auto TlsCloseNotify = co_await Connection.State->Wire->ShutdownWrite();
            Observation.ClientTlsCloseNotify = static_cast<bool>(TlsCloseNotify);
            if (!TlsCloseNotify && Observation.ClientDataFailure.Succeeded())
                Observation.ClientDataFailure = TlsCloseNotify.error();
            co_await CloseClient(Connection);
            Observation.ClientSame = Connection.Failure;
        }

        /**
         * @brief 关闭跨账户客户端连接并记录结果。
         * @param Connection 要关闭并记录的客户端连接。
         * @return 等待客户端关闭和排空结束。
         */
        auto ConsumeMismatched(ClientConnection& Connection)
            -> Net::awaitable<void>
        {
            co_await CloseClient(Connection);
            Observation.ClientCross = Connection.Failure;
            co_return;
        }

        /**
         * @brief 关闭错误凭据客户端连接并记录传输与失败结果。
         * @param Connection 要关闭并记录的客户端连接。
         * @return 等待客户端关闭和排空结束。
         */
        auto ConsumeWrongBasic(ClientConnection& Connection)
            -> Net::awaitable<void>
        {
            Observation.WrongTransport =
                Observation.WrongTransport || static_cast<bool>(Connection.Transport);
            co_await CloseClient(Connection);
            Observation.ClientWrong = Connection.Failure;
            co_return;
        }

        /**
         * @brief 建立并消费指定序号的客户端连接。
         * @param Index 零基连接序号。
         * @return 等待该连接的建立、场景消费和关闭结束。
         */
        auto RunClientConnection(const int Index)
            -> Net::awaitable<void>
        {
            auto Connection = co_await OpenClient(Index);
            if (Index == 0)
            {
                co_await ConsumeWinner(Connection);
            }
            else if (Index == 1)
            {
                co_await ConsumeMismatched(Connection);
            }
            else
            {
                co_await ConsumeWrongBasic(Connection);
            }
        }

        /**
         * @brief 顺序运行三个客户端连接场景。
         * @return 等待三个客户端连接全部完成。
         */
        auto RunClient()
            -> Net::awaitable<void>
        {
            for (int Index = 0; Index < 3; ++Index)
            {
                co_await RunClientConnection(Index);
            }
        }

        /**
         * @brief 等待完成信号或五秒定时器先到期。
         * @return 定时器先到期时记录超时、关闭 acceptor 并停止 I/O，随后结束。
         */
        auto Watchdog()
            -> Net::awaitable<void>
        {
            Net::steady_timer Timer(co_await Net::this_coro::executor);
            Timer.expires_after(std::chrono::seconds(5));
            boost::system::error_code DoneError;
            boost::system::error_code TimerError;
            auto DoneWait = Done->async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
            auto TimerWait = Timer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
            const auto Result = co_await (std::move(DoneWait) || std::move(TimerWait));
            if (Result.index() == 1 && !TimerError)
            {
                Observation.TimedOut = true;
                Acceptor.close();
                IoContext.stop();
            }
        }

        /**
         * @brief 记录协程完成异常并在两个任务都完成时通知 watchdog。
         * @param ErrorValue 协程完成回调交付的异常。
         */
        auto Complete(std::exception_ptr ErrorValue)
            -> void
        {
            if (ErrorValue && !Failure)
            {
                Failure = std::move(ErrorValue);
            }
            ++Completed;
            if (Completed == 2)
            {
                (void)Done->try_send(boost::system::error_code{});
            }
        }

        /** @brief 服务端和客户端协程共用的 I/O 上下文。 */
        Net::io_context IoContext;
        /** @brief 绑定本机临时端口的 TCP acceptor。 */
        Tcp::acceptor Acceptor;
        /** @brief 服务端 TLS 握手使用的上下文。 */
        Ssl::context ServerTls;
        /** @brief 同账户认证夹具。 */
        AuthFixture AuthA;
        /** @brief 跨账户认证夹具。 */
        AuthFixture AuthB;
        /** @brief 服务端同账户 wire 认证绑定。 */
        Trusttunnel::SharedWireAuthBinding BindingA;
        /** @brief 服务端跨账户 wire 认证绑定。 */
        Trusttunnel::SharedWireAuthBinding BindingB;
        /** @brief 使用同账户绑定的接入工厂。 */
        Trusttunnel::IngressFac FactoryA;
        /** @brief 使用跨账户绑定的接入工厂。 */
        Trusttunnel::IngressFac FactoryB;
        /** @brief 三个场景共享的接入观察结果。 */
        WireAdmissionObservation Observation;
        /** @brief 服务端和客户端任务都完成时发送的信号。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Done;
        /** @brief 服务端 TLS 证书和私钥是否装载成功。 */
        bool TlsReady{false};
        /** @brief 协程完成回调捕获的首个异常。 */
        std::exception_ptr Failure;
        /** @brief 已收到完成回调的任务数量。 */
        int Completed{0};
    };
    /** @brief 将协程完成异常交给接入夹具；夹具须活到回调执行。 */
    struct WireCompletion final
    {
        /** @brief 接收协程完成异常并触发任务完成计数的夹具。 */
        WireAdmissionFixture* Fixture;

        /**
         * @brief 将 co_spawn 完成异常交给接入夹具。
         * @param Failure 协程完成回调交付的异常。
         */
        auto operator()(std::exception_ptr Failure)
            -> void
        {
            Fixture->Complete(std::move(Failure));
        }
    };

} // namespace
