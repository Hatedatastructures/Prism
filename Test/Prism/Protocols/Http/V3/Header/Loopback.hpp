/**
 * @file Loopback.hpp
 * @brief HTTP/3 真实环回连接、编解码请求和关闭验收。
 */
#pragma once

#include <Prism/Protocols/Http/V3/Detail/NativeClient.hpp>
#include <Prism/Protocols/Http/V3/NativeClient.hpp>
#include <Prism/Protocols/Http/V3/NativeServer.hpp>
#include <Prism/Protocols/Transport/Quic/EngLoop/LoopHelp.hpp>
#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace Prism::Http3::Detail
{
    /** @brief 为测试访问客户端响应完成等待操作。 */
    struct Http3ReadLoopTestAccess final
    {
        /**
         * @brief 等待客户端响应读取完成。
         * @param Owner 借用的客户端 owner，须保持有效至等待结束。
         * @return 等待响应完成；失败时返回读取错误。
         */
        [[nodiscard]] static auto AwaitResponseDone(CliOwner& Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Owner.AwaitResponseDone();
        }
    };
} // namespace Prism::Http3::Detail

namespace
{
    /** @brief 回环测试使用的 HTTP/3 命名空间。 */
    namespace Http3 = Prism::Http3;
    /** @brief 回环测试使用的 QUIC 命名空间。 */
    namespace Quic = Prism::Quic;
    /** @brief 回环测试使用的 UDP 协议类型。 */
    using Udp = Net::ip::udp;
    /** @brief 通知服务端运行结束的通道类型。 */
    using RunSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 请求和响应中测试字段的数量。 */
    constexpr std::size_t HeaderFieldCount = 4U;
    /** @brief 每个测试字段值的字节数。 */
    constexpr std::size_t HeaderValueBytes = 14U * 1024U;
    /** @brief 回环交换允许等待的时长。 */
    constexpr auto ExchangeTimeout = std::chrono::seconds(90);

    /** @brief 持有回环测试的服务端和客户端 TLS 上下文。 */
    struct H3TlsBundle final
    {
        /** @brief 服务端 TLS 上下文。 */
        std::shared_ptr<Net::ssl::context> Server;
        /** @brief 客户端 TLS 上下文。 */
        std::shared_ptr<Net::ssl::context> Client;
    };

    /**
     * @brief 创建并配置回环两端的 TLS 上下文。
     * @return 持有服务端和客户端上下文的共享对象。
     */
    [[nodiscard]] auto MakeH3TlsBundle()
        -> std::shared_ptr<H3TlsBundle>
    {
        auto Bundle = std::make_shared<H3TlsBundle>(
            H3TlsBundle{std::make_shared<Net::ssl::context>(Net::ssl::context::tlsv13_server),
                std::make_shared<Net::ssl::context>(Net::ssl::context::tlsv13_client)});
        ConfigureH3Tls(*Bundle->Server, *Bundle->Client);
        return Bundle;
    }

    /**
     * @brief 生成指定长度和标记的测试字段值。
     * @param Marker 字段值的首字符。
     * @param Index 控制其余字符的序号。
     * @return 生成的测试字段值。
     */
    [[nodiscard]] auto MakeHeaderValue(const char Marker, const std::size_t Index)
        -> std::string
    {
        std::string Value(HeaderValueBytes, Marker);
        for (std::size_t Position = 1U; Position < Value.size(); ++Position)
        {
            const auto Pattern = (Position * 131U + Index * 17U) % 90U;
            Value[Position] = static_cast<char>(0x21U + Pattern);
        }
        return Value;
    }

    /**
     * @brief 组合测试字段名前缀和序号。
     * @param Prefix 调用期间借用的字段名前缀。
     * @param Index 要追加的序号。
     * @return 组合后的字段名称。
     */
    [[nodiscard]] auto BenchFieldName(const std::string_view Prefix, const std::size_t Index)
        -> std::string
    {
        return std::string(Prefix) + std::to_string(Index);
    }

    /**
     * @brief 借用头字段名称。
     * @param Field 包含名称的字段。
     * @return 指向字段名称的视图；字段变更或销毁时可能失效。
     */
    [[nodiscard]] auto FieldName(const Http3::Qpack::HeaderField& Field)
        -> std::string_view
    {
        return std::string_view(Field.Name.data(), Field.Name.size());
    }

    /**
     * @brief 借用头字段值。
     * @param Field 包含值的字段。
     * @return 指向字段值的视图；字段变更或销毁时可能失效。
     */
    [[nodiscard]] auto FieldValue(const Http3::Qpack::HeaderField& Field)
        -> std::string_view
    {
        return std::string_view(Field.value.data(), Field.value.size());
    }

    /**
     * @brief 向头部追加字段，失败时抛出异常。
     * @param[in,out] Headers 接收新字段的头部。
     * @param Name 调用期间借用的字段名。
     * @param Value 调用期间借用的字段值。
     */
    auto RequireAppend(Http3::HeaderBlock& Headers, const std::string_view Name, const std::string_view Value)
        -> void
    {
        if (!Headers.TryAppend(Name, Value))
        {
            throw std::runtime_error("HTTP/3 benchmark header append failed");
        }
    }

    /**
     * @brief 生成带测试字段的 HTTP/3 请求头。
     * @param Index 请求路径和字段内容使用的序号。
     * @return 包含测试字段和结束标志的请求头。
     */
    [[nodiscard]] auto MakeRequest(const std::size_t Index)
        -> Http3::RequestHead
    {
        auto Owner = std::make_shared<Prism::Memory::SessionResource<>>();
        Http3::HeaderBlock Headers(Owner);
        const auto Path = "/bench/" + std::to_string(Index);
        RequireAppend(Headers, ":method", "GET");
        RequireAppend(Headers, ":scheme", "https");
        RequireAppend(Headers, ":authority", "bench.local");
        RequireAppend(Headers, ":path", Path);
        RequireAppend(Headers, "content-length", "0");
        for (std::size_t FieldIndex = 0U; FieldIndex < HeaderFieldCount; ++FieldIndex)
        {
            RequireAppend(Headers, BenchFieldName("x-prism-bench-request-", FieldIndex),
                MakeHeaderValue(static_cast<char>('Q' + FieldIndex), Index + FieldIndex));
        }
        return Http3::RequestHead(std::move(Headers), true);
    }

    /**
     * @brief 检查指定前缀的测试字段及其值长度。
     * @param Headers 调用期间借用的头部。
     * @param Prefix 调用期间借用的字段名前缀。
     * @return 全部字段存在且长度符合要求时返回 true，否则返回 false。
     */
    [[nodiscard]] auto HasBenchHeaders(const Http3::HeaderBlock& Headers, const std::string_view Prefix)
        -> bool
    {
        for (std::size_t FieldIndex = 0U; FieldIndex < HeaderFieldCount; ++FieldIndex)
        {
            const auto Name = BenchFieldName(Prefix, FieldIndex);
            const auto Found = std::ranges::any_of(Headers.Fields, [&Name](const auto& Field)
                { return FieldName(Field) == Name && FieldValue(Field).size() == HeaderValueBytes; });
            if (!Found)
            {
                return false;
            }
        }
        return true;
    }

    /** @brief 保存 HTTP/3 回环服务端的连接、任务和结果。 */
    struct ServerState final
    {
        /**
         * @brief 创建服务端状态及运行结束通知通道。
         * @param ExecutorValue 服务端状态使用的执行器。
         */
        explicit ServerState(const Net::any_io_executor ExecutorValue)
            : Executor(std::move(ExecutorValue)), Done(Executor, 1U)
        {
        }

        /** @brief 驱动服务端会话的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 服务端运行完成时发送的通知。 */
        RunSignal Done;
        /** @brief 服务端 QUIC 连接。 */
        std::shared_ptr<Quic::Server> Connection;
        /** @brief 服务端 HTTP/3 会话。 */
        std::shared_ptr<Http3::NativeSrv> Session;
        /** @brief 运行完成回调收到的异常。 */
        std::exception_ptr Exception;
        /** @brief 运行完成时收到的非取消失败。 */
        std::optional<Prism::Fault::Failure> Failure;
        /** @brief 已收到的请求数。 */
        std::size_t Requests{0U};
        /** @brief 测试字段检查未通过的请求数。 */
        std::size_t MalformedRequests{0U};
        /** @brief 服务端运行完成回调是否已执行。 */
        bool RunCompleted{false};
    };

    /**
     * @brief 处理服务端事件并为请求生成测试响应。
     * @param Observer 服务端状态的弱引用。
     * @param Event 按值接收的服务端事件。
     * @return 等待事件处理；请求返回响应，状态已销毁或其他事件返回空动作。
     */
    auto HandleServerEvent(std::weak_ptr<ServerState> Observer, Http3::ServerEvent Event)
        -> Net::awaitable<Http3::SessionAction>
    {
        const auto State = Observer.lock();
        if (!State)
            co_return Http3::SessionAction{};
        if (auto* Request = std::get_if<Http3::RequestEvent>(&Event))
        {
            ++State->Requests;
            const bool Valid = HasBenchHeaders(Request->Head.Headers, "x-prism-bench-request-");
            if (!Valid)
            {
                ++State->MalformedRequests;
            }
            auto Owner = std::make_shared<Prism::Memory::SessionResource<>>();
            Http3::HeaderBlock Headers(Owner);
            RequireAppend(Headers, "content-length", "0");
            for (std::size_t FieldIndex = 0U; FieldIndex < HeaderFieldCount; ++FieldIndex)
            {
                RequireAppend(Headers, BenchFieldName("x-prism-bench-response-", FieldIndex),
                    MakeHeaderValue(static_cast<char>('R' + FieldIndex), State->Requests + FieldIndex));
            }
            co_return Http3::SessionAction(
                Http3::ResponseHead{Request->StreamId, 200, std::move(Headers), true});
        }
        co_return Http3::SessionAction{};
    }

    /**
     * @brief 为回环 QUIC 连接创建 HTTP/3 服务端会话。
     * @param State 提供执行器、连接和事件处理的服务端状态。
     * @return 新建的服务端会话。
     */
    [[nodiscard]] auto MakeServerSession(const std::shared_ptr<ServerState>& State)
        -> std::shared_ptr<Http3::NativeSrv>
    {
        Http3::NativeServerSessionOptions Options;
        Options.Executor = State->Executor;
        Options.Http.MemoryResource = Prism::Memory::CurrentResource();
        const auto Transport = std::weak_ptr<Quic::Server>(State->Connection);
        Options.OpenUnidirectional =
            [Transport]() -> Net::awaitable<std::expected<Quic::SharedStreamProvider, Prism::Fault::Failure>>
        {
            auto Connection = Transport.lock();
            if (!Connection)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return co_await Connection->OpenUnidirectionalStream();
        };
        Options.AcceptUnidirectional =
            [Transport]() -> Net::awaitable<std::expected<Quic::SharedStreamProvider, Prism::Fault::Failure>>
        {
            auto Connection = Transport.lock();
            if (!Connection)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return co_await Connection->AcceptUnidirectionalStream();
        };
        Options.AcceptBidirectional =
            [Transport]() -> Net::awaitable<std::expected<Quic::SharedStreamProvider, Prism::Fault::Failure>>
        {
            auto Connection = Transport.lock();
            if (!Connection)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return co_await Connection->AcceptBidirectionalStream();
        };
        Options.OnEvent = [Observer = std::weak_ptr<ServerState>(State)](Http3::ServerEvent Event)
        { return HandleServerEvent(Observer, std::move(Event)); };
        Options.MaxConcurrentStreams = 64U;
        return std::make_shared<Http3::NativeSrv>(std::move(Options));
    }

    /**
     * @brief 保存服务端运行结果并通知等待者。
     * @param State 接收运行结果的服务端状态。
     * @param Error 运行协程抛出的异常，可为空。
     * @param RunResult 运行返回的结果；取消不会记为失败。
     */
    auto CompleteServerSession(const std::shared_ptr<ServerState>& State, std::exception_ptr Error,
        std::expected<void, Prism::Fault::Failure> RunResult) noexcept
        -> void
    {
        State->RunCompleted = true;
        if (Error)
        {
            State->Exception = std::move(Error);
        }
        else if (!RunResult && RunResult.error().Code != Prism::Fault::Code::Canceled)
        {
            State->Failure = RunResult.error();
        }
        (void)State->Done.try_send(boost::system::error_code{});
    }

    /**
     * @brief 创建并启动唯一的 HTTP/3 服务端会话。
     * @param State 接收会话并用于驱动运行任务的状态。
     * @return 启动成功时返回成功；已有会话时返回 Blocked。
     * @note 提交任务抛异常时会释放会话并向上传播。
     */
    auto EstablishServerSession(const std::shared_ptr<ServerState>& State)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (State->Session)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        State->Session = MakeServerSession(State);
        try
        {
            Net::co_spawn(State->Executor, State->Session->Run(),
                [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> RunResult)
                { CompleteServerSession(State, std::move(Error), std::move(RunResult)); });
        }
        catch (...)
        {
            State->Session.reset();
            throw;
        }
        return {};
    }

    /** @brief 管理 HTTP/3 回环测试的客户端和服务端。 */
    struct Loopback final
    {
        /**
         * @brief 创建回环两端的 TLS、UDP、QUIC 和 HTTP/3 资源。
         * @param Io 驱动回环操作的事件循环。
         * @param TlsBundle 可复用的 TLS 上下文；为空时新建并配置。
         */
        explicit Loopback(Net::io_context& Io, std::shared_ptr<H3TlsBundle> TlsBundle = {})
            : State(std::make_shared<ServerState>(Io.get_executor()))
        {
            if (TlsBundle)
            {
                ServerTls = TlsBundle->Server;
            }
            else
            {
                ServerTls = std::make_shared<Net::ssl::context>(Net::ssl::context::tlsv13_server);
            }
            if (TlsBundle)
            {
                ClientTls = TlsBundle->Client;
            }
            else
            {
                ClientTls = std::make_shared<Net::ssl::context>(Net::ssl::context::tlsv13_client);
            }
            if (!TlsBundle)
            {
                ConfigureH3Tls(*ServerTls, *ClientTls);
            }
            ServerSocket =
                std::make_shared<Udp::socket>(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0U));
            ClientSocket =
                std::make_shared<Udp::socket>(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0U));

            Quic::ServerOptions ServerOptions;
            ServerOptions.Executor = Io.get_executor();
            ServerOptions.ProtocolExecutor = Io.get_executor();
            ServerOptions.Socket = ServerSocket;
            ServerOptions.Sender = Prism::Testing::Quic::MakeSender(ServerSocket);
            ServerOptions.TlsContext = ServerTls;
            ServerOptions.ExpectedAlpn = "h3";
            ServerOptions.MaxStreams = 64U;
            ServerOptions.MaxDatagrams = 64U;
            ServerOptions.OnEstablished = [Observer = std::weak_ptr<ServerState>(State)](
                                              std::string) -> std::expected<void, Prism::Fault::Failure>
            {
                if (const auto State = Observer.lock())
                    return EstablishServerSession(State);
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            };
            Server = std::make_shared<Quic::Server>(ServerOptions);
            State->Connection = Server;

            Client = std::make_shared<Quic::Client>(Quic::ClientOptions{.Executor = Io.get_executor(),
                .ProtocolExecutor = Io.get_executor(),
                .Socket = ClientSocket,
                .Peer = ServerSocket->local_endpoint(),
                .TlsContext = ClientTls,
                .ServerName = "localhost"});
            Session = std::make_shared<Http3::Detail::CliOwner>(
                Http3::NativeClientSessionOptions{Io.get_executor(), Client, {}, 64U});
        }

        /** @brief 尚未物理退休时尝试关闭回环资源。 */
        ~Loopback() noexcept
        {
            if (!PhysicallyRetired)
                Close();
        }

        /** @brief 尝试关闭会话和连接；各次关闭抛出的异常被忽略。 */
        auto Close() noexcept
            -> void
        {
            const auto SubmitClose = [](auto Operation) noexcept
            {
                try
                {
                    Operation();
                }
                catch (...)
                {
                }
            };
            if (Session)
                SubmitClose([this] { (void)Session->Close(); });
            if (State->Session)
                SubmitClose([this] { (void)State->Session->Close(); });
            if (Client)
                SubmitClose([this] { Client->Close(); });
            if (Server)
                SubmitClose([this] { Server->Close(); });
        }

        /** @brief 服务端 TLS 上下文。 */
        std::shared_ptr<Net::ssl::context> ServerTls;
        /** @brief 客户端 TLS 上下文。 */
        std::shared_ptr<Net::ssl::context> ClientTls;
        /** @brief 绑定到本地临时端口的服务端 UDP socket。 */
        std::shared_ptr<Udp::socket> ServerSocket;
        /** @brief 绑定到本地临时端口的客户端 UDP socket。 */
        std::shared_ptr<Udp::socket> ClientSocket;
        /** @brief 服务端会话运行状态。 */
        std::shared_ptr<ServerState> State;
        /** @brief 回环服务端 QUIC 连接。 */
        std::shared_ptr<Quic::Server> Server;
        /** @brief 回环客户端 QUIC 连接。 */
        std::shared_ptr<Quic::Client> Client;
        /** @brief 客户端 HTTP/3 会话。 */
        std::shared_ptr<Http3::Detail::CliOwner> Session;
        /** @brief 两端会话和连接是否均已物理退休。 */
        bool PhysicallyRetired{false};
    };

    /** @brief 记录一次请求与响应的头部字节数。 */
    struct ExchangeResult final
    {
        /** @brief 请求头的字节数。 */
        std::size_t RequestHeaderBytes{0U};
        /** @brief 响应头的字节数。 */
        std::size_t ResponseHeaderBytes{0U};
    };

    /**
     * @brief 发送一个请求并校验响应头。
     * @param Session 借用的客户端会话句柄，须保持有效至协程结束。
     * @param Index 请求路径和字段内容使用的序号。
     * @return 等待交换完成；成功返回头部字节数，发送或校验失败时返回错误。
     */
    auto SendRequestOnce(const std::shared_ptr<Http3::Detail::CliOwner>& Session, const std::size_t Index)
        -> Net::awaitable<std::expected<ExchangeResult, Prism::Fault::Failure>>
    {
        auto Request = MakeRequest(Index);
        const auto RequestBytes = Request.Headers.ByteSize();
        auto Response = co_await Session->SendRequest(std::move(Request));
        if (!Response)
        {
            co_return std::unexpected(Response.error());
        }
        const bool HasExpectedHeader = HasBenchHeaders(Response->Headers, "x-prism-bench-response-");
        if (Response->Status != 200U || !HasExpectedHeader)
        {
            std::fprintf(stderr,
                "T188_HTTP3_VALIDATION status=%u fin=%d expected_header=%d fields=%zu "
                "header_bytes=%zu stream_id=%lld\n",
                static_cast<unsigned int>(Response->Status), static_cast<int>(Response->Fin),
                static_cast<int>(HasExpectedHeader), Response->Headers.Fields.size(),
                Response->Headers.ByteSize(), static_cast<long long>(Response->StreamId));
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        }
        co_return ExchangeResult{RequestBytes, Response->Headers.ByteSize()};
    }

    /**
     * @brief 启动两端并等待 QUIC 握手。
     * @param Fixture 借用的回环夹具，须保持有效至协程结束。
     * @return 等待两端握手结束；握手失败或服务端会话缺失时抛出异常。
     */
    auto PrepareConnection(Loopback& Fixture)
        -> Net::awaitable<void>
    {
        Fixture.Server->Start();
        Fixture.Client->Start();
        const auto Handshake = co_await (Fixture.Client->WaitHandshake() && Fixture.Server->WaitHandshake());
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake) || !Fixture.State->Session)
        {
            throw std::runtime_error("HTTP/3 loopback QUIC handshake failed");
        }
    }

    /** @brief 记录回环连接的请求统计和排空结果。 */
    struct ConnectionDrainResult final
    {
        /** @brief 服务端收到的请求数。 */
        std::size_t ServerRequests{0U};
        /** @brief 测试字段检查未通过的请求数。 */
        std::size_t MalformedRequests{0U};
        /** @brief 关闭前状态、排空及物理退休检查是否均成功。 */
        bool Clean{false};
    };

    /**
     * @brief 请求关闭环回两端并等待各层排空。
     * @param Fixture 借用的环回夹具，须保持有效至协程结束。
     * @return 等待排空尝试后返回请求计数和综合收口结果。
     */
    auto DrainConnection(Loopback& Fixture)
        -> Net::awaitable<ConnectionDrainResult>
    {
        const auto ClientSession = Fixture.Session;
        const auto ServerSession = Fixture.State->Session;
        const bool PreCloseHealthy = !Fixture.State->Exception && !Fixture.State->Failure;
        if (!PreCloseHealthy)
        {
            unsigned int FailureCode = 0U;
            if (Fixture.State->Failure)
            {
                FailureCode = static_cast<unsigned int>(Fixture.State->Failure->Code);
            }
            std::fprintf(stderr,
                "T188_HTTP3_PRECLOSE exception=%d failure_code=%u server_requests=%zu malformed=%zu\n",
                static_cast<int>(static_cast<bool>(Fixture.State->Exception)), FailureCode,
                Fixture.State->Requests, Fixture.State->MalformedRequests);
        }
        Fixture.Close();
        const auto ClientDrain = co_await ClientSession->Drain();
        auto ServerDrain = std::expected<void, Prism::Fault::Failure>{};
        if (ServerSession)
        {
            ServerDrain = co_await ServerSession->Drain();
        }
        const auto ClientConnectionDrain = co_await Fixture.Client->Drain();
        const auto ConnectionDrain = co_await Fixture.Server->Drain();
        if (ServerSession && !Fixture.State->RunCompleted)
        {
            boost::system::error_code Error;
            co_await Fixture.State->Done.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        }
        const bool ServerRetired = ServerSession && ServerSession->IsRetired();
        const bool ServerRunSucceeded =
            Fixture.State->RunCompleted && !Fixture.State->Exception && !Fixture.State->Failure;
        const bool NativeRetired = Fixture.Client->IsRetired() && Fixture.Server->IsRetired();
        Fixture.PhysicallyRetired = NativeRetired && ClientSession->IsRetired() && ServerRetired;
        const auto Clean = PreCloseHealthy && ClientDrain && ServerDrain && ClientConnectionDrain &&
            ConnectionDrain && ServerRunSucceeded && Fixture.PhysicallyRetired;
        if (!Clean)
        {
            unsigned int ClientDrainCode = 0U;
            if (!ClientDrain)
            {
                ClientDrainCode = static_cast<unsigned int>(ClientDrain.error().Code);
            }
            unsigned int ServerDrainCode = 0U;
            if (!ServerDrain)
            {
                ServerDrainCode = static_cast<unsigned int>(ServerDrain.error().Code);
            }
            unsigned int ConnectionDrainCode = 0U;
            if (!ConnectionDrain)
            {
                ConnectionDrainCode = static_cast<unsigned int>(ConnectionDrain.error().Code);
            }
            unsigned int ClientConnectionDrainCode = 0U;
            if (!ClientConnectionDrain)
            {
                ClientConnectionDrainCode = static_cast<unsigned int>(ClientConnectionDrain.error().Code);
            }
            std::fprintf(stderr,
                "T188_HTTP3_DRAIN preclose=%d client_retired=%d server_retired=%d "
                "connection=%d client_code=%u server_code=%u connection_code=%u client_connection_code=%u "
                "server_requests=%zu malformed=%zu\n",
                static_cast<int>(PreCloseHealthy), static_cast<int>(ClientSession->IsRetired()),
                static_cast<int>(ServerRetired), static_cast<int>(static_cast<bool>(ConnectionDrain)),
                ClientDrainCode, ServerDrainCode, ConnectionDrainCode, ClientConnectionDrainCode,
                Fixture.State->Requests, Fixture.State->MalformedRequests);
        }
        if (ServerRetired)
            Fixture.State->Session.reset();
        if (ConnectionDrain)
            Fixture.State->Connection.reset();
        co_return ConnectionDrainResult{Fixture.State->Requests, Fixture.State->MalformedRequests, Clean};
    }

} // namespace
