/**
 * @file Transport.cpp
 * @brief 检查回环 TCP 与承载协议的持续传输和关闭。
 * @details 接收端校验重复发送的数据块。
 * @note 带 Reality 标签的场景使用 SessionIdTool。
 */

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/AnyTls/AnyTls.hpp>
#include <Prism/Protocols/Proxy/Socks5/Socks5.hpp>
#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Binding.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>
#include <Prism/Protocols/Transport/Gun/Gun.hpp>
#include <Prism/Protocols/Transport/Restls.hpp>
#include <Prism/Protocols/Transport/ShadowTls.hpp>
#include <Prism/Protocols/Transport/WebSocket.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <expected>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <Test/Experiments/Prism/Reality/Session/IdFactory.hpp>
#include <vector>

#include "../../Prism/Integration/Transport/Errors/BenchRes.hpp"
#include "../../Prism/Integration/Transport/Sessions/WsFactory.hpp"

namespace
{
    namespace Net = boost::asio;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;
    namespace Anytls = Prism::Anytls;
    namespace Gun = Prism::Gun;
    namespace Restls = Prism::Restls;
    namespace Shadowtls = Prism::Shadowtls;
    namespace Socks5 = Prism::Socks5;
    namespace Trojan = Prism::Trojan;
    namespace Trusttunnel = Prism::Trusttunnel;
    namespace Vless = Prism::Vless;
    using Prism::Tests::Integration::Layering::ToTransportResult;
    using Prism::Tests::Integration::Layering::TransportResult;
    using Prism::Tests::Integration::Layering::WsFactory;
    namespace Transport = Prism::Transport;
    using Prism::Error;
    using Prism::SharedIoTransport;

    constexpr std::size_t TotalBytes = 256ULL * 1024 * 1024;
    constexpr std::size_t BlockBytes = 64 * 1024;
    constexpr std::uint8_t PayloadByte = 0x5A;

    /// 结果
    /** @brief 记录载体吞吐场景的传输、关闭和超时结果。 */
    struct Result
    {
        bool Linked{false};   ///< 双端联通
        std::size_t Bytes{0}; ///< 实际传输字节
        bool Timeout{false};  ///< 超时
        /** @brief 协议、传输、清理或捕获的任务异常是否失败。 */
        bool ProtocolFailed{false};
        /** @brief 客户端写半关闭是否成功。 */
        bool ClientFin{false};
        /** @brief 服务端是否在达到目标字节数后观察到 EOF。 */
        bool ServerEof{false};
        /** @brief 客户端是否观察到无字节的 EOF。 */
        bool ClientEof{false};
        /** @brief 服务端写半关闭是否成功。 */
        bool ServerFin{false};
        /** @brief 客户端载体链关闭及活动排空是否成功。 */
        bool ClientClosed{false};
        /** @brief 服务端载体链关闭及活动排空是否成功。 */
        bool ServerClosed{false};
    };

    auto MakeTcpPair(Net::any_io_executor Executor)
        -> Net::awaitable<
        std::pair<std::shared_ptr<Transport::Reliable>, std::shared_ptr<Transport::Reliable>>>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Client = std::make_shared<Transport::Reliable>(Executor);
        const auto ConnectResult =
            co_await Client->Connect(Acceptor.local_endpoint(), std::chrono::milliseconds{5000});
        if (!ConnectResult)
        {
            throw std::system_error(Prism::Fault::ToNative(ConnectResult.error()));
        }
        auto Server = std::make_shared<Transport::Reliable>(Executor);
        boost::system::error_code AcceptError;
        co_await Acceptor.async_accept(Server->NativeSocket(),
            Net::redirect_error(Net::use_awaitable, AcceptError));
        if (AcceptError)
            throw boost::system::system_error(AcceptError);
        co_return std::make_pair(std::move(Client), std::move(Server));
    }

    /**
     * @brief 请求关闭顶层载体并逐层等待活动排空和退休。
     * @param Transport 借用的非空载体句柄，须保持至协程结束。
     * @return 成功表示各层活动均排空并退休；否则返回首个关闭、排空或状态错误。
     */
    auto CloseAndDrainChain(const SharedIoTransport& Transport)
        -> Net::awaitable<Prism::IoTransport::ControlResult>
    {
        auto Result = Transport->Close();
        for (auto* Layer = Transport.get(); Layer; Layer = Layer->NextLayer())
        {
            const auto Activity = Layer->Activity();
            if (!Activity)
            {
                if (Result)
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                break;
            }
            const auto Drained = co_await Activity->Drain();
            if (Result && !Drained)
                Result = std::unexpected(Drained.error());
            if (Result && !Activity->IsRetired())
                Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return Result;
    }

    /**
     * @brief 持有吞吐场景的工厂、双端载体和完成状态。
     * @tparam Factory 创建两端及其内层连接的工厂类型。
     */
    template <typename Factory>
    struct ThroughputRunState final
    {
        /** @brief 借用的事件循环，须覆盖场景任务的使用。 */
        Net::io_context& IoContext;
        /** @brief 限制场景等待的共享定时器。 */
        std::shared_ptr<Net::steady_timer> Watchdog;
        /** @brief 服务端使用的工厂副本。 */
        Factory ServerFactory;
        /** @brief 客户端使用的工厂。 */
        Factory ClientFactory;
        /** @brief 两端和看门狗共享的结果。 */
        std::shared_ptr<Result> ResultValue;
        /** @brief 场景持有的客户端底层可靠传输。 */
        std::shared_ptr<Transport::Reliable> ClientRaw;
        /** @brief 场景持有的服务端底层可靠传输。 */
        std::shared_ptr<Transport::Reliable> ServerRaw;
        /** @brief 服务端完成回调是否已发布退出。 */
        std::atomic<bool> ServerDone{false};
        /** @brief 服务端完成回调记录的异常。 */
        std::exception_ptr ServerException;
        /** @brief 通知服务端退出的单槽通道。 */
        CompletionChannel ServerExited;
        /** @brief 是否已经启动服务端任务。 */
        bool ServerStarted{false};
        /** @brief 客户端是否已经收到服务端退出通知。 */
        bool ServerExitObserved{false};
        /** @brief 客户端收尾路径或完成回调是否已记录结束。 */
        bool ClientCompleted{false};

        /**
         * @brief 绑定事件循环并分别保存两端工厂与结果。
         * @param Context 借用的事件循环，须覆盖场景任务的使用。
         * @param Value 按值接收的工厂；复制给服务端并移交给客户端。
         * @param ResultInput 共享持有的场景结果。
         */
        ThroughputRunState(Net::io_context& Context, Factory Value, std::shared_ptr<Result> ResultInput)
            : IoContext(Context), Watchdog(std::make_shared<Net::steady_timer>(Context.get_executor())),
              ServerFactory(Value), ClientFactory(std::move(Value)), ResultValue(std::move(ResultInput)),
              ServerExited(Context.get_executor(), 1)
        {
        }
    };

    template <typename Factory>
    auto CloseThroughputState(const std::shared_ptr<ThroughputRunState<Factory>>& State)
        -> void
    {
        if (State->ClientRaw)
            (void)State->ClientRaw->Close();
        if (State->ServerRaw)
            (void)State->ServerRaw->Close();
    }

    template <typename Factory>
    auto FailThroughput(const std::shared_ptr<ThroughputRunState<Factory>>& State)
        -> void
    {
        State->ResultValue->ProtocolFailed = true;
        CloseThroughputState(State);
    }

    /**
     * @brief 等待已启动的服务端退出，随后关闭底层传输并取消看门狗。
     * @tparam Factory 场景使用的工厂类型。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @return 收尾完成后完成；服务端异常在关闭底层传输前重新抛出。
     */
    template <typename Factory>
    auto FinishThroughputRun(const std::shared_ptr<ThroughputRunState<Factory>>& State)
        -> Net::awaitable<void>
    {
        if (State->ServerStarted && !State->ServerExitObserved)
        {
            co_await State->ServerExited.async_receive(Net::use_awaitable);
            State->ServerExitObserved = true;
        }
        if (State->ServerException)
        {
            std::rethrow_exception(State->ServerException);
        }
        CloseThroughputState(State);
        State->ClientCompleted = true;
        State->Watchdog->cancel();
    }

    /**
     * @brief 在看门狗未被取消时标记失败、请求关闭底层传输并停止事件循环。
     * @tparam Factory 场景使用的工厂类型。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @return 取消时直接完成；其他等待结果触发关闭和停止后完成。
     */
    template <typename Factory>
    auto RunThroughputWatchdog(const std::shared_ptr<ThroughputRunState<Factory>>& State)
        -> Net::awaitable<void>
    {
        boost::system::error_code ErrorCode;
        co_await State->Watchdog->async_wait(Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode == boost::asio::error::operation_aborted)
        {
            co_return;
        }
        State->ResultValue->Timeout = true;
        State->ResultValue->ProtocolFailed = true;
        CloseThroughputState(State);
        State->IoContext.stop();
    }

    template <typename Factory>
    auto RunThroughputServer(const std::shared_ptr<ThroughputRunState<Factory>>& State)
        -> Net::awaitable<void>
    {
        auto ServerTransport = SharedIoTransport(State->ServerRaw);
        auto ServerResult = co_await State->ServerFactory.ServerAccept(std::move(ServerTransport));
        if (!ServerResult)
        {
            State->ResultValue->ProtocolFailed = true;
            CloseThroughputState(State);
            co_return;
        }
        auto ServerConnection = std::move(*ServerResult);
        auto InnerResult = co_await State->ServerFactory.ServerInner(std::move(ServerConnection));
        if (!InnerResult)
        {
            State->ResultValue->ProtocolFailed = true;
            CloseThroughputState(State);
            co_return;
        }
        auto Inner = std::move(*InnerResult);
        State->ResultValue->Linked = true;
        std::vector<std::uint8_t> Buffer(BlockBytes);
        std::size_t Received = 0;
        while (Received < TotalBytes)
        {
            const auto Read = co_await Inner->ReadSome(
                std::span<std::byte>(reinterpret_cast<std::byte*>(Buffer.data()), Buffer.size()));
            if (Read.Bytes > Buffer.size())
            {
                State->ResultValue->ProtocolFailed = true;
                break;
            }
            if (!std::all_of(Buffer.begin(), Buffer.begin() + Read.Bytes,
                    [](const std::uint8_t Value) { return Value == PayloadByte; }))
            {
                State->ResultValue->ProtocolFailed = true;
                break;
            }
            Received += Read.Bytes;
            if (Received > TotalBytes)
            {
                State->ResultValue->ProtocolFailed = true;
                break;
            }
            if (Read.Failure.Code == Prism::Fault::Code::Eof)
            {
                State->ResultValue->ServerEof = Received == TotalBytes;
                if (!State->ResultValue->ServerEof)
                    State->ResultValue->ProtocolFailed = true;
                break;
            }
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                State->ResultValue->ProtocolFailed = true;
                break;
            }
        }
        if (Received == TotalBytes && !State->ResultValue->ProtocolFailed && !State->ResultValue->ServerEof)
        {
            std::array<std::uint8_t, 1> Drain{};
            const auto Read = co_await Inner->ReadSome(
                std::span<std::byte>(reinterpret_cast<std::byte*>(Drain.data()), Drain.size()));
            State->ResultValue->ServerEof = Read.Bytes == 0 && Read.Failure.Code == Prism::Fault::Code::Eof;
            if (!State->ResultValue->ServerEof)
                State->ResultValue->ProtocolFailed = true;
        }
        State->ResultValue->Bytes = Received;
        if (State->ResultValue->ServerEof && !State->ResultValue->ProtocolFailed)
        {
            const auto ShutdownResult = co_await Inner->WriteShutdown();
            State->ResultValue->ServerFin = ShutdownResult.has_value();
            if (!ShutdownResult)
                State->ResultValue->ProtocolFailed = true;
        }
        const auto CloseResult = co_await CloseAndDrainChain(Inner);
        if (CloseResult)
        {
            State->ResultValue->ServerClosed = true;
        }
        else
            State->ResultValue->ProtocolFailed = true;
    }

    template <typename Factory>
    auto CompleteThroughputServer(const std::shared_ptr<ThroughputRunState<Factory>>& State,
        std::exception_ptr Exception)
        -> void
    {
        if (Exception)
        {
            State->ServerException = std::move(Exception);
            State->ResultValue->ProtocolFailed = true;
            CloseThroughputState(State);
        }
        State->ServerDone.store(true, std::memory_order_release);
        (void)State->ServerExited.try_send(boost::system::error_code{});
        if (State->ClientCompleted)
            State->Watchdog->cancel();
    }

    template <typename Factory>
    auto RunThroughputClient(const std::shared_ptr<ThroughputRunState<Factory>>& State)
        -> Net::awaitable<void>
    {
        std::exception_ptr PendingException;
        try
        {
            auto [ClientRawValue, ServerRawValue] = co_await MakeTcpPair(State->IoContext.get_executor());
            State->ClientRaw = std::move(ClientRawValue);
            State->ServerRaw = std::move(ServerRawValue);
            Net::co_spawn(State->IoContext, RunThroughputServer(State), [State](std::exception_ptr Exception)
                { CompleteThroughputServer(State, std::move(Exception)); });
            State->ServerStarted = true;
            auto ClientTransport = SharedIoTransport(State->ClientRaw);
            auto ClientResult = co_await State->ClientFactory.ClientConnect(std::move(ClientTransport));
            if (!ClientResult)
            {
                FailThroughput(State);
                co_await FinishThroughputRun(State);
                co_return;
            }
            auto ClientConnection = std::move(*ClientResult);
            auto ClientInnerResult = co_await State->ClientFactory.ClientInner(std::move(ClientConnection));
            if (!ClientInnerResult)
            {
                FailThroughput(State);
                co_await FinishThroughputRun(State);
                co_return;
            }
            auto ClientConnectionValue = std::move(*ClientInnerResult);
            std::vector<std::uint8_t> Payload(BlockBytes, PayloadByte);
            const auto PayloadBytes = std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(Payload.data()), Payload.size());
            std::size_t Sent = 0;
            std::size_t YieldCount = 0;
            while (Sent < TotalBytes)
            {
                const auto Chunk = std::min(PayloadBytes.size(), TotalBytes - Sent);
                std::size_t Offset = 0;
                while (Offset < Chunk)
                {
                    const auto WriteWindow = PayloadBytes.first(Chunk).subspan(Offset);
                    const auto Write = co_await ClientConnectionValue->WriteSome(WriteWindow);
                    if (Write.Bytes > WriteWindow.size())
                    {
                        State->ResultValue->ProtocolFailed = true;
                        break;
                    }
                    Sent += Write.Bytes;
                    Offset += Write.Bytes;
                    if (Write.Failure.Failed() || Write.Bytes == 0)
                    {
                        State->ResultValue->ProtocolFailed = true;
                        break;
                    }
                    if ((++YieldCount & 0x0F) == 0)
                        co_await Net::post(State->IoContext.get_executor(), Net::use_awaitable);
                }
                if (State->ResultValue->ProtocolFailed)
                    break;
            }
            if (Sent == TotalBytes && !State->ResultValue->ProtocolFailed)
            {
                const auto ShutdownResult = co_await ClientConnectionValue->WriteShutdown();
                if (ShutdownResult)
                {
                    State->ResultValue->ClientFin = true;
                    std::array<std::byte, 1> Drain{};
                    const auto Read = co_await ClientConnectionValue->ReadSome(Drain);
                    State->ResultValue->ClientEof =
                        Read.Bytes == 0 && Read.Failure.Code == Prism::Fault::Code::Eof;
                    if (!State->ResultValue->ClientEof)
                        State->ResultValue->ProtocolFailed = true;
                }
                else
                {
                    State->ResultValue->ProtocolFailed = true;
                }
            }
            else
            {
                State->ResultValue->ProtocolFailed = true;
            }
            const auto CloseResult = co_await CloseAndDrainChain(ClientConnectionValue);
            if (CloseResult)
            {
                State->ResultValue->ClientClosed = true;
            }
            else
                State->ResultValue->ProtocolFailed = true;
            co_await FinishThroughputRun(State);
        }
        catch (...)
        {
            PendingException = std::current_exception();
            FailThroughput(State);
        }
        if (PendingException)
        {
            try
            {
                co_await FinishThroughputRun(State);
            }
            catch (...)
            {
            }
            std::rethrow_exception(PendingException);
        }
    }

    template <typename Factory>
    auto CompleteThroughputClient(const std::shared_ptr<ThroughputRunState<Factory>>& State,
        std::exception_ptr Exception)
        -> void
    {
        if (Exception)
            FailThroughput(State);
        State->ClientCompleted = true;
        if (!State->ServerStarted || State->ServerExitObserved)
            State->Watchdog->cancel();
    }

    template <typename Factory>
    auto RunCase(Factory FactoryValue)
        -> Result
    {
        auto ResultValue = std::make_shared<Result>();
        Net::io_context IoContext;
        auto State =
            std::make_shared<ThroughputRunState<Factory>>(IoContext, std::move(FactoryValue), ResultValue);
        State->Watchdog->expires_after(std::chrono::seconds(60));
        Net::co_spawn(IoContext, RunThroughputWatchdog(State), Net::detached);
        Net::co_spawn(IoContext, RunThroughputClient(State),
            [State](std::exception_ptr Exception) { CompleteThroughputClient(State, std::move(Exception)); });
        IoContext.run();
        return *ResultValue;
    }

    auto ExpectThroughputResult(const Result& Value, const char* Label)
        -> void
    {
        EXPECT_TRUE(Value.Linked) << Label << " 联通失败";
        EXPECT_FALSE(Value.ProtocolFailed) << Label << " 协议或异常失败";
        EXPECT_FALSE(Value.Timeout) << Label << " watchdog timeout";
        EXPECT_EQ(Value.Bytes, TotalBytes) << Label << " 字节数不完整";
        EXPECT_TRUE(Value.ServerEof) << Label << " server 未观察到 client FIN";
        EXPECT_TRUE(Value.ClientEof) << Label << " client 未观察到 server FIN";
        EXPECT_TRUE(Value.ClientFin) << Label << " client 未发送 FIN";
        EXPECT_TRUE(Value.ServerFin) << Label << " server 未发送 FIN";
        EXPECT_TRUE(Value.ClientClosed) << Label << " client 未最终 Close";
        EXPECT_TRUE(Value.ServerClosed) << Label << " server 未最终 Close";
    }

    // ============ 内层协议适配 ============

    /** @brief 构造压力场景中的 VLESS 内层连接。 */
    struct InnerVless
    {
        auto ServerInner(SharedIoTransport Stream)
            -> Net::awaitable<TransportResult>
        {
            auto Result = co_await Vless::Accept(std::move(Stream), Vless::ServerConfig{Uuid});
            co_return ToTransportResult(std::move(Result));
        }

        auto ClientInner(SharedIoTransport Stream)
            -> Net::awaitable<TransportResult>
        {
            auto Result = co_await Vless::Connect(
                Vless::ConnectParameters{std::move(Stream), Vless::ClientConfig{Uuid}, Dst});
            co_return ToTransportResult(std::move(Result));
        }

        std::array<std::uint8_t, 16> Uuid{};
        Vless::Address Dst{};
    };

    /** @brief 构造压力场景中的 Trojan 内层连接。 */
    struct InnerTrojan
    {
        auto ServerInner(SharedIoTransport Stream)
            -> Net::awaitable<TransportResult>
        {
            auto Result = co_await Trojan::Accept(std::move(Stream), Trojan::ServerConfig{"pw"});
            co_return ToTransportResult(std::move(Result));
        }

        auto ClientInner(SharedIoTransport Stream)
            -> Net::awaitable<TransportResult>
        {
            Trojan::Address Destination{};
            Destination.Type = Trojan::AddressType::Ipv4;
            Destination.Host = "93.184.216.34";
            Destination.Port = 443;
            auto Result = co_await Trojan::Connect(
                Trojan::ConnectParameters{std::move(Stream), Trojan::ClientConfig{"pw"}, Destination});
            co_return ToTransportResult(std::move(Result));
        }
    };

    /** @brief 构造压力场景中的 SOCKS5 内层连接。 */
    struct InnerSocks5
    {
        auto ServerInner(SharedIoTransport Stream)
            -> Net::awaitable<TransportResult>
        {
            auto Accepted = co_await Socks5::Accept(std::move(Stream), Socks5::ServerConfig{});
            co_return ToTransportResult(std::move(Accepted));
        }

        auto ClientInner(SharedIoTransport Stream)
            -> Net::awaitable<TransportResult>
        {
            Socks5::Address Destination{};
            Destination.Type = Socks5::AddressType::Ipv4;
            Destination.Host = "93.184.216.34";
            Destination.Port = 443;
            const Socks5::ClientConfig Config{};
            auto Connected =
                co_await Socks5::Connect(Socks5::ConnectParameters{std::move(Stream), Config, Destination});
            co_return ToTransportResult(std::move(Connected));
        }
    };

    // ============ 伪装层工厂 ============

    /** @brief 为直连场景直接交付底层载体。 */
    struct DirectFactory
    {
        auto ServerAccept(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            co_return ToTransportResult(Error::None, std::move(Upstream));
        }

        auto ClientConnect(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            co_return ToTransportResult(Error::None, std::move(Upstream));
        }
    };

    /** @brief 构造压力场景中的 ShadowTLS 载体。 */
    struct ShadowtlsFactory
    {
        auto ServerAccept(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            auto Connection = co_await Shadowtls::Accept(std::move(Upstream), Shadowtls::ServerConfig{"st"});
            co_return ToTransportResult(std::move(Connection));
        }

        auto ClientConnect(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            std::array<std::uint8_t, 32> ServerRandom{};
            std::array<std::uint8_t, 32> ClientRandom{};
            for (std::size_t Index = 0; Index < 32; ++Index)
            {
                ServerRandom[Index] = static_cast<std::uint8_t>(Index * 3 + 1);
                ClientRandom[Index] = static_cast<std::uint8_t>(Index * 5 + 2);
            }
            auto Connection = co_await Shadowtls::Connect(
                {std::move(Upstream), Shadowtls::ClientConfig{"st"}, ServerRandom, ClientRandom});
            co_return ToTransportResult(std::move(Connection));
        }
    };

    /** @brief 构造压力场景中的 AnyTLS 载体。 */
    struct AnytlsFactory
    {
        auto ServerAccept(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            auto Connection = co_await Anytls::Accept(std::move(Upstream), Anytls::ServerConfig{"at"});
            co_return ToTransportResult(std::move(Connection));
        }

        auto ClientConnect(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            auto Connection = co_await Anytls::Connect(std::move(Upstream), Anytls::ClientConfig{"at"});
            co_return ToTransportResult(std::move(Connection));
        }
    };

    /** @brief 构造压力场景中的 TrustTunnel 载体。 */
    struct TrusttunnelFactory
    {
        auto ServerAccept(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            co_return ToTransportResult(
                co_await Trusttunnel::Accept(std::move(Upstream), Trusttunnel::ServerConfig{"u", "p"}));
        }

        auto ClientConnect(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            co_return ToTransportResult(co_await Trusttunnel::Connect(
                {std::move(Upstream), Trusttunnel::ClientConfig{"u", "p"}, "example.com", 443}));
        }
    };

    /** @brief 构造压力场景中的 Gun 载体。 */
    struct GunFactory
    {
        auto ServerAccept(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            co_return ToTransportResult(co_await Gun::Accept(std::move(Upstream), Gun::Config{}));
        }

        auto ClientConnect(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            co_return ToTransportResult(
                co_await Gun::Connect(Gun::ConnectRequest{std::move(Upstream), "example.com", {}}));
        }
    };

    /** @brief 为 Reality 会话标识工具提供测试错误处理。 */
    struct SessionIdToolFactory : Prism::Tests::Experiments::Reality::IdFactory
    {
        SessionIdToolFactory()
            : Prism::Tests::Experiments::Reality::IdFactory(
                  [](Prism::Error ErrorCode, std::string_view Message)
                  {
                      if (ErrorCode != Prism::Error::None)
                      {
                          throw std::runtime_error(std::string(Message));
                      }
                  })
        {
        }
    };

    /** @brief 构造压力场景中的 Restls 载体。 */
    struct RestlsFactory
    {
        auto ServerAccept(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            std::array<std::uint8_t, 32> ServerRandom{};
            for (std::size_t Index = 0; Index < 32; ++Index)
            {
                ServerRandom[Index] = static_cast<std::uint8_t>(Index * 3 + 1);
            }
            auto Connection =
                co_await Restls::Accept(std::move(Upstream), Restls::ServerConfig{"rs"}, ServerRandom);
            co_return ToTransportResult(std::move(Connection));
        }

        auto ClientConnect(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            std::array<std::uint8_t, 32> ServerRandom{};
            for (std::size_t Index = 0; Index < 32; ++Index)
            {
                ServerRandom[Index] = static_cast<std::uint8_t>(Index * 3 + 1);
            }
            auto Connection =
                co_await Restls::Connect(std::move(Upstream), Restls::ClientConfig{"rs"}, ServerRandom);
            co_return ToTransportResult(std::move(Connection));
        }
    };

    // ============ 组合体与测试 ============

    /** @brief 组合外层载体工厂与内层协议。 */
    template <typename Factory, typename InnerProtocol>
    struct Combo
    {
        Factory Stealth;
        InnerProtocol Inner;

        auto ServerAccept(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            return Stealth.ServerAccept(std::move(Upstream));
        }

        auto ClientConnect(SharedIoTransport Upstream)
            -> Net::awaitable<TransportResult>
        {
            return Stealth.ClientConnect(std::move(Upstream));
        }

        auto ServerInner(SharedIoTransport Stream)
            -> Net::awaitable<TransportResult>
        {
            return Inner.ServerInner(std::move(Stream));
        }

        auto ClientInner(SharedIoTransport Stream)
            -> Net::awaitable<TransportResult>
        {
            return Inner.ClientInner(std::move(Stream));
        }
    };

    inline auto MakeVlessInner()
        -> InnerVless
    {
        InnerVless Value;
        Value.Uuid.fill(0x55);
        Value.Dst.Type = Vless::AddressType::Ipv4;
        Value.Dst.Host = "93.184.216.34";
        Value.Dst.Port = 443;
        return Value;
    }

    inline auto MakeTrojanInner()
        -> InnerTrojan
    {
        return {};
    }

    inline auto MakeSocks5Inner()
        -> InnerSocks5
    {
        return {};
    }

    /** @brief 运行参数化载体吞吐与关闭压力场景。 */
    class CarrTest : public ::testing::TestWithParam<int>
    {
    };

    TEST_P(CarrTest, TransfersAndCloses)
    {
        if (GetParam() == 0)
            ExpectThroughputResult(
                RunCase(Combo<DirectFactory, InnerVless>{DirectFactory{}, MakeVlessInner()}), "direct+vless");
        else
            ExpectThroughputResult(RunCase(Combo<WsFactory, InnerVless>{WsFactory{}, MakeVlessInner()}),
                "ws+vless");
    }

    INSTANTIATE_TEST_SUITE_P(Default, CarrTest, ::testing::Values(0, 1));

} // namespace
