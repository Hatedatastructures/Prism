/**
 * @file Ws.cpp
 * @brief Prism WebSocket 与独立 Go RFC 6455 reference 的双向 TCP 互操作端点
 */

#include <Prism/Net/Services/DialEgress.hpp>
#include "../../Protocols/Ws/Admission/FactHelp.hpp"
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <Prism/Protocols/Ws/WsStream.hpp>
#include <Prism/Transport/Reliable.hpp>

namespace
{

    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    constexpr std::string_view Payload{"prism-websocket-external-interop-payload"};

    /** @brief 保存该互操作入口的运行模式和连接参数。 */
    struct Options
    {
        std::string Mode{"client"};
        std::string Address{"127.0.0.1:19093"};
    };

    /** @brief 保存解析出的主机和端口。 */
    struct HostPort
    {
        std::string Host;
        std::uint16_t Port{0};
    };

    [[nodiscard]] auto ParsePort(std::string_view Value)
        -> std::optional<std::uint16_t>
    {
        if (Value.empty())
        {
            return std::nullopt;
        }
        std::uint32_t Port = 0;
        const auto [End, Error] = std::from_chars(Value.data(), Value.data() + Value.size(), Port);
        if (Error != std::errc{} || End != Value.data() + Value.size() || Port > 65535)
        {
            return std::nullopt;
        }
        return static_cast<std::uint16_t>(Port);
    }

    [[nodiscard]] auto SplitHostPort(std::string_view Value)
        -> std::optional<HostPort>
    {
        if (Value.starts_with('['))
        {
            const auto Close = Value.find(']');
            if (Close == std::string_view::npos || Close + 1 >= Value.size() || Value[Close + 1] != ':')
            {
                return std::nullopt;
            }
            const auto Port = ParsePort(Value.substr(Close + 2));
            if (!Port)
            {
                return std::nullopt;
            }
            return HostPort{std::string(Value.substr(1, Close - 1)), *Port};
        }
        const auto Colon = Value.rfind(':');
        if (Colon == std::string_view::npos || Colon == 0)
        {
            return std::nullopt;
        }
        const auto Port = ParsePort(Value.substr(Colon + 1));
        if (!Port)
        {
            return std::nullopt;
        }
        return HostPort{std::string(Value.substr(0, Colon)), *Port};
    }

    [[nodiscard]] auto ParseOptions(int Argc, char **Argv)
        -> std::optional<Options>
    {
        Options Result;
        for (int Index = 1; Index + 1 < Argc; Index += 2)
        {
            const std::string_view Key = Argv[Index];
            const std::string_view Value = Argv[Index + 1];
            if (Key == "-mode")
            {
                Result.Mode = Value;
            }
            else if (Key == "-addr")
            {
                Result.Address = Value;
            }
            else
            {
                return std::nullopt;
            }
        }
        return Result;
    }

    /**
     * @brief 在原 executor 关闭 WS 装饰链，并等待每层真实活动退栈。
     * @param Transport 按值保活稳定的装饰链；调用者已停止读写与移交。
     * @return 关闭结果；关闭成功而排空失败时返回首次排空错误。
     * @note 请求关闭并等待各层排空，不执行写端半关闭。
     */
    [[nodiscard]] auto CloseAndDrain(Prism::SharedIoCarrier Transport)
        -> Net::awaitable<Prism::IoCarrier::ControlResult>
    {
        auto Result = Transport->Close();
        for (auto *Layer = Transport.get(); Layer; Layer = Layer->NextLayer())
        {
            const auto Drained = co_await Layer->Activity()->Drain();
            if (Result && !Drained)
            {
                Result = std::unexpected(Drained.error());
            }
        }
        co_return Result;
    }

    /**
     * @brief 连接 WebSocket 服务端并校验回显。
     * @param OptionsValue 按值持有的运行选项。
     * @return 场景成功返回 0，通信或回显失败返回 1，地址格式错误返回 2。
     */
    [[nodiscard]] auto RunClient(Options OptionsValue)
        -> Net::awaitable<int>
    {
        const auto Server = SplitHostPort(OptionsValue.Address);
        if (!Server)
        {
            std::fprintf(stderr, "FAIL: malformed WebSocket server address\n");
            co_return 2;
        }
        Prism::Network::DialEgress Dialer({co_await Net::this_coro::executor, {}, std::chrono::seconds(10)});
        const auto Host = Prism::Network::ParseHost(Server->Host);
        if (!Host)
        {
            std::fprintf(stderr, "FAIL: malformed WebSocket server host\n");
            co_return 2;
        }
        auto DialResult = co_await Dialer.Connect({*Host, Server->Port});
        if (!DialResult)
        {
            const auto DialError = Prism::Fault::ToNative(DialResult.error());
            std::fprintf(stderr, "FAIL: WebSocket TCP dial: %s\n", DialError.message().c_str());
            co_return 1;
        }
        Prism::Ws::ClientOptions Config;
        Config.Host = "example.com";
        auto Connected = co_await Prism::Ws::Connect(
            Prism::Tests::WsFactorySupport::MakeConnectOptionsForTest(
                *DialResult, Config));
        if (!Connected)
        {
            const auto Failure = Connected.error();
            const auto Native = Prism::Fault::ToNative(Failure);
            std::fprintf(stderr, "FAIL: WebSocket client handshake (%u, %s)\n",
                         static_cast<unsigned>(Failure.Code), Native.message().c_str());
            co_return 1;
        }
        auto Conn = std::move(Connected->Connection);
        const auto Bytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte *>(Payload.data()), Payload.size());
        const auto Written = co_await Conn->WriteExact(Bytes);
        if (Written.Failure.Failed() || Written.Bytes != Bytes.size())
        {
            const auto Cleanup = co_await CloseAndDrain(Conn);
            (void)Cleanup;
            std::fprintf(stderr, "FAIL: WebSocket client write\n");
            co_return 1;
        }
        std::array<std::byte, Payload.size()> Echo{};
        const auto Read = co_await Conn->ReadExact(Echo);
        const auto Cleanup = co_await CloseAndDrain(Conn);
        if (Read.Failure.Failed() || Read.Bytes != Bytes.size() ||
            std::memcmp(Echo.data(), Bytes.data(), Bytes.size()) != 0 || !Cleanup)
        {
            std::fprintf(stderr, "FAIL: WebSocket external echo mismatch\n");
            co_return 1;
        }
        std::printf("PASS: Prism WebSocket client -> Go reference server (%zu bytes)\n", Payload.size());
        co_return 0;
    }

    /**
     * @brief 接受一个 WebSocket 连接并回显固定载荷。
     * @param OptionsValue 按值持有的运行选项。
     * @return 场景成功返回 0，监听或通信失败返回 1，地址格式错误返回 2。
     */
    [[nodiscard]] auto RunServer(Options OptionsValue)
        -> Net::awaitable<int>
    {
        const auto Listen = SplitHostPort(OptionsValue.Address);
        if (!Listen)
        {
            std::fprintf(stderr, "FAIL: malformed WebSocket listen address\n");
            co_return 2;
        }
        boost::system::error_code AddressError;
        const auto Address = Net::ip::make_address(Listen->Host, AddressError);
        if (AddressError)
        {
            std::fprintf(stderr, "FAIL: WebSocket listen address is not an IP literal\n");
            co_return 2;
        }
        boost::system::error_code Error;
        Tcp::acceptor Acceptor(co_await Net::this_coro::executor);
        auto Protocol = Tcp::v4();
        if (!Address.is_v4())
        {
            Protocol = Tcp::v6();
        }
        Acceptor.open(Protocol, Error);
#if !defined(_WIN32)
        Acceptor.set_option(Tcp::acceptor::reuse_address(true), Error);
#endif
        Acceptor.bind(Tcp::endpoint(Address, Listen->Port), Error);
        Acceptor.listen(Net::socket_base::max_listen_connections, Error);
        if (Error)
        {
            std::fprintf(stderr, "FAIL: WebSocket listen: %s\n", Error.message().c_str());
            co_return 1;
        }
        std::printf("READY: Prism WebSocket server on %s\n", OptionsValue.Address.c_str());
        std::fflush(stdout);
        auto Socket = co_await Acceptor.async_accept(
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return 1;
        }
        auto Raw = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Accepted = co_await Prism::Ws::Accept(
            Prism::Tests::WsFactorySupport::MakeAcceptOptionsForTest(
                Raw, Prism::Ws::ServerOptions{}));
        if (!Accepted)
        {
            const auto Failure = Accepted.error();
            const auto Native = Prism::Fault::ToNative(Failure);
            std::fprintf(stderr, "FAIL: WebSocket server handshake (%u, %s)\n",
                         static_cast<unsigned>(Failure.Code), Native.message().c_str());
            co_return 1;
        }
        auto Conn = std::move(Accepted->Connection);
        std::array<std::byte, Payload.size()> Buffer{};
        const auto Read = co_await Conn->ReadExact(Buffer);
        if (Read.Failure.Failed() || Read.Bytes != Buffer.size() ||
            std::memcmp(Buffer.data(), Payload.data(), Payload.size()) != 0)
        {
            const auto Cleanup = co_await CloseAndDrain(Conn);
            (void)Cleanup;
            std::fprintf(stderr, "FAIL: WebSocket server echo\n");
            co_return 1;
        }
        const auto Written = co_await Conn->WriteExact(Buffer);
        const auto Cleanup = co_await CloseAndDrain(Conn);
        if (Written.Failure.Failed() || Written.Bytes != Buffer.size() || !Cleanup)
        {
            std::fprintf(stderr, "FAIL: WebSocket server echo\n");
            co_return 1;
        }
        std::printf("PASS: Prism WebSocket server echo (%zu bytes)\n", Payload.size());
        co_return 0;
    }

    /**
     * @brief 按运行模式执行客户端或服务端场景。
     * @param OptionsValue 按值持有的运行选项；server 以外的模式执行客户端场景。
     * @param ExitCode 借用的退出码输出，须保持有效直至协程结束。
     * @return 执行所选场景并写入退出码的异步任务。
     */
    auto RunInterop(Options OptionsValue, int &ExitCode)
        -> Net::awaitable<void>
    {
        if (OptionsValue.Mode == "server")
        {
            ExitCode = co_await RunServer(OptionsValue);
        }
        else
        {
            ExitCode = co_await RunClient(OptionsValue);
        }
    }

} // namespace

auto main(const int Argc, char **Argv)
    -> int
{
    const auto Options = ParseOptions(Argc, Argv);
    if (!Options)
    {
        std::fprintf(stderr, "FAIL: malformed WebSocket options\n");
        return 2;
    }
    Net::io_context Io;
    int ExitCode = 1;
    std::exception_ptr Failure;
    Net::co_spawn(Io, RunInterop(*Options, ExitCode),
                  [&Failure](std::exception_ptr Exception) { Failure = std::move(Exception); });
    Io.run();
    if (Failure)
    {
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::exception &Error)
        {
            std::fprintf(stderr, "FAIL: WebSocket interop coroutine exception: %s\n", Error.what());
        }
        catch (...)
        {
            std::fprintf(stderr, "FAIL: WebSocket interop coroutine exception\n");
        }
        return 1;
    }
    return ExitCode;
}
