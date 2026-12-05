/**
 * @file GunGrpc.cpp
 * @brief 标准 gRPC/HTTP2 Gun endpoint 与 Go h2c reference 的双向业务端点。
 */

#include <Prism/Net/Services/DialEgress.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Host.hpp>
#include <Prism/Protocols/Gun/GrpcStream.hpp>
#include <Prism/Protocols/Gun/Detail/GrpcSess.hpp>
#include <Prism/Transport/Reliable.hpp>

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
#include <system_error>
#include <utility>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /** @brief 保存 Gun gRPC 互操作程序的命令行选项。 */
    struct Options final
    {
        /** @brief 选择服务端或客户端的模式名。 */
        std::string Mode{"client"};
        /** @brief 监听或连接地址文本。 */
        std::string Address{"127.0.0.1:19098"};
    };

    /**
     * @brief 从参数对读取互操作选项。
     * @param Argc 参数总数。
     * @param Argv 进程参数数组，仅在解析期间借用。
     * @return 解析后的选项；遇到未知参数对时返回空。
     * @details 末尾单个参数会被忽略。
     */
    [[nodiscard]] auto ParseOptions(const int Argc, char **Argv)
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
     * @brief 将地址文本解析为 IP 端点。
     * @param Value 待解析的 IP 地址和端口文本。
     * @return 解析成功时返回端点，地址或端口无效时返回空。
     */
    [[nodiscard]] auto SplitAddress(std::string_view Value)
        -> std::optional<Tcp::endpoint>
    {
        const auto Colon = Value.rfind(':');
        if (Colon == std::string_view::npos || Colon == 0U)
        {
            return std::nullopt;
        }
        std::uint32_t Port = 0;
        const auto [End, Error] = std::from_chars(
            Value.data() + Colon + 1U, Value.data() + Value.size(), Port);
        if (Error != std::errc{} || End != Value.data() + Value.size() || Port > 65535U)
        {
            return std::nullopt;
        }
        boost::system::error_code AddressError;
        const auto Address = Net::ip::make_address(Value.substr(0U, Colon), AddressError);
        if (AddressError)
        {
            return std::nullopt;
        }
        return Tcp::endpoint(Address, static_cast<std::uint16_t>(Port));
    }

    /**
     * @brief 输出 gRPC 互操作的领域失败和原生错误。
     * @param Phase 标识操作阶段的文本。
     * @param Failure 待输出的失败值。
     */
    auto LogFailure(const std::string_view Phase, const Prism::Fault::Failure &Failure)
        -> void
    {
        const auto Description = Prism::Fault::Describe(Failure.Code);
        std::error_code Native;
        if (Failure.Native)
        {
            Native = Failure.Native;
        }
        else
        {
            Native = Prism::Fault::ToNative(Failure);
        }
        std::fprintf(stderr, "FAIL: Gun gRPC %.*s code=%.*s native=%s:%d\n",
                     static_cast<int>(Phase.size()), Phase.data(),
                     static_cast<int>(Description.size()), Description.data(),
                     Native.category().name(), Native.value());
    }

    /**
     * @brief 接受一条连接并运行 Gun gRPC 服务端会话。
     * @param OptionsValue 服务端选项的引用，须保持有效直至协程完成。
     * @return 等待会话结束；成功返回 0，运行失败返回 1，地址无效返回 2。
     */
    [[nodiscard]] auto RunServer(const Options &OptionsValue)
        -> Net::awaitable<int>
    {
        const auto Endpoint = SplitAddress(OptionsValue.Address);
        if (!Endpoint)
        {
            std::fprintf(stderr, "FAIL: malformed Gun gRPC listen address\n");
            co_return 2;
        }
        boost::system::error_code Error;
        Tcp::acceptor Acceptor(co_await Net::this_coro::executor);
        Acceptor.open(Endpoint->protocol(), Error);
#if !defined(_WIN32)
        Acceptor.set_option(Tcp::acceptor::reuse_address(true), Error);
#endif
        Acceptor.bind(*Endpoint, Error);
        Acceptor.listen(Net::socket_base::max_listen_connections, Error);
        if (Error)
        {
            std::fprintf(stderr, "FAIL: Gun gRPC listen: %s\n", Error.message().c_str());
            co_return 1;
        }
        std::printf("READY: Prism standard Gun gRPC server on %s\n",
                    OptionsValue.Address.c_str());
        std::fflush(stdout);
        auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
        auto Transport = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Session = std::make_shared<Prism::Gun::Grpc::Detail::ServerSess>(
            Transport, Prism::Gun::Grpc::Config{},
            [](std::span<const std::byte> Payload)
            { return std::vector<std::byte>(Payload.begin(), Payload.end()); });
        const auto Failure = co_await Session->Run();
        if (Failure.Failed())
        {
            LogFailure("server", Failure);
            co_return 1;
        }
        const auto Description = Prism::Fault::Describe(Failure.Code);
        const auto Native = Failure.Native.message();
        std::printf("PASS: Prism standard Gun gRPC server status=%.*s native=%s\n",
                    static_cast<int>(Description.size()), Description.data(), Native.c_str());
        co_return 0;
    }

    /**
     * @brief 连接服务端并校验 Gun gRPC 回显。
     * @param OptionsValue 客户端选项的引用，须保持有效直至协程完成。
     * @return 等待场景结束；成功返回 0，运行失败返回 1，地址无效返回 2。
     */
    [[nodiscard]] auto RunClient(const Options &OptionsValue)
        -> Net::awaitable<int>
    {
        const auto Endpoint = SplitAddress(OptionsValue.Address);
        if (!Endpoint)
        {
            std::fprintf(stderr, "FAIL: malformed Gun gRPC server address\n");
            co_return 2;
        }
        Prism::Network::DialEgress Dialer({co_await Net::this_coro::executor, {}, std::chrono::seconds(10)});
        auto DialResult = co_await Dialer.Connect({
            Prism::Network::ParseHost(Endpoint->address().to_string()).value_or(Prism::Network::Host{}),
            Endpoint->port()});
        if (!DialResult)
        {
            LogFailure("TCP dial", DialResult.error());
            co_return 1;
        }
        auto Raw = std::move(*DialResult);
        auto Session = std::make_shared<Prism::Gun::Grpc::Detail::ClientSess>(std::move(Raw));
        constexpr std::string_view Payload{"prism-standard-grpc-gun-payload"};
        const auto Result = co_await Session->Run(std::span<const std::byte>(
            reinterpret_cast<const std::byte *>(Payload.data()), Payload.size()));
        bool Failed = false;
        if (Result.Terminal.Failed() &&
            (!Result.Response || Result.Terminal.Code != Prism::Fault::Code::Eof))
        {
            LogFailure("terminal", Result.Terminal);
            Failed = true;
        }
        if (Result.CloseFailure.Failed())
        {
            LogFailure("close", Result.CloseFailure);
            Failed = true;
        }
        if (Result.DrainFailure.Failed())
        {
            LogFailure("drain", Result.DrainFailure);
            Failed = true;
        }
        if (!Result.Response)
        {
            if (!Result.Terminal.Failed())
            {
                std::fprintf(stderr, "FAIL: Gun gRPC response missing\n");
            }
            co_return 1;
        }
        const auto &Response = *Result.Response;
        if (Response.GrpcStatus != 0U || Response.Payload.size() != Payload.size() ||
            std::memcmp(Response.Payload.data(), Payload.data(), Payload.size()) != 0)
        {
            std::fprintf(stderr, "FAIL: Gun gRPC status=%u payload=%zu\n",
                         Response.GrpcStatus, Response.Payload.size());
            co_return 1;
        }
        if (Failed)
        {
            co_return 1;
        }
        std::printf("PASS: Prism standard Gun gRPC client status=%u payload=%zu\n",
                    Response.GrpcStatus, Response.Payload.size());
        co_return 0;
    }

    /**
     * @brief 按模式运行服务端或客户端。
     * @param OptionsValue 选项的引用，须保持有效直至协程完成。
     * @return 等待所选场景结束并返回其退出码。
     * @details server 以外的模式均运行客户端。
     */
    [[nodiscard]] auto RunSelectedMode(const Options &OptionsValue)
        -> Net::awaitable<int>
    {
        if (OptionsValue.Mode == "server")
            co_return co_await RunServer(OptionsValue);
        co_return co_await RunClient(OptionsValue);
    }

} // namespace

/**
 * @brief 启动 Gun gRPC 互操作场景。
 * @param Argc 参数总数。
 * @param Argv 进程参数数组。
 * @return 成功返回 0，运行失败返回 1，参数或地址无效返回 2。
 */
auto main(const int Argc, char **Argv)
    -> int
{
    const auto Options = ParseOptions(Argc, Argv);
    if (!Options)
    {
        std::fprintf(stderr, "FAIL: malformed Gun gRPC options\n");
        return 2;
    }
    Net::io_context Io;
    int ExitCode = 1;
    std::exception_ptr Failure;
    Net::co_spawn(
        Io,
        [&Io, &ExitCode, OptionsValue = *Options]() -> Net::awaitable<void>
        {
            ExitCode = co_await RunSelectedMode(OptionsValue);
            Io.stop();
        },
        [&Io, &Failure](std::exception_ptr Exception)
        {
            Failure = std::move(Exception);
            Io.stop();
        });
    Io.run();
    if (Failure)
    {
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::exception &Exception)
        {
            std::fprintf(stderr, "FAIL: Gun gRPC exception: %s\n", Exception.what());
        }
        return 1;
    }
    return ExitCode;
}
