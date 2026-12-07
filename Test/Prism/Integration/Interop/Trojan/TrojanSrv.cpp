/**
 * @file TrojanSrv.cpp
 * @brief Prism Trojan 服务端与 Go 客户端的互操作端点。
 * @details 处理认证、回显和连接关闭。
 */

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>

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
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /** @brief 保存 Trojan 服务端互操作选项。 */
    struct Options final
    {
        /** @brief 服务端监听地址文本。 */
        std::string Address{"127.0.0.1:19081"};
        /** @brief 测试认证使用的密码。 */
        std::string Password{"prism"};
        /** @brief 参数不成对或存在未知选项时为 true。 */
        bool Invalid{false};
    };

    /** @brief 保存拆分出的主机和端口。 */
    struct HostPort final
    {
        /** @brief 拥有的主机文本。 */
        std::string Host;
        /** @brief 解析出的端口号。 */
        std::uint16_t Port{0};
    };

    /** @brief 一次服务端连接的处理结果。 */
    enum class ConnectionOutcome
    {
        /** @brief 接入失败且清理完成，可以继续接受连接。 */
        Retry,
        /** @brief 已回显数据并观察到对端 EOF，清理成功。 */
        Success,
        /** @brief 连接处理或清理失败。 */
        Failure
    };

    /**
     * @brief 解析十进制端口号。
     * @param Value 待解析文本。
     * @return 有效的 0 至 65535 端口值；格式或范围无效时返回空。
     */
    [[nodiscard]] auto ParsePort(std::string_view Value)
        -> std::optional<std::uint16_t>
    {
        if (Value.empty())
            return std::nullopt;
        std::uint32_t Port = 0;
        const auto* Begin = Value.data();
        const auto* End = Begin + Value.size();
        const auto [Parsed, Error] = std::from_chars(Begin, End, Port);
        if (Error != std::errc{} || Parsed != End || Port > 65535)
            return std::nullopt;
        return static_cast<std::uint16_t>(Port);
    }

    /**
     * @brief 将地址文本拆分为主机与端口。
     * @param Value 待拆分的地址文本。
     * @return 包含主机副本和端口的结果；拆分或端口解析失败时返回空。
     */
    [[nodiscard]] auto SplitHostPort(std::string_view Value)
        -> std::optional<HostPort>
    {
        if (Value.starts_with('['))
        {
            const auto Closing = Value.find(']');
            if (Closing == std::string_view::npos || Closing + 2 > Value.size() || Value[Closing + 1] != ':')
                return std::nullopt;
            const auto Port = ParsePort(Value.substr(Closing + 2));
            if (!Port)
                return std::nullopt;
            return HostPort{std::string(Value.substr(1, Closing - 1)), *Port};
        }
        const auto Separator = Value.find_last_of(':');
        if (Separator == std::string_view::npos || Separator == 0)
            return std::nullopt;
        const auto Port = ParsePort(Value.substr(Separator + 1));
        if (!Port)
            return std::nullopt;
        return HostPort{std::string(Value.substr(0, Separator)), *Port};
    }

    /**
     * @brief 从参数对读取 Trojan 服务端选项。
     * @param Argc 参数总数。
     * @param Argv 进程参数数组，仅在解析期间借用。
     * @return 解析后的选项；参数不成对或存在未知选项时设置 Invalid。
     */
    [[nodiscard]] auto ParseOptions(int Argc, char** Argv)
        -> Options
    {
        Options Result;
        if ((Argc - 1) % 2 != 0)
        {
            Result.Invalid = true;
            return Result;
        }
        for (int Index = 1; Index + 1 < Argc; Index += 2)
        {
            const std::string_view Key = Argv[Index];
            const std::string_view Value = Argv[Index + 1];
            if (Key == "-addr")
                Result.Address = Value;
            else if (Key == "-password")
                Result.Password = Value;
            else
                Result.Invalid = true;
        }
        return Result;
    }

    /**
     * @brief 接受一条 Trojan 连接并回显数据。
     * @param Socket 接管的 TCP 连接。
     * @param OptionsValue 认证选项，借用至协程结束。
     * @return 等待会话结束；接入失败且清理成功可重试，回显后收到 EOF 并清理成功为成功，其余为失败。
     */
    [[nodiscard]] auto ServeConnection(Tcp::socket Socket, const Options& OptionsValue)
        -> Net::awaitable<ConnectionOutcome>
    {
        auto Raw = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        const Prism::Trojan::ServerConfig Config{OptionsValue.Password, true, false, false};
        auto AcceptResult = co_await Prism::Trojan::Accept(Raw, Config);
        if (!AcceptResult)
        {
            const auto Native = Prism::Fault::ToNative(AcceptResult.error());
            const auto Close = Raw->Close();
            const auto Drain = co_await Raw->Activity()->Drain();
            if (!Close || !Drain)
            {
                std::fprintf(stderr, "FAIL: Trojan reject close drain\n");
                co_return ConnectionOutcome::Failure;
            }
            std::fprintf(stderr, "FAIL: Trojan server handshake (%u): %s\n",
                static_cast<unsigned>(AcceptResult.error().Code), Native.message().c_str());
            co_return ConnectionOutcome::Retry;
        }
        if (!AcceptResult->Connection)
        {
            const auto Close = Raw->Close();
            const auto Drain = co_await Raw->Activity()->Drain();
            if (!Close || !Drain)
            {
                std::fprintf(stderr, "FAIL: protocol reject close drain\n");
                co_return ConnectionOutcome::Failure;
            }
            std::fprintf(stderr, "FAIL: protocol Accept returned an empty owner\n");
            co_return ConnectionOutcome::Retry;
        }
        auto Conn = std::move(AcceptResult->Connection);

        std::array<std::byte, 4096> Buffer{};
        bool EchoedBytes = false;
        bool PeerClosed = false;
        while (true)
        {
            const auto Read = co_await Conn->ReadSome(Buffer);
            if (Read.Bytes > Buffer.size())
            {
                const auto Close = Conn->Close();
                const auto Drain = co_await Conn->Activity()->Drain();
                if (!Close || !Drain)
                    std::fprintf(stderr, "FAIL: Trojan invalid read close drain\n");
                co_return ConnectionOutcome::Failure;
            }
            if (Read.Bytes != 0)
            {
                const auto Write =
                    co_await Conn->WriteExact(std::span<const std::byte>(Buffer.data(), Read.Bytes));
                if (Write.Failure.Failed() || Write.Bytes != Read.Bytes)
                {
                    std::fprintf(stderr, "FAIL: Trojan echo write returned %zu of %zu bytes\n", Write.Bytes,
                        Read.Bytes);
                    const auto Close = Conn->Close();
                    const auto Drain = co_await Conn->Activity()->Drain();
                    if (!Close || !Drain)
                        std::fprintf(stderr, "FAIL: Trojan relay close drain\n");
                    co_return ConnectionOutcome::Failure;
                }
                EchoedBytes = true;
            }
            if (Read.Failure.Failed())
            {
                if (Read.Failure.Code == Prism::Fault::Code::Eof)
                {
                    PeerClosed = true;
                }
                else
                {
                    const auto Native = Prism::Fault::ToNative(Read.Failure);
                    std::fprintf(stderr, "FAIL: Trojan relay read (%u): %s\n",
                        static_cast<unsigned>(Read.Failure.Code), Native.message().c_str());
                }
                break;
            }
            if (Read.Bytes == 0)
            {
                std::fprintf(stderr, "FAIL: Trojan relay read made no progress without EOF\n");
                break;
            }
        }
        const auto Close = Conn->Close();
        const auto Drain = co_await Conn->Activity()->Drain();
        if (!Close || !Drain)
        {
            std::fprintf(stderr, "FAIL: Trojan relay close drain\n");
            co_return ConnectionOutcome::Failure;
        }
        ConnectionOutcome Outcome;
        if (PeerClosed && EchoedBytes)
        {
            Outcome = ConnectionOutcome::Success;
        }
        else
        {
            Outcome = ConnectionOutcome::Failure;
        }
        co_return Outcome;
    }

    /**
     * @brief 监听并处理 Trojan 互操作连接。
     * @param OptionsValue 按值接收的监听和认证选项。
     * @return 成功回显后返回 0，运行失败返回 1，监听地址无效返回 2。
     * @details 可重试的接入失败后继续接收。
     */
    [[nodiscard]] auto RunServer(Options OptionsValue)
        -> Net::awaitable<int>
    {
        const auto Listen = SplitHostPort(OptionsValue.Address);
        if (!Listen)
        {
            std::fprintf(stderr, "FAIL: malformed listen address\n");
            co_return 2;
        }
        boost::system::error_code AddressError;
        const auto Address = Net::ip::make_address(Listen->Host, AddressError);
        if (AddressError)
        {
            std::fprintf(stderr, "FAIL: listen address is not an IP literal\n");
            co_return 2;
        }
        boost::system::error_code Error;
        Tcp::acceptor Acceptor(co_await Net::this_coro::executor);
        if (Address.is_v4())
        {
            Acceptor.open(Tcp::v4(), Error);
        }
        else
        {
            Acceptor.open(Tcp::v6(), Error);
        }
        if (Error)
        {
            std::fprintf(stderr, "FAIL: acceptor open: %s\n", Error.message().c_str());
            co_return 1;
        }
#if !defined(_WIN32)
        Acceptor.set_option(Tcp::acceptor::reuse_address(true), Error);
        if (Error)
        {
            std::fprintf(stderr, "FAIL: acceptor reuse address: %s\n", Error.message().c_str());
            co_return 1;
        }
#endif
        Acceptor.bind(Tcp::endpoint(Address, Listen->Port), Error);
        if (Error)
        {
            std::fprintf(stderr, "FAIL: acceptor bind: %s\n", Error.message().c_str());
            co_return 1;
        }
        Acceptor.listen(Net::socket_base::max_listen_connections, Error);
        if (Error)
        {
            std::fprintf(stderr, "FAIL: listen: %s\n", Error.message().c_str());
            co_return 1;
        }
        std::printf("READY: Prism Trojan server on %s\n", OptionsValue.Address.c_str());
        std::fflush(stdout);
        while (true)
        {
            boost::system::error_code AcceptError;
            auto Socket =
                co_await Acceptor.async_accept(Net::redirect_error(Net::use_awaitable, AcceptError));
            if (AcceptError)
                co_return 1;
            const auto Outcome = co_await ServeConnection(std::move(Socket), OptionsValue);
            if (Outcome == ConnectionOutcome::Success)
                co_return 0;
            if (Outcome == ConnectionOutcome::Failure)
                co_return 1;
        }
    }

    /**
     * @brief 在服务端协程异常结束时输出失败信息。
     * @param Exception 协程完成时交付的异常，可为空。
     */
    auto ReportCompletion(const std::exception_ptr& Exception)
        -> void
    {
        if (!Exception)
            return;
        std::fprintf(stderr, "FAIL: Trojan server coroutine exception\n");
    }
} // namespace

/**
 * @brief 启动 Trojan 服务端互操作场景。
 * @param Argc 参数总数。
 * @param Argv 进程参数数组。
 * @return 成功返回 0，运行失败返回 1，参数或监听地址无效返回 2。
 */
auto main(int Argc, char** Argv)
    -> int
{
    const auto OptionsValue = ParseOptions(Argc, Argv);
    if (OptionsValue.Invalid)
    {
        std::fprintf(stderr, "FAIL: unsupported Trojan server option\n");
        return 2;
    }
    Net::io_context Io;
    int ExitCode = 1;
    auto Run = [&Io, &ExitCode, OptionsValue]() -> Net::awaitable<void>
    {
        ExitCode = co_await RunServer(OptionsValue);
        (void)Io;
    };
    Net::co_spawn(Io, Run(),
        [&Io, &ExitCode](std::exception_ptr Exception)
        {
            ReportCompletion(Exception);
            if (Exception)
                ExitCode = 1;
        });
    Io.run();
    return ExitCode;
}
