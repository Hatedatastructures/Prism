/**
 * @file VmessSrv.cpp
 * @brief Prism VMess 服务端与 sing-vmess 客户端的互操作端点。
 * @details 接受流或数据报会话并处理回显。
 */

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>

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
#include <variant>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /** @brief 保存该互操作入口的运行模式和连接参数。 */
    struct Options final
    {
        std::string Address{"127.0.0.1:19083"};
        std::array<std::uint8_t, 16> Uuid{0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3, 0xa4, 0x56, 0x42,
            0x66, 0x14, 0x17, 0x40, 0x00};
        bool Invalid{false};
    };

    /** @brief 保存解析出的主机和端口。 */
    struct HostPort final
    {
        std::string Host;
        std::uint16_t Port{0};
    };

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

    [[nodiscard]] auto ParseUuidText(std::string_view Value)
        -> std::optional<std::array<std::uint8_t, 16>>
    {
        std::array<std::uint8_t, 16> Result{};
        if (!Prism::Vmess::ParseUuid(Value, Result))
            return std::nullopt;
        return Result;
    }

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
            else if (Key == "-uuid")
            {
                if (const auto Uuid = ParseUuidText(Value))
                    Result.Uuid = *Uuid;
                else
                    Result.Invalid = true;
            }
            else
                Result.Invalid = true;
        }
        return Result;
    }

    /**
     * @brief 回显流中读取的数据，并在结束时请求关闭。
     * @param Conn 协程持有的连接。
     * @return 等待回显结束；无原生错误的 EOF 返回 true，其余失败返回 false。
     */
    [[nodiscard]] auto EchoStream(Prism::Vmess::SharedConn Conn)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 16 * 1024> Buffer{};
        while (true)
        {
            const auto Read = co_await Conn->ReadSome(Buffer);
            if (Read.Bytes > Buffer.size())
            {
                Conn->Close();
                co_return false;
            }
            std::size_t Offset = 0;
            while (Offset < Read.Bytes)
            {
                const auto Window = std::span<const std::byte>(Buffer).subspan(Offset, Read.Bytes - Offset);
                const auto Written = co_await Conn->WriteSome(Window);
                if (Written.Bytes > Window.size())
                {
                    Conn->Close();
                    co_return false;
                }
                Offset += Written.Bytes;
                if (Written.Failure.Failed() || Written.Bytes == 0)
                {
                    Conn->Close();
                    co_return false;
                }
            }
            if (Read.Failure.Failed())
            {
                Conn->Close();
                co_return Read.Failure.Code == Prism::Fault::Code::Eof && !Read.Failure.Native;
            }
            if (Read.Bytes == 0)
            {
                Conn->Close();
                co_return false;
            }
        }
    }

    /**
     * @brief 回显数据报，收发失败后请求关闭。
     * @param Connection 协程按值持有的数据报连接。
     * @return 执行回显循环并请求关闭的异步任务。
     * @note 此处不等待连接排空，也不向调用方返回收发失败原因。
     */
    [[nodiscard]] auto EchoDatagrams(Prism::Vmess::SharedDgram Connection)
        -> Net::awaitable<void>
    {
        while (true)
        {
            std::vector<std::uint8_t> Payload;
            const auto Read = co_await Connection->AsyncReceiveDatagram(Payload);
            if (Read.Failure.Failed())
                break;
            const auto Sent = co_await Connection->AsyncSendDatagram(Payload);
            if (Sent.Failure.Failed())
                break;
        }
        Connection->Close();
    }

    /**
     * @brief 接受并处理一条 VMess 流或数据报会话。
     * @param Socket 接管的 TCP 连接。
     * @param OptionsValue 服务端选项，借用至协程结束。
     * @return 等待会话处理结束；流分支返回回显结果，数据报循环结束返回 true，接入失败返回 false。
     */
    [[nodiscard]] auto ServeConnection(Tcp::socket Socket, const Options& OptionsValue)
        -> Net::awaitable<bool>
    {
        auto Raw = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        const Prism::Vmess::ServerConfig Config{OptionsValue.Uuid};
        auto AcceptResult = co_await Prism::Vmess::AcceptSession(Raw, Config);
        if (!AcceptResult)
        {
            const auto Native = Prism::Fault::ToNative(AcceptResult.error());
            const auto Close = Raw->Close();
            const auto Drain = co_await Raw->Activity()->Drain();
            if (!Close || !Drain)
                std::fprintf(stderr, "FAIL: VMess rejected connection close drain\n");
            std::fprintf(stderr, "FAIL: VMess server handshake (%u): %s\n",
                static_cast<unsigned>(AcceptResult.error().Code), Native.message().c_str());
            co_return false;
        }
        if (auto* Datagram = std::get_if<Prism::Vmess::AcceptedDatagram>(&*AcceptResult))
        {
            if (!Datagram->Connection)
            {
                const auto Close = Raw->Close();
                const auto Drain = co_await Raw->Activity()->Drain();
                if (!Close || !Drain)
                    std::fprintf(stderr, "FAIL: empty VMess datagram close drain\n");
                std::fprintf(stderr, "FAIL: VMess AcceptSession returned an empty datagram owner\n");
                co_return false;
            }
            co_await EchoDatagrams(std::move(Datagram->Connection));
            co_return true;
        }
        auto* Stream = std::get_if<Prism::Vmess::AcceptedConnection>(&*AcceptResult);
        if (!Stream || !Stream->Connection)
        {
            const auto Close = Raw->Close();
            const auto Drain = co_await Raw->Activity()->Drain();
            if (!Close || !Drain)
                std::fprintf(stderr, "FAIL: VMess stream close drain\n");
            std::fprintf(stderr, "FAIL: VMess AcceptSession returned an empty stream owner\n");
            co_return false;
        }
        co_return co_await EchoStream(std::move(Stream->Connection));
    }

    /**
     * @brief 顺序接受会话，直至成功处理三个会话。
     * @param OptionsValue 按值持有的服务端选项。
     * @return 达到会话数返回 0，监听或接受失败返回 1，地址格式错误返回 2。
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
        std::printf("READY: Prism VMess server on %s\n", OptionsValue.Address.c_str());
        std::fflush(stdout);
        std::size_t Sessions = 0;
        while (Sessions < 3)
        {
            boost::system::error_code AcceptError;
            auto Socket =
                co_await Acceptor.async_accept(Net::redirect_error(Net::use_awaitable, AcceptError));
            if (AcceptError)
                co_return 1;
            if (co_await ServeConnection(std::move(Socket), OptionsValue))
                ++Sessions;
        }
        co_return 0;
    }

    auto ReportCompletion(const std::exception_ptr& Exception)
        -> void
    {
        if (!Exception)
            return;
        try
        {
            std::rethrow_exception(Exception);
        }
        catch (const std::exception& Error)
        {
            std::fprintf(stderr, "FAIL: VMess server coroutine exception: %s\n", Error.what());
        }
        catch (...)
        {
            std::fprintf(stderr, "FAIL: VMess server coroutine exception: unknown\n");
        }
    }
} // namespace

auto main(int Argc, char** Argv)
    -> int
{
    const auto OptionsValue = ParseOptions(Argc, Argv);
    if (OptionsValue.Invalid)
    {
        std::fprintf(stderr, "FAIL: unsupported VMess server option\n");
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
