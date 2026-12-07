/**
 * @file TrojanCli.cpp
 * @brief Prism Trojan TCP 客户端与 Go 服务端的互操作端点。
 * @details 校验回显后请求关闭并等待排空。
 */

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Dialer/Egress.hpp>
#include <Prism/Protocols/Proxy/Trojan/Trojan.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/this_coro.hpp>

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /** @brief 保存 Trojan 客户端互操作选项。 */
    struct Options final
    {
        /** @brief 服务端地址文本。 */
        std::string Address{"127.0.0.1:19081"};
        /** @brief 测试认证使用的密码。 */
        std::string Password{"prism"};
        /** @brief 请求中的目标地址文本。 */
        std::string Target{"example.com:443"};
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
     * @brief 将目标文本转换为 Trojan 地址。
     * @param Value 待转换的主机和端口文本。
     * @return 转换后的地址；主机和端口拆分失败时返回空。
     */
    [[nodiscard]] auto MakeTarget(std::string_view Value)
        -> std::optional<Prism::Trojan::Address>
    {
        const auto HostPortValue = SplitHostPort(Value);
        if (!HostPortValue)
            return std::nullopt;
        boost::system::error_code Error;
        const auto Address = Net::ip::make_address(HostPortValue->Host, Error);
        Prism::Trojan::AddressType Type;
        if (Error)
        {
            Type = Prism::Trojan::AddressType::Domain;
        }
        else if (Address.is_v4())
        {
            Type = Prism::Trojan::AddressType::Ipv4;
        }
        else
        {
            Type = Prism::Trojan::AddressType::Ipv6;
        }
        return Prism::Trojan::Address{Type, HostPortValue->Host, HostPortValue->Port};
    }

    /**
     * @brief 从参数对读取互操作客户端选项。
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
            else if (Key == "-target")
                Result.Target = Value;
            else
                Result.Invalid = true;
        }
        return Result;
    }

    /**
     * @brief 连接服务端，发送载荷并校验回显。
     * @param OptionsValue 服务端、目标和认证选项。
     * @return 等待场景完成；成功返回 0，场景失败返回 1，地址格式错误返回 2。
     */
    [[nodiscard]] auto RunClient(Options OptionsValue)
        -> Net::awaitable<int>
    {
        const auto Server = SplitHostPort(OptionsValue.Address);
        const auto Target = MakeTarget(OptionsValue.Target);
        if (!Server || !Target)
        {
            std::fprintf(stderr, "FAIL: malformed server or target address\n");
            co_return 2;
        }
        Prism::Network::DialEgress Dialer({co_await Net::this_coro::executor, {}, std::chrono::seconds(10)});
        auto DialResult = co_await Dialer.Connect(Prism::Network::Target{
            Prism::Network::ParseHost(Server->Host).value_or(Prism::Network::Host{}), Server->Port});
        if (!DialResult)
        {
            const auto Native = Prism::Fault::ToNative(DialResult.error());
            std::fprintf(stderr, "FAIL: TCP dial: %s\n", Native.message().c_str());
            co_return 1;
        }
        const Prism::Trojan::ClientConfig Config{OptionsValue.Password};
        auto ConnectResult = co_await Prism::Trojan::Connect(
            Prism::Trojan::ConnectParameters{std::move(*DialResult), Config, *Target});
        if (!ConnectResult)
        {
            const auto Native = Prism::Fault::ToNative(ConnectResult.error());
            std::fprintf(stderr, "FAIL: Trojan client handshake (%u): %s\n",
                static_cast<unsigned>(ConnectResult.error().Code), Native.message().c_str());
            co_return 1;
        }
        if (!*ConnectResult)
        {
            std::fprintf(stderr, "FAIL: protocol Connect returned an empty owner\n");
            co_return 1;
        }
        auto Conn = std::move(*ConnectResult);
        constexpr std::string_view Payload{"prism-trojan-external-interop-payload"};
        const auto PayloadBytes =
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Payload.data()), Payload.size());
        const auto Written = co_await Conn->WriteExact(PayloadBytes);
        if (Written.Failure.Failed() || Written.Bytes != PayloadBytes.size())
        {
            const auto Close = Conn->Close();
            const auto Drain = co_await Conn->Activity()->Drain();
            if (!Close || !Drain)
                std::fprintf(stderr, "FAIL: Trojan close drain\n");
            std::fprintf(stderr, "FAIL: Trojan client write\n");
            co_return 1;
        }
        std::array<std::byte, Payload.size()> Echo{};
        const auto Read = co_await Conn->ReadExact(std::span<std::byte>(Echo));
        const auto Close = Conn->Close();
        const auto Drain = co_await Conn->Activity()->Drain();
        if (!Close || !Drain || Read.Failure.Failed() || Read.Bytes != Payload.size() ||
            std::memcmp(Echo.data(), Payload.data(), Payload.size()) != 0)
        {
            std::fprintf(stderr, "FAIL: Trojan external echo mismatch\n");
            co_return 1;
        }
        std::printf("PASS: Prism Trojan client -> Go reference server\n");
        co_return 0;
    }
} // namespace

/**
 * @brief 启动 Trojan 客户端互操作场景。
 * @param Argc 参数总数。
 * @param Argv 进程参数数组。
 * @return 成功返回 0，场景失败返回 1，参数或地址格式错误返回 2。
 */
auto main(int Argc, char** Argv)
    -> int
{
    const auto OptionsValue = ParseOptions(Argc, Argv);
    if (OptionsValue.Invalid)
    {
        std::fprintf(stderr, "FAIL: unsupported Trojan client option\n");
        return 2;
    }
    Net::io_context Io;
    int ExitCode = 1;
    auto Run = [OptionsValue, &ExitCode]() -> Net::awaitable<void>
    { ExitCode = co_await RunClient(OptionsValue); };
    Net::co_spawn(Io, Run(),
        [](std::exception_ptr Exception)
        {
            if (Exception)
                std::fprintf(stderr, "FAIL: Trojan client coroutine exception\n");
        });
    Io.run();
    return ExitCode;
}
