/**
 * @file StartHelp.hpp
 * @brief 应用启动测试共享的夹具与构造辅助。
 */
#pragma once

#include <TestSupport/Fixtures/PortLease.hpp>
#include <TestSupport/Fixtures/StreamFact.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
#include <gtest/gtest.h>

#include <glaze/glaze.hpp>

#include <Prism/Application/App.hpp>
#include <Prism/Net/Services/RelaySvc.hpp>
#include <Prism/Protocols/Mux/RootBind.hpp>
#include <Prism/Protocols/Mux/SingMux/SrvStream.hpp>
#include <Prism/Application/Startup/Detail/Process.hpp>
#include <Prism/Application/Assembly/Provider.hpp>
#include <Prism/Application/Startup/Detail/Protocol.hpp>
#include <Prism/Application/Startup/Detail/StartTxn.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <Prism/Protocols/Anytls/Ingress.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>

#include "StartData.hpp"
#include "EchoSrv.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

namespace
{

    /** @brief 启动测试使用的 Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief 启动测试使用的 TCP 协议类型。 */
    using Tcp = Net::ip::tcp;

    /**
     * @brief 在字符串视图为空时返回默认文本。
     * @param Value 调用方提供的文本视图。
     * @param Fallback 空视图使用的默认文本。
     * @return 原视图或给定的默认视图；对应的底层文本须保持有效。
     */
    [[nodiscard]] auto DefaultView(const std::string_view Value, const std::string_view Fallback)
        -> std::string_view
    {
        if (Value.empty())
        {
            return Fallback;
        }
        return Value;
    }

    /**
     * @brief 将布尔值转换为小写 JSON 文本。
     * @param Value 待转换的布尔值。
     * @return true 对应 true，false 对应 false。
     */
    [[nodiscard]] auto BoolText(const bool Value)
        -> std::string_view
    {
        if (Value)
        {
            return "true";
        }
        return "false";
    }

    /**
     * @brief 格式化只含 Message 的错误说明。
     * @tparam Result 支持布尔判断及 error() 的结果类型。
     * @param Value 待格式化的结果。
     * @return 成功时为空字符串，失败时为错误 Message。
     */
    template <typename Result>
    auto FormatErrorMessage(const Result& Value)
        -> std::string
    {
        if (Value)
        {
            return {};
        }
        return Value.error().Message;
    }

    /**
     * @brief 格式化含配置路径和 Message 的错误说明。
     * @tparam Result 支持布尔判断及 error() 的结果类型。
     * @param Value 待格式化的结果。
     * @return 成功时为空字符串，失败时为 Path 与 Message。
     */
    template <typename Result>
    auto FormatStartupErrorMessage(const Result& Value)
        -> std::string
    {
        if (Value)
        {
            return {};
        }
        return Value.error().Path + ": " + Value.error().Message;
    }

    /** @brief SOCKS5 启动配置使用的协议 JSON。 */
    inline constexpr std::string_view ValidSocks5Protocol =
        R"([{"Id":"protocol-socks5","Name":"socks5","Builtin":"socks5","Requires":[]}])";
    /** @brief HTTP 启动配置使用的协议 JSON。 */
    inline constexpr std::string_view ValidHttpProtocol =
        R"([{"Id":"protocol-http","Name":"http","Builtin":"http","Requires":[]}])";
    /** @brief VLESS 启动配置使用的协议 JSON。 */
    inline constexpr std::string_view ValidVlessProtocol =
        R"([{"Id":"protocol-vless","Name":"vless","Builtin":"vless","Requires":[]}])";
    /** @brief Trojan 启动配置使用的协议 JSON。 */
    inline constexpr std::string_view ValidTrojanProtocol =
        R"([{"Id":"protocol-trojan","Name":"trojan","Builtin":"trojan","Requires":[]}])";
    /** @brief VMess 启动配置使用的协议 JSON。 */
    inline constexpr std::string_view ValidVmessProtocol =
        R"([{"Id":"protocol-vmess","Name":"vmess","Builtin":"vmess","Requires":[]}])";
    /** @brief Shadowsocks 2022 启动配置使用的协议 JSON。 */
    inline constexpr std::string_view ValidShadowsocks2022Protocol =
        R"([{"Id":"protocol-shadowsocks2022","Name":"ss2022","Builtin":"ss2022","Requires":[]}])";
    /** @brief AnyTLS 启动配置使用的协议 JSON。 */
    inline constexpr std::string_view ValidAnyTlsProtocol =
        R"([{"Id":"protocol-anytls","Name":"anytls","Builtin":"anytls","Requires":[]}])";
    /** @brief 混合 TCP 入口测试使用的协议列表 JSON。 */
    inline constexpr std::string_view ValidMixedTcpProtocols =
        R"([{"Id":"protocol-http","Name":"http","Builtin":"http","Requires":[]},{"Id":"protocol-socks5","Name":"socks5","Builtin":"socks5","Requires":[]},{"Id":"protocol-trojan","Name":"trojan","Builtin":"trojan","Requires":[]}])";

    /** @brief VMess 测试账户使用的 UUID 文本。 */
    inline constexpr std::string_view VmessUuid = "123e4567-e89b-12d3-a456-426614174000";
    /** @brief Shadowsocks 2022 测试账户使用的预共享密钥文本。 */
    inline constexpr std::string_view Shadowsocks2022Psk = "5n5ESu953i/pjIp02oZvHA==";

    /** @brief 保存生成启动测试配置时借用的文本和选项。 */
    struct ConfigurationShape final
    {
        /** @brief 默认 TCP listener 的绑定地址。 */
        std::string_view Address{"127.0.0.1"};
        /** @brief 协议列表 JSON。 */
        std::string_view Protocols{ValidSocks5Protocol};
        /** @brief UDP listener 列表 JSON；空值使用空数组。 */
        std::string_view Udp{};
        /** @brief QUIC listener 列表 JSON；空值使用空数组。 */
        std::string_view Quic{};
        /** @brief carrier 列表 JSON；空值使用空数组。 */
        std::string_view Carriers{};
        /** @brief 协议绑定列表 JSON；空值使用空数组。 */
        std::string_view Bindings{};
        /** @brief 原生 TLS 配置 JSON；空值使用禁用配置。 */
        std::string_view NativeTls{};
        /** @brief 内建组件列表 JSON；空值使用空数组。 */
        std::string_view Builtins{};
        /** @brief 日志目录文本；空值使用配置中的默认目录。 */
        std::string_view LoggingDirectory{};
        /** @brief 日志文件名。 */
        std::string_view LoggingFileName{"prism.log"};
        /** @brief 日志渲染模式。 */
        std::string_view LoggingRenderMode{"CompactHuman"};
        /** @brief 路由列表 JSON；空值使用空数组。 */
        std::string_view Routes{};
        /** @brief 默认测试账户的凭据文本。 */
        std::string_view Credential{"local-token"};
        /** @brief 账户多凭据 JSON；空值使用空对象。 */
        std::string_view Credentials{};
        /** @brief 默认测试账户引用的秘密名称。 */
        std::string_view SecretRef{};
        /** @brief 默认测试账户策略 JSON。 */
        std::string_view AccountPolicy{R"({"TrafficBytes":{"Mode":"Unlimited"}})"};
        /** @brief 写入配置的存储目录文本。 */
        std::string_view StorageDirectory{};
        /** @brief 默认 TCP listener 的识别配置 JSON。 */
        std::string_view Recognition{R"({"Mode":"MixedTrial"})"};
        /** @brief TCP listener 列表 JSON；空值时使用地址和端口生成。 */
        std::string_view TcpListeners{};
        // 默认让操作系统选择端口；固定 9090 会让并行 CTest 用例争用同一管理端点。
        /** @brief Operations 监听端口；零由系统分配。 */
        std::uint16_t OperationsPort{0};
        /** @brief 可选的 Operations Web 目录 JSON 值。 */
        std::string_view OperationsWebDirectoryJson{};
        /** @brief 关闭超时，单位为毫秒。 */
        std::uint32_t ShutdownTimeout{5000};
        /** @brief 是否启用统计。 */
        bool StatisticsEnabled{true};
        /** @brief 统计刷新间隔，单位为毫秒。 */
        std::uint32_t StatisticsInterval{1000};
    };

    /**
     * @brief 选择测试日志目录。
     * @param Configured 配置形状提供的目录文本。
     * @return 已配置目录；为空时返回空路径。
     */
    [[nodiscard]] auto MakeLoggingDirectory(const std::string_view Configured)
        -> std::filesystem::path
    {
        if (Configured.empty())
        {
            return {};
        }
        return std::filesystem::path(Configured);
    }

    /**
     * @brief 选择测试存储目录。
     * @param Shape 配置形状及存储目录覆盖值。
     * @param ConfigurationPath 当前临时配置路径。
     * @return 配置目录；未指定时返回配置同级 data 下以配置名命名的路径。
     */
    [[nodiscard]] auto MakeStorageDirectory(const ConfigurationShape& Shape,
                                            const std::filesystem::path& ConfigurationPath)
        -> std::filesystem::path
    {
        if (Shape.StorageDirectory.empty())
        {
            return ConfigurationPath.parent_path() / "data" / ConfigurationPath.stem();
        }
        return std::filesystem::path(Shape.StorageDirectory);
    }

    /**
     * @brief 构造 TCP listener JSON 片段。
     * @param Port 未显式指定 listener 时使用的端口。
     * @param Shape 包含 listener 覆盖值的配置形状。
     * @return 显式 listener JSON 或其自动构造结果。
     */
    [[nodiscard]] auto MakeTcpEndpoints(const std::uint16_t Port, const ConfigurationShape& Shape)
        -> std::string
    {
        if (!Shape.TcpListeners.empty())
        {
            return std::string(Shape.TcpListeners);
        }
        return std::string("[{\"Id\":\"tcp-main\",\"Address\":\"") + std::string(Shape.Address) +
            "\",\"Port\":" + std::to_string(Port) +
            ",\"Timeout\":5000,\"Recognition\":" + std::string(Shape.Recognition) + "}]";
    }

    /**
     * @brief 组装应用测试使用的启动选项。
     * @param Path 构造期间读取并复制的配置路径。
     * @param Output 可选输出流；非空时由调用方持有并在应用使用期间保活。
     * @return 含配置路径和借用输出流的选项。
     */
    [[nodiscard]] auto MakeOptions(const std::filesystem::path& Path, std::ostream* Output = nullptr)
        -> Prism::Application::Options;

    /** @brief 管理启动测试配置及其选定的清理路径。 */
    class TemporaryConfiguration final
    {
    public:
        /**
         * @brief 根据测试形状写入临时配置。
         * @param Port 未指定监听列表时使用的 TCP 端口。
         * @param Shape 配置片段和选项；其中视图须在构造完成前有效。
         * @note JSON 片段和字符串原样写入，不进行转义。
         */
        explicit TemporaryConfiguration(const std::uint16_t Port, const ConfigurationShape Shape = {})
            : Path_(std::filesystem::temp_directory_path() /
                    ("PrismApplication-" +
                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".json")),
              LoggingDirectory_(MakeLoggingDirectory(Shape.LoggingDirectory)),
              StorageDirectory_(MakeStorageDirectory(Shape, Path_))
        {
            const auto TcpEndpoints = MakeTcpEndpoints(Port, Shape);
            std::ofstream File(Path_, std::ios::binary);
            File << R"json({
    "SchemaVersion": 1,
    "Runtime": {
        "WorkerCount": 2,
        "RequiredCapabilities": [],
        "SessionTimeout": 30000
    },
    "Listeners": {
        "Tcp": )json"
                 << TcpEndpoints << R"json(,
        "Udp": )json"
                 << DefaultView(Shape.Udp, "[]") << R"json(,
        "Quic": )json"
                 << DefaultView(Shape.Quic, "[]") << R"json(,
        "Timeout": 5000
    },
    "NativeTls": )json"
                 << DefaultView(
                        Shape.NativeTls,
                        R"json({"Enabled":false,"CertificateFile":"","PrivateKeyFile":""})json")
                 << R"json(,
    "Builtins": )json"
                 << DefaultView(Shape.Builtins, "[]") << R"json(,
    "Protocols": )json"
                 << Shape.Protocols << R"json(,
    "Carriers": )json"
                 << DefaultView(Shape.Carriers, "[]") << R"json(,
    "ProtocolBindings": )json"
                 << DefaultView(Shape.Bindings, "[]") << R"json(,
    "Accounts": [{
        "Id": "local",
        "SecretRef": ")json"
                 << Shape.SecretRef << R"json(",
        "Credential": ")json"
                 << Shape.Credential << R"json(",
        "Credentials": )json"
                 << DefaultView(Shape.Credentials, "{}") << R"json(
        ,"Policy": )json"
                 << Shape.AccountPolicy << R"json(
    }],
    "Routes": )json"
                 << DefaultView(Shape.Routes, "[]") << R"json(,
    "Dns": {"Servers": ["1.1.1.1"], "Timeout": 1000},
    "Logging": {
        "Level": "Trace",
        "Directory": ")json"
                 << DefaultView(Shape.LoggingDirectory, "logs")
                 << R"json(",
        "FileName": ")json"
                 << Shape.LoggingFileName << R"json(",
         "RenderMode": ")json"
                 << Shape.LoggingRenderMode << R"json(",
         "Console": false
    },
    "Statistics": {"Enabled": )json"
                 << BoolText(Shape.StatisticsEnabled) << R"json(, "Interval": )json"
                 << Shape.StatisticsInterval << R"json(},
    "Operations": {"Enabled": true, "Endpoint": "127.0.0.1:)json"
                 << Shape.OperationsPort << R"json(", "Timeout": 1000)json";
            if (!Shape.OperationsWebDirectoryJson.empty())
            {
                File << ", \"WebDirectory\": " << Shape.OperationsWebDirectoryJson;
            }
            File << R"json(},
    "Storage": {"Directory": ")json"
                 << Shape.StorageDirectory << R"json(", "HistoryMaxBytes": 4194304},
    "HotReload": {"Enabled": true, "AckTimeout": 5000},
    "Shutdown": {"Timeout": )json"
                 << Shape.ShutdownTimeout << R"json(}
})json";
        }

        /**
         * @brief 尝试删除配置文件以及选定的日志和存储目录。
         * @note 包括调用方指定的目录；默认日志目录不在此处清理，删除错误被忽略。
         */
        ~TemporaryConfiguration()
        {
            std::error_code Error;
            std::filesystem::remove(Path_, Error);
            if (!LoggingDirectory_.empty())
            {
                std::filesystem::remove_all(LoggingDirectory_, Error);
            }
            if (!StorageDirectory_.empty())
            {
                std::filesystem::remove_all(StorageDirectory_, Error);
            }
        }

        /**
         * @brief 获取临时配置路径。
         * @return 借用的路径引用，在本对象存活期间有效。
         */
        [[nodiscard]] auto Path() const
            -> const std::filesystem::path&
        {
            return Path_;
        }

    private:
        /** @brief 本夹具写入并尝试删除的临时配置路径。 */
        std::filesystem::path Path_;
        /** @brief 析构时尝试删除的显式日志目录。 */
        std::filesystem::path LoggingDirectory_;
        /** @brief 析构时尝试删除的存储目录。 */
        std::filesystem::path StorageDirectory_;
    };

    /**
     * @brief 探测 TCP 测试端口并取得租约。
     * @return 已取得测试租约的端口号；调用方仍须绑定。
     */
    [[nodiscard]] auto FindFreePort()
        -> std::uint16_t
    {
        return Prism::Testing::PortReservation::ReserveTcpPort();
    }

    /**
     * @brief 探测 UDP 测试端口并取得租约。
     * @return 已取得测试租约的端口号；调用方仍须绑定。
     */
    [[nodiscard]] auto FindFreeUdpPort()
        -> std::uint16_t
    {
        return Prism::Testing::PortReservation::ReserveUdpPort();
    }

    /**
     * @brief 构造只提供不受支持密码套件的 ClientHello。
     * @return 构造的 TLS ClientHello 字节。
     */
    auto MakeUnsupportedCipherClientHello()
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> ClientHello{0x16, 0x03, 0x01, 0x00, 0x53, 0x01,
                                              0x00, 0x00, 0x4f, 0x03, 0x03};
        ClientHello.insert(ClientHello.end(), 32, 0x42);
        constexpr std::array<std::uint8_t, 45> Tail{
            0x00, 0x00, 0x02, 0xff, 0xff, 0x01, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x10, 0x00, 0x0e,
            0x00, 0x00, 0x0b, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  '.',  'c',  'o',  'm',  0x00,
            0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h',  '2',  0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04};
        ClientHello.insert(ClientHello.end(), Tail.begin(), Tail.end());
        return ClientHello;
    }

    /**
     * @brief 同步查询本机 Operations 会话列表。
     * @param Port 本机 Operations 监听端口。
     * @return 收到的响应；连接或写入失败时为空，读取出错时可能只含部分数据。
     * @note 同步连接和读取没有独立截止时间。
     */
    auto QueryOperationsSessions(const std::uint16_t Port)
        -> std::string
    {
        Net::io_context Io;
        Tcp::socket Socket(Io);
        boost::system::error_code Error;
        Socket.connect(Tcp::endpoint(Net::ip::address_v4::loopback(), Port), Error);
        if (Error)
        {
            return {};
        }

        const auto Request = "GET /Operations/Sessions?correlation=1 HTTP/1.1\r\n"
                             "Host: 127.0.0.1:" +
            std::to_string(Port) + "\r\nConnection: close\r\n\r\n";
        Net::write(Socket, Net::buffer(Request), Error);
        if (Error)
        {
            return {};
        }

        std::array<char, 2048> Buffer{};
        std::string Response;
        for (;;)
        {
            const auto Count = Socket.read_some(Net::buffer(Buffer), Error);
            Response.append(Buffer.data(), Count);
            if (Error || Count == 0U)
            {
                break;
            }
        }
        return Response;
    }

    /** @brief 管理应用及其运行线程。 */
    class RunningApplication final
    {
    public:
        /**
         * @brief 使用指定配置路径创建应用。
         * @param Path 同步借用并复制到应用选项的配置路径。
         */
        explicit RunningApplication(const std::filesystem::path& Path) : Application_(MakeOptions(Path))
        {
        }

        /** @brief 请求停止应用并等待工作线程退出。 */
        ~RunningApplication()
        {
            Stop();
        }

        /**
         * @brief 禁止复制运行中的应用夹具。
         * @param 1 被禁止复制的夹具。
         */
        RunningApplication(const RunningApplication&) = delete;

        /**
         * @brief 禁止复制赋值运行中的应用夹具。
         * @param 1 被禁止赋值的夹具。
         * @return 此操作已禁用。
         */
        auto operator=(const RunningApplication&)
            -> RunningApplication& = delete;

        /**
         * @brief 启动应用并创建运行线程。
         * @return 应用启动成功且线程创建完成时返回 true；应用启动失败时返回 false。
         * @note 成功结果须包含至少一个 TCP 端口。
         */
        [[nodiscard]] auto Start()
            -> bool
        {
            const auto Result = Application_.Start();
            if (!Result)
            {
                return false;
            }
            Port_ = Result->TcpPorts.front();
            Thread_ = std::thread([this] { ExitCode_ = Application_.Run(); });
            return true;
        }

        /** @brief 请求应用停止并等待运行线程退出。 */
        auto Stop()
            -> void
        {
            Application_.Stop();
            if (Thread_.joinable())
            {
                Thread_.join();
            }
        }

        /**
         * @brief 读取启动结果中记录的首个 TCP 端口。
         * @return 启动成功时保存的端口；启动前为零。
         */
        [[nodiscard]] auto Port() const noexcept
            -> std::uint16_t
        {
            return Port_;
        }

        /**
         * @brief 读取运行线程记录的退出码。
         * @return 退出码；应在 Stop 等待线程退出后读取。
         */
        [[nodiscard]] auto ExitCode() const noexcept
            -> int
        {
            return ExitCode_;
        }

    private:
        /** @brief 本夹具管理的应用对象。 */
        Prism::Application::App Application_;
        /** @brief 运行应用事件循环的线程。 */
        std::thread Thread_;
        /** @brief 启动成功后保存的首个 TCP 端口。 */
        std::uint16_t Port_{0};
        /** @brief 运行线程返回的退出码。 */
        int ExitCode_{0};
    };

    /**
     * @brief 同步写入全部给定字节。
     * @param Socket 同步借用的套接字。
     * @param Bytes 同步借用的待写字节。
     * @return 写入未报告错误时为 true，否则为 false。
     */
    [[nodiscard]] auto WriteBytes(Tcp::socket& Socket, const std::string_view Bytes)
        -> bool
    {
        boost::system::error_code Error;
        Net::write(Socket, Net::buffer(Bytes.data(), Bytes.size()), Error);
        return !Error;
    }

    /**
     * @brief 同步读取 HTTP 响应头及 Content-Length 指定的正文。
     * @param Socket 借用的套接字，由调用方关闭。
     * @return 已收到的响应；读取出错或长度不匹配时可能不完整。
     * @note 同步读取没有截止时间，长度字段搜索不限于响应头，调用方须保证格式完整。
     */
    [[nodiscard]] auto ReadHttpResponse(Tcp::socket& Socket)
        -> std::string
    {
        std::array<char, 4096> Buffer{};
        std::string Response;
        while (Response.find("\r\n\r\n") == std::string::npos)
        {
            boost::system::error_code Error;
            const auto Count = Socket.read_some(Net::buffer(Buffer), Error);
            if (Error || Count == 0U)
            {
                break;
            }
            Response.append(Buffer.data(), Count);
        }
        const auto HeadersEnd = Response.find("\r\n\r\n");
        const auto LengthStart = Response.find("Content-Length:");
        if (HeadersEnd == std::string::npos || LengthStart == std::string::npos)
        {
            return Response;
        }
        const auto ValueStart = Response.find_first_not_of(" \t", LengthStart + 15U);
        const auto ValueEnd = Response.find("\r\n", ValueStart);
        std::size_t Length{};
        const auto [End, Error] =
            std::from_chars(Response.data() + ValueStart, Response.data() + ValueEnd, Length, 10);
        if (Error != std::errc{} || End != Response.data() + ValueEnd)
        {
            return Response;
        }
        const auto BodyStart = HeadersEnd + 4U;
        while (Response.size() < BodyStart + Length)
        {
            boost::system::error_code ReadError;
            const auto Count = Socket.read_some(Net::buffer(Buffer), ReadError);
            if (ReadError || Count == 0U)
            {
                break;
            }
            Response.append(Buffer.data(), Count);
        }
        return Response;
    }

    /**
     * @brief 同步读满固定大小的字节数组。
     * @tparam Size 目标数组的字节数。
     * @param Socket 同步借用的套接字。
     * @param[out] Bytes 接收数据的数组；失败时可能已部分修改。
     * @return 读取未报告错误时为 true，否则为 false。
     */
    template <std::size_t Size>
    [[nodiscard]] auto ReadBytes(Tcp::socket& Socket, std::array<std::uint8_t, Size>& Bytes)
        -> bool
    {
        boost::system::error_code Error;
        Net::read(Socket, Net::buffer(Bytes), Error);
        return !Error;
    }

    /**
     * @brief 同步读取 SOCKS5 回复头和按地址类型决定的尾部。
     * @param Socket 借用的套接字，由调用方关闭。
     * @param[out] Reply 读取回复头后写入的回复码；后续读取失败时也可能已写入。
     * @return 所需读取均成功时返回 true，否则返回 false。
     * @note 不校验版本；未知地址类型按无尾部处理。
     */
    [[nodiscard]] auto ReadSocks5Reply(Tcp::socket& Socket, std::uint8_t& Reply)
        -> bool
    {
        std::array<std::uint8_t, 4> Head{};
        if (!ReadBytes(Socket, Head))
        {
            return false;
        }
        Reply = Head[1];
        std::size_t Remaining = SocksReplyTailBytes(Head[3]);
        if (Head[3] == 0x03)
        {
            std::array<std::uint8_t, 1> Length{};
            if (!ReadBytes(Socket, Length))
            {
                return false;
            }
            Remaining = static_cast<std::size_t>(Length[0]) + 2U;
        }
        std::vector<std::uint8_t> Tail(Remaining);
        if (Tail.empty())
        {
            return true;
        }
        boost::system::error_code Error;
        Net::read(Socket, Net::buffer(Tail), Error);
        return !Error;
    }

    /**
     * @brief 使用固定用户名执行 SOCKS5 用户名密码握手。
     * @param Socket 借用的套接字，由调用方关闭。
     * @param Password 借用至调用返回的密码；长度须不超过 255 字节。
     * @param[out] Status 接收认证状态或本地失败阶段码。
     * @return 成功读取认证回复时返回 true，认证拒绝也由 Status 表示；其他失败返回 false。
     */
    [[nodiscard]] auto Authenticate(Tcp::socket& Socket, const std::string_view Password,
                                    std::uint8_t& Status)
        -> bool
    {
        if (!WriteBytes(Socket, std::string("\x05\x01\x02", 3)))
        {
            Status = 0xfe;
            return false;
        }
        std::array<std::uint8_t, 2> MethodReply{};
        if (!ReadBytes(Socket, MethodReply))
        {
            Status = 0xfd;
            return false;
        }
        if (MethodReply[1] != 0x02)
        {
            Status = MethodReply[1];
            return false;
        }
        std::string Authentication("\x01\x05local", 7);
        Authentication.push_back(static_cast<char>(Password.size()));
        Authentication.append(Password);
        if (!WriteBytes(Socket, Authentication))
        {
            Status = 0xfc;
            return false;
        }
        std::array<std::uint8_t, 2> AuthenticationReply{};
        if (!ReadBytes(Socket, AuthenticationReply))
        {
            Status = 0xfb;
            return false;
        }
        Status = AuthenticationReply[1];
        return true;
    }

    /**
     * @brief 发送 SOCKS5 握手并读取服务端选择的认证方法。
     * @tparam Stream 支持 Asio 同步读写的流类型。
     * @param Socket 同步借用的流。
     * @return 读写成功且版本为 SOCKS5 时返回方法字节，否则返回空值。
     */
    template <typename Stream>
    [[nodiscard]] auto Socks5AuthMethod(Stream& Socket)
        -> std::optional<std::uint8_t>
    {
        constexpr std::array<std::uint8_t, 3> Greeting{0x05, 0x01, 0x02};
        std::array<std::uint8_t, 2> Reply{};
        boost::system::error_code Error;
        Net::write(Socket, Net::buffer(Greeting), Error);
        if (Error)
        {
            return std::nullopt;
        }
        Net::read(Socket, Net::buffer(Reply), Error);
        if (Error || Reply[0] != 0x05)
        {
            return std::nullopt;
        }
        return Reply[1];
    }

    /**
     * @brief 构造指向指定配置文件和输出流的启动选项。
     * @param Path 构造时复制的配置文件路径。
     * @param Output 可选输出流；调用方保持其生命周期。
     * @return 含配置文件路径和输出流指针的启动选项。
     */
    [[nodiscard]] auto MakeOptions(const std::filesystem::path& Path, std::ostream* Output)
        -> Prism::Application::Options
    {
        Prism::Application::Options Options;
        Options.ConfigurationPath = Path;
        Options.Output = Output;
        return Options;
    }

} // namespace

namespace
{
    /**
     * @brief 等待一次统计刷新后检查计数并安排停机。
     * @param Runtime 通过共享所有权持有的运行时，其 Traffic 须保持有效。
     * @return 等待计数断言与停机请求发起完成。
     */
    auto ObserveTrafficInterval(std::shared_ptr<Prism::Application::App::AppState> Runtime)
        -> Net::awaitable<void>
    {
        Net::steady_timer AfterFlush(Runtime->Io);
        AfterFlush.expires_at(Runtime->StatisticsFlushTimer.expiry() + std::chrono::milliseconds{10});
        co_await AfterFlush.async_wait(Net::use_awaitable);
        EXPECT_EQ(Runtime->Traffic->Value(Prism::Statistics::Scope::Account, 11).UpBytes, 37U);
        EXPECT_EQ(Runtime->Traffic->Value(Prism::Statistics::Scope::Worker, 1).DownBytes, 41U);
        EXPECT_EQ(Runtime->Traffic->ConsumedObservations(), 1U);
        Prism::Application::Shutdown::ScheduleShutdown(Runtime);
    }
}
