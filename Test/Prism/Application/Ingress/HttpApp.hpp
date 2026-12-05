/**
 * @file HttpApp.hpp
 * @brief HTTP 正向代理真实入口测试的共享生命周期 fixture。
 */

#pragma once

#include <Prism/Application/App.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/PortLease.hpp>
#include <thread>
#include <vector>

namespace Prism::Testing::HttpForward
{

    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief 本测试夹具使用的 TCP 套接字类型。 */
    using Tcp = Net::ip::tcp;

    /** @brief 内置 local 账户使用的 Proxy-Authorization 字段值。 */
    inline constexpr std::string_view ProxyAuthorization = "Basic bG9jYWw6aHR0cC1wYXNzd29yZA==";
    /** @brief 常规套接字轮询和等待使用的两秒截止时长。 */
    inline constexpr auto IoTimeout = std::chrono::seconds(2);
    /** @brief 等待拨号失败响应及其资源排空使用的八秒截止时长。 */
    inline constexpr auto DialFailureTimeout = std::chrono::seconds(8);

    /** @brief 环回源站在写完响应后的连接策略。 */
    enum class OriginCloseMode
    {
        /** @brief 响应和后续读取结束后关闭连接。 */
        CloseAfterResponse,
        /** @brief 响应后保持连接，直至停止源站。 */
        KeepOpen
    };

    /** @brief HTTP 正向代理临时配置的日志选项。 */
    struct TemporaryConfigurationOptions final
    {
        /** @brief 日志目录；空值生成临时路径，夹具析构时尝试递归删除该路径。 */
        std::filesystem::path LogDirectory;
        /** @brief 生成配置写入的日志文件名。 */
        std::string LogFileName{"http-ingress.log"};
        /** @brief 是否启用热重载测试路径。 */
        bool HotReloadEnabled{false};
        /** @brief 是否写入内置 local 认证账户。 */
        bool IncludeTestAccount{true};
    };

    /**
     * @brief 为测试探测 TCP 端口并取得测试租约。
     * @return 已取得租约的端口号；调用方仍须绑定该端口。
     */
    [[nodiscard]] auto FindFreePort()
        -> std::uint16_t;

    /** @brief 生成单个 HTTP 真实入口测试使用的临时配置与日志目录。 */
    class TemporaryConfiguration final
    {
    public:
        /**
         * @brief 写入入口及 Operations 测试配置。
         * @param TcpPort 入口监听端口。
         * @param OperationsPort Operations 监听端口。
         * @param Options 日志目录及测试配置选项。
         */
        TemporaryConfiguration(std::uint16_t TcpPort, std::uint16_t OperationsPort,
                               TemporaryConfigurationOptions Options = {});

        /** @brief 尝试删除配置文件和日志目录，忽略删除错误。 */
        ~TemporaryConfiguration();

        /**
         * @brief 禁止复制临时配置夹具。
         * @param 1 被拒绝复制的源对象。
         */
        TemporaryConfiguration(const TemporaryConfiguration&) = delete;

        /**
         * @brief 禁止复制赋值临时配置夹具。
         * @param 1 被拒绝赋值的源对象。
         * @return 声明保留引用返回类型，但删除定义使调用无效。
         */
        auto operator=(const TemporaryConfiguration&)
            -> TemporaryConfiguration& = delete;

        /**
         * @brief 获取配置文件路径。
         * @return 借用的路径引用，在本对象存活期间有效。
         */
        [[nodiscard]] auto Path() const
            -> const std::filesystem::path&;

    private:
        /** @brief 本夹具创建并删除的配置文件路径。 */
        std::filesystem::path Path_;
        /** @brief 配置引用且析构时删除的日志目录。 */
        std::filesystem::path LogDirectory_;
    };

    /** @brief 持有真实 Application 运行线程，并负责有限生命周期内的停止与 join。 */
    class RunningApplication final
    {
    public:
        /**
         * @brief 创建使用指定配置路径的应用夹具。
         * @param Path 在构造期间读取并复制的配置路径。
         */
        explicit RunningApplication(const std::filesystem::path& Path);

        /** @brief 停止应用并等待由本夹具创建的工作线程退出。 */
        ~RunningApplication();

        /**
         * @brief 禁止复制运行中的应用夹具。
         * @param 1 被拒绝复制的源对象。
         */
        RunningApplication(const RunningApplication&) = delete;

        /**
         * @brief 禁止复制赋值运行中的应用夹具。
         * @param 1 被拒绝赋值的源对象。
         * @return 声明保留引用返回类型，但删除定义使调用无效。
         */
        auto operator=(const RunningApplication&)
            -> RunningApplication& = delete;

        /**
         * @brief 启动应用并创建运行线程。
         * @return 启动成功并创建线程时返回 true；应用启动返回错误时返回 false。
         * @note 成功结果须包含至少一个 TCP 端口。
         */
        [[nodiscard]] auto Start()
            -> bool;

        /** @brief 请求应用停止并等待运行线程退出。 */
        auto Stop()
            -> void;

        /**
         * @brief 读取启动成功后记录的入口端口。
         * @return 启动成功时保存的入口端口，否则为初始值零。
         */
        [[nodiscard]] auto Port() const noexcept
            -> std::uint16_t;

        /**
         * @brief 读取启动成功后记录的 Operations 端口。
         * @return 启动成功时保存的 Operations 端口，否则为初始值零。
         */
        [[nodiscard]] auto OperationsPort() const noexcept
            -> std::uint16_t;

        /**
         * @brief 读取运行线程记录的退出码。
         * @return 退出码；应在 Stop 等待线程退出后读取。
         */
        [[nodiscard]] auto ExitCode() const noexcept
            -> int;

        /**
         * @brief 读取应用启动失败时记录的诊断文本。
         * @return 本对象持有的文本引用；后续启动失败可能改写内容。
         */
        [[nodiscard]] auto Error() const
            -> const std::string&;

    private:
        /** @brief 本夹具启动和停止的真实应用对象。 */
        Prism::Application::App Application_;
        /** @brief 调用应用运行循环的工作线程。 */
        std::thread Thread_;
        /** @brief 启动成功结果中的首个 TCP 入口端口。 */
        std::uint16_t Port_{0};
        /** @brief 启动成功结果中的 Operations 端口。 */
        std::uint16_t OperationsPort_{0};
        /** @brief 工作线程运行循环返回的退出码。 */
        int ExitCode_{0};
        /** @brief 最近一次启动失败时拼接的诊断文本。 */
        std::string Error_;
    };

    /** @brief 接收并记录代理上游请求，可选择在响应后保持连接打开。 */
    class OriginSrv final
    {
    public:
        /** @brief 创建绑定环回临时端口并保持事件循环工作的源站。 */
        OriginSrv();

        /** @brief 停止源站线程并等待其退出。 */
        ~OriginSrv();

        /**
         * @brief 禁止复制源站夹具。
         * @param 1 被拒绝复制的源对象。
         */
        OriginSrv(const OriginSrv&) = delete;

        /**
         * @brief 禁止复制赋值源站夹具。
         * @param 1 被拒绝赋值的源对象。
         * @return 声明保留引用返回类型，但删除定义使调用无效。
         */
        auto operator=(const OriginSrv&)
            -> OriginSrv& = delete;

        /**
         * @brief 启动源站线程，接收请求后发送指定响应。
         * @param Expected 按其长度接收的请求数据，随后由测试比较内容。
         * @param Response 要发送的响应字节。
         * @param CloseMode 响应和后续读取结束后的连接策略。
         */
        auto Start(std::string Expected, std::string Response,
                   OriginCloseMode CloseMode = OriginCloseMode::CloseAfterResponse)
            -> void;

        /**
         * @brief 配置响应后还要读取的 tunnel 字节数。
         * @param Expected 仅使用其长度；内容由测试另行比较。须在 Start 前调用。
         */
        auto ExpectAfterResponse(std::string Expected)
            -> void;

        /** @brief 投递关闭并等待源站事件循环线程退出。 */
        auto Stop()
            -> void;

        /**
         * @brief 读取源站监听套接字的本机端口。
         * @return 构造时由系统分配的环回 TCP 端口。
         */
        [[nodiscard]] auto Port() const
            -> std::uint16_t;

        /**
         * @brief 等待源站接受连接或提前结束。
         * @param Timeout 最长等待时长。
         * @return 已接受连接时返回 true；超时或未接受即结束时返回 false。
         */
        [[nodiscard]] auto WaitForAccepted(std::chrono::milliseconds Timeout)
            -> bool;

        /**
         * @brief 等待源站发送响应或提前结束。
         * @param Timeout 最长等待时长。
         * @return 响应阶段无错误时返回 true；超时或阶段结束前失败时返回 false。
         */
        [[nodiscard]] auto WaitForResponse(std::chrono::milliseconds Timeout)
            -> bool;

        /**
         * @brief 等待源站标记本次处理结束。
         * @param Timeout 最长等待时长。
         * @return 已标记结束时返回 true，超时时返回 false；不表示处理一定成功。
         */
        [[nodiscard]] auto WaitForComplete(std::chrono::milliseconds Timeout)
            -> bool;

        /**
         * @brief 复制响应前已读取的预期请求字节。
         * @return 按预期长度读取完成后的字节副本；尚未完成时为空。
         */
        [[nodiscard]] auto Captured() const
            -> std::string;

        /**
         * @brief 复制发送响应前额外读取的字节。
         * @return 短时读取阶段已经捕获的额外字节副本。
         */
        [[nodiscard]] auto Extra() const
            -> std::string;

        /**
         * @brief 复制响应后收到的 tunnel 字节。
         * @return 按预期长度读取完成后的字节副本；尚未完成时为空。
         */
        [[nodiscard]] auto PostResponseCaptured() const
            -> std::string;

    private:
        /**
         * @brief 执行一次接受、读取、响应和关闭生命周期。
         * @return 等待当前源站处理流程结束。
         */
        [[nodiscard]] auto Serve()
            -> Net::awaitable<void>;

        /** @brief 标记处理完成并唤醒全部等待者。 */
        auto Complete()
            -> void;

        /**
         * @brief 记录响应阶段结果并唤醒等待者。
         * @param Succeeded 响应写入是否成功。
         */
        auto MarkResponseSent(bool Succeeded)
            -> void;

        /** @brief 驱动源站接受、读取和等待定时器的事件循环。 */
        Net::io_context Io_;
        /** @brief 在源站线程运行期间保持事件循环工作的守卫。 */
        Net::executor_work_guard<Net::io_context::executor_type> WorkGuard_;
        /** @brief 绑定系统分配环回端口的接受器。 */
        Tcp::acceptor Acceptor_;
        /** @brief 在 KeepOpen 模式下等待停止的定时器。 */
        Net::steady_timer HoldTimer_;
        /** @brief 运行源站协程的事件循环线程。 */
        std::thread Thread_;
        /** @brief 启动前设置的按长度读取的请求内容。 */
        std::string Expected_;
        /** @brief 启动前设置的响应内容。 */
        std::string Response_;
        /** @brief 响应后按长度读取的 tunnel 内容。 */
        std::string PostResponseExpected_;
        /** @brief 响应后连接关闭或保持策略。 */
        OriginCloseMode CloseMode_{OriginCloseMode::CloseAfterResponse};
        /** @brief 保护状态字段和捕获内容的互斥量。 */
        mutable std::mutex Mutex_;
        /** @brief 唤醒阶段等待者的条件变量。 */
        std::condition_variable Condition_;
        /** @brief 当前接受套接字的共享句柄，供停止流程关闭。 */
        std::shared_ptr<Tcp::socket> Socket_;
        /** @brief 是否已经接受连接。 */
        bool Accepted_{false};
        /** @brief 响应阶段是否成功完成。 */
        bool ResponseSent_{false};
        /** @brief 本次处理流程是否已结束。 */
        bool Completed_{false};
        /** @brief 响应前按预期长度读取的请求字节。 */
        std::string Captured_;
        /** @brief 发送响应前额外读取的字节。 */
        std::string Extra_;
        /** @brief 响应后按预期长度读取的 tunnel 字节。 */
        std::string PostResponseCaptured_;
    };

    /**
     * @brief 连接本机入口并将套接字设为非阻塞。
     * @param Socket 借用的套接字，由调用方关闭。
     * @param Port 本机入口端口。
     * @param[out] Failure 可选；连接或非阻塞设置失败时写入错误，成功时不修改。
     * @return 两步均成功时返回 true，否则返回 false。
     * @note 初始 connect 为同步操作。
     */
    [[nodiscard]] auto Connect(Tcp::socket& Socket, std::uint16_t Port,
                               boost::system::error_code* Failure = nullptr)
        -> bool;
    /**
     * @brief 尝试写完整段请求数据。
     * @param Socket 借用的非阻塞套接字。
     * @param Bytes 借用至调用返回的字节。
     * @return 全部写入时返回 true；错误或超时时返回 false，可能已写入部分数据。
     * @note 轮询截止时间不能中断阻塞式写入。
     */
    [[nodiscard]] auto WriteAll(Tcp::socket& Socket, std::string_view Bytes)
        -> bool;

    /** @brief 保存读取响应时收到的数据、错误和终止状态。 */
    struct ReadObservation final
    {
        /** @brief EOF 或终止前已经读取的字节。 */
        std::string Bytes;
        /** @brief 除 EOF 和可重试状态外的读取错误。 */
        boost::system::error_code Error;
        /** @brief 是否观察到对端 EOF。 */
        bool Closed{false};
        /** @brief 轮询截止时是否仍未观察到终止。 */
        bool TimedOut{false};

        /**
         * @brief 生成读取终止状态的诊断文本。
         * @return 包含状态、字节数和可选前缀的文本。
         */
        [[nodiscard]] auto Description() const
            -> std::string;
    };

    /**
     * @brief 轮询读取直到 EOF、错误或超时。
     * @param Socket 借用的非阻塞套接字；此函数不关闭它。
     * @param Timeout 用于计算轮询截止时刻的时长。
     * @return 已收数据及 EOF、错误或超时状态。
     * @note 截止时间不能中断阻塞式 read_some。
     */
    [[nodiscard]] auto ReadUntilClose(Tcp::socket& Socket, std::chrono::milliseconds Timeout = IoTimeout)
        -> ReadObservation;
    /**
     * @brief 尝试停止套接字收发并关闭，忽略错误。
     * @param Socket 借用且由本函数关闭的套接字。
     */
    auto CloseSocket(Tcp::socket& Socket)
        -> void;

    /** @brief 记录一次管理查询的目标、读取结果和错误。 */
    struct OperationsQuery final
    {
        /** @brief 请求使用的 Operations 路径。 */
        std::string Target;
        /** @brief 已写请求后的同步读取观察。 */
        ReadObservation Read;
        /** @brief 连接或非阻塞设置阶段返回的错误。 */
        boost::system::error_code Error;
        /** @brief 连接和套接字非阻塞设置是否成功。 */
        bool Connected{false};
        /** @brief Operations GET 请求是否完整写入。 */
        bool RequestWritten{false};

        /**
         * @brief 提取响应首行。
         * @return 首个 CRLF 前的状态行；无字节时为 none，缺少 CRLF 时为 partial。
         */
        [[nodiscard]] auto StatusLine() const
            -> std::string;

        /**
         * @brief 生成查询各阶段结果的诊断文本。
         * @return 含目标、状态行、失败阶段和字节数的文本。
         */
        [[nodiscard]] auto Description() const
            -> std::string;
    };

    /** @brief 保存排空检查使用的会话、账户查询及统计结果。 */
    struct OperationsDrainObservation final
    {
        /** @brief 最近一次会话列表查询。 */
        OperationsQuery Sessions;
        /** @brief 最近一次账户列表查询。 */
        OperationsQuery Accounts;
        /** @brief 会话 items 数组计数；结构无效时为空。 */
        std::optional<std::size_t> SessionItemCount;
        /** @brief 会话 items 的解析状态或结构说明。 */
        std::string SessionItemsState{"unknown"};
        /** @brief 账户 items 数组是否成功解析。 */
        bool AccountsItemsParsed{false};
        /** @brief 账户 items 的解析状态或结构说明。 */
        std::string AccountItemsState{"unknown"};
        /** @brief 各账户活动会话计数的规范化文本或结构错误标记。 */
        std::vector<std::string> AccountActiveSessions;

        /**
         * @brief 生成会话与账户排空检查的诊断文本。
         * @return 汇总两个查询、items 状态和活动计数的文本。
         */
        [[nodiscard]] auto Description() const
            -> std::string;
    };

    /**
     * @brief 查询进程 Operations 会话列表。
     * @param Port 本机 Operations 端口。
     * @return 一次完整查询各阶段保存的观察结果。
     */
    [[nodiscard]] auto ReadOperationsSessions(std::uint16_t Port)
        -> OperationsQuery;
    /**
     * @brief 查询进程 Operations 账户列表。
     * @param Port 本机 Operations 端口。
     * @return 一次完整查询各阶段保存的观察结果。
     */
    [[nodiscard]] auto ReadOperationsAccounts(std::uint16_t Port)
        -> OperationsQuery;
    /**
     * @brief 轮询 Operations 快照，检查会话和账户活动计数是否排空。
     * @param Port 本机 Operations 端口。
     * @param Timeout 用于计算轮询截止时刻的时长。
     * @param[out] Last 可选；每次查询后写入最新观察，未执行查询时不修改。
     * @return 会话为空、账户非空且各活动计数为零时返回 true，否则返回 false。
     * @note 截止时间只在每轮查询前检查，不能中断正在进行的同步查询。
     */
    [[nodiscard]] auto WaitForResourcesEmpty(std::uint16_t Port,
                                             std::chrono::milliseconds Timeout = IoTimeout,
                                             OperationsDrainObservation* Last = nullptr)
        -> bool;
    /**
     * @brief 构造环回源站的 HTTP authority 文本。
     * @param Port 环回源站端口。
     * @return 127.0.0.1:Port 形式的 authority 字符串。
     */
    [[nodiscard]] auto MakeOriginHost(std::uint16_t Port)
        -> std::string;

    namespace
    {
        /**
         * @brief 创建指向指定配置路径的应用选项。
         * @param Path 借用并复制到选项中的应用配置路径。
         * @return 只设置配置路径的应用选项值。
         */
        [[nodiscard]] auto MakeApplicationOptions(const std::filesystem::path& Path)
            -> Prism::Application::Options
        {
            Prism::Application::Options Options;
            Options.ConfigurationPath = Path;
            return Options;
        }

        /**
         * @brief 选择 HTTP 测试日志目录。
         * @param Configured 调用方提供的目录；为空时生成临时目录。
         * @return 已配置路径或生成的临时路径；不创建目录。
         */
        [[nodiscard]] auto SelectLogDirectory(std::filesystem::path&& Configured)
            -> std::filesystem::path
        {
            if (!Configured.empty())
            {
                return std::move(Configured);
            }
            return std::filesystem::temp_directory_path() /
                ("PrismHttpIngressLogs-" +
                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        }

        /**
         * @brief 选择测试账户 JSON。
         * @param IncludeTestAccount 是否需要加入内置测试账户。
         * @return 对应账户数组 JSON 的只读视图。
         */
        [[nodiscard]] auto SelectTestAccountsJson(const bool IncludeTestAccount)
            -> std::string_view
        {
            if (IncludeTestAccount)
            {
                return R"json([{"Id":"local","SecretRef":"","Credential":"http-password","Credentials":{}}])json";
            }
            return "[]";
        }

        /**
         * @brief 将布尔值转换为小写 JSON 文本。
         * @param Value 待转换的布尔值。
         * @return true 对应 true，false 对应 false。
         */
        [[nodiscard]] auto JsonBoolText(const bool Value)
            -> std::string_view
        {
            if (Value)
            {
                return "true";
            }
            return "false";
        }

    } // namespace

    /**
     * @brief 预留并返回一个可用的本机 TCP 端口。
     * @return 由测试端口预留机制释放的本机端口号。
     */
    inline auto FindFreePort()
        -> std::uint16_t
    {
        return Prism::Testing::PortReservation::ReserveTcpPort();
    }

    inline TemporaryConfiguration::TemporaryConfiguration(const std::uint16_t TcpPort,
                                                          const std::uint16_t OperationsPort,
                                                          TemporaryConfigurationOptions Options)
        : Path_(std::filesystem::temp_directory_path() /
                ("PrismHttpIngress-" +
                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".json")),
          LogDirectory_(SelectLogDirectory(std::move(Options.LogDirectory)))
    {
        std::ofstream File(Path_, std::ios::binary);
        File
            << R"json({
    "SchemaVersion": 1,
    "Runtime": {
        "WorkerCount": 1,
        "RequiredCapabilities": [],
        "SessionTimeout": 30000
    },
    "Listeners": {
        "Tcp": [{
            "Id": "tcp-http-ingress",
            "Address": "127.0.0.1",
            "Port": )json"
            << TcpPort << R"json(,
            "Timeout": 5000
        }],
        "Udp": [],
        "Quic": [],
        "Timeout": 5000
    },
    "NativeTls": {"Enabled": false, "CertificateFile": "", "PrivateKeyFile": ""},
    "Builtins": [],
    "Protocols": [{
        "Id": "protocol-http",
        "Name": "http",
        "Builtin": "http",
        "Requires": []
    }],
    "Carriers": [],
    "ProtocolBindings": [],
    "Accounts": )json"
            << SelectTestAccountsJson(Options.IncludeTestAccount)
            << R"json(,
    "Routes": [],
    "Dns": {"Servers": ["1.1.1.1"], "Timeout": 1000},
    "Logging": {
        "Level": "Trace",
        "Directory": ")json"
            << LogDirectory_.generic_string() << R"json(",
        "FileName": ")json"
            << Options.LogFileName << R"json(",
        "RenderMode": "CompactHuman",
        "Console": false
    },
    "Statistics": {"Enabled": true, "Interval": 1000},
    "Operations": {"Enabled": true, "Endpoint": "127.0.0.1:)json"
            << OperationsPort << R"json(", "Timeout": 1000},
    "HotReload": {"Enabled": )json"
            << JsonBoolText(Options.HotReloadEnabled) << R"json(, "AckTimeout": 5000},
    "Shutdown": {"Timeout": 5000}
})json";
    }

    inline TemporaryConfiguration::~TemporaryConfiguration()
    {
        std::error_code Error;
        std::filesystem::remove(Path_, Error);
        std::filesystem::remove_all(LogDirectory_, Error);
    }

    inline auto TemporaryConfiguration::Path() const
        -> const std::filesystem::path&
    {
        return Path_;
    }

    inline RunningApplication::RunningApplication(const std::filesystem::path& Path)
        : Application_(MakeApplicationOptions(Path))
    {
    }

    inline RunningApplication::~RunningApplication()
    {
        Stop();
    }

    inline auto RunningApplication::Start()
        -> bool
    {
        const auto Result = Application_.Start();
        if (!Result)
        {
            Error_ = Result.error().Path + ": " + Result.error().Message;
            return false;
        }
        Port_ = Result->TcpPorts.front();
        OperationsPort_ = Result->OperationsPort;
        Thread_ = std::thread([this] { ExitCode_ = Application_.Run(); });
        return true;
    }

    inline auto RunningApplication::Stop()
        -> void
    {
        Application_.Stop();
        if (Thread_.joinable())
        {
            Thread_.join();
        }
    }

    inline auto RunningApplication::Port() const noexcept
        -> std::uint16_t
    {
        return Port_;
    }

    inline auto RunningApplication::OperationsPort() const noexcept
        -> std::uint16_t
    {
        return OperationsPort_;
    }

    inline auto RunningApplication::ExitCode() const noexcept
        -> int
    {
        return ExitCode_;
    }

    inline auto RunningApplication::Error() const
        -> const std::string&
    {
        return Error_;
    }
} // namespace Prism::Testing::HttpForward
