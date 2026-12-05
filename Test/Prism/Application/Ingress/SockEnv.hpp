/**
 * @file SockEnv.hpp
 * @brief SOCKS5 实际入口测试的临时配置、应用线程和回显环境。
 */
#pragma once

#include <Prism/Protocols/Socks5/Types.hpp>
#include <Prism/Application/App.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <cstddef>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <stdexcept>
#include <system_error>
#include <TestSupport/Fixtures/PortLease.hpp>
#include <thread>
#include <utility>

namespace Prism::Testing::Socks5AccountIngress
{
    namespace
    {

        /** @brief Boost.Asio 命名空间别名。 */
        namespace Net = boost::asio;
        /** @brief TCP socket 和 acceptor 类型别名。 */
        using Tcp = Net::ip::tcp;
        /** @brief 测试等待使用的稳定时钟类型。 */
        using Clock = std::chrono::steady_clock;

        /**
         * @brief 保留一个可用的本机 TCP 端口。
         * @return 端口保留器分配的 TCP 端口。
         */
        [[nodiscard]] auto FindFreePort()
            -> std::uint16_t
        {
            return Prism::Testing::PortReservation::ReserveTcpPort();
        }

        /**
         * @brief 用临时配置路径创建应用启动选项。
         * @param Path 要交给 Application 的配置文件路径。
         * @return 只设置 ConfigurationPath 的应用选项。
         */
        [[nodiscard]] auto MakeOptions(const std::filesystem::path& Path)
            -> Prism::Application::Options
        {
            Prism::Application::Options Options;
            Options.ConfigurationPath = Path;
            return Options;
        }

        /** @brief 创建并管理 SOCKS5 入口测试的临时配置。 */
        class TemporaryConfiguration final
        {
        public:
            /**
             * @brief 创建临时目录并写入 SOCKS5 测试配置。
             * @param TcpPort SOCKS5 TCP 监听端口。
             * @param OperationsPort Operations 端点端口。
             */
            TemporaryConfiguration(const std::uint16_t TcpPort, const std::uint16_t OperationsPort)
                : Root_(std::filesystem::temp_directory_path() /
                        ("PrismSocks5AccountIngress-" +
                         std::to_string(Clock::now().time_since_epoch().count()))),
                  Path_(Root_ / "configuration.json")
            {
                std::error_code Error;
                if (!std::filesystem::create_directory(Root_, Error) || Error)
                {
                    throw std::runtime_error("failed to create SOCKS5 ingress temp root");
                }
                Created_ = true;

                std::ofstream File(Path_, std::ios::binary);
                File << R"json({
    "SchemaVersion": 1,
    "Runtime": {
        "WorkerCount": 1,
        "RequiredCapabilities": [],
        "SessionTimeout": 5000
    },
    "Listeners": {
        "Tcp": [{
            "Id": "tcp-socks5-ingress",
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
        "Id": "protocol-socks5",
        "Name": "socks5",
        "Builtin": "socks5",
        "Requires": []
    }],
    "Carriers": [],
    "ProtocolBindings": [],
    "Accounts": [{
        "Id": "local",
        "SecretRef": "",
        "Credential": "socks-password",
        "Credentials": {}
    }],
    "Routes": [],
    "Dns": {"Servers": ["1.1.1.1"], "Timeout": 1000},
    "Logging": {
        "Level": "Warn",
        "Directory": )json"
                     << '"' << Root_.generic_string() << R"json(",
        "FileName": "socks5-account-ingress.log",
        "RenderMode": "CompactHuman",
        "Console": false
    },
    "Statistics": {"Enabled": true, "Interval": 1000},
    "Operations": {"Enabled": true, "Endpoint": "127.0.0.1:)json"
                     << OperationsPort << R"json(", "Timeout": 1000},
    "HotReload": {"Enabled": false, "AckTimeout": 5000},
    "Shutdown": {"Timeout": 1000}
})json";
                if (!File)
                {
                    std::filesystem::remove_all(Root_, Error);
                    Created_ = false;
                    throw std::runtime_error("failed to write SOCKS5 ingress configuration");
                }
            }

            /** @brief 在安全校验通过后删除临时配置目录。 */
            ~TemporaryConfiguration()
            {
                if (!Created_)
                {
                    return;
                }
                std::error_code Error;
                const auto Temp = std::filesystem::temp_directory_path(Error);
                if (Error)
                {
                    return;
                }
                const auto Name = Root_.filename().string();
                if (Root_.parent_path() != Temp || !Name.starts_with("PrismSocks5AccountIngress-"))
                {
                    return;
                }
                std::filesystem::remove_all(Root_, Error);
            }

            /**
             * @brief 禁止复制临时配置。
             * @param 1 被禁止复制的源配置。
             */
            TemporaryConfiguration(const TemporaryConfiguration&) = delete;

            /**
             * @brief 禁止复制赋值临时配置。
             * @param 1 被禁止赋值的源配置。
             * @return 此操作已禁用，不返回结果。
             */
            auto operator=(const TemporaryConfiguration&)
                -> TemporaryConfiguration& = delete;

            /**
             * @brief 取得临时配置文件路径。
             * @return 指向夹具持有路径的只读引用。
             */
            [[nodiscard]] auto Path() const
                -> const std::filesystem::path&
            {
                return Path_;
            }

        private:
            /** @brief 本次测试创建的临时根目录。 */
            std::filesystem::path Root_;
            /** @brief 临时根目录中的 configuration.json 路径。 */
            std::filesystem::path Path_;
            /** @brief 临时根目录是否已创建且需要清理。 */
            bool Created_{false};
        };

        /** @brief 持有真实应用运行线程并在测试结束时停止。 */
        class RunningApplication final
        {
        public:
            /**
             * @brief 用指定配置路径构造真实 Application。
             * @param Path 由临时配置对象持有的配置文件路径。
             */
            explicit RunningApplication(const std::filesystem::path& Path) : Application_(MakeOptions(Path))
            {
            }

            /** @brief 停止应用并 join 运行线程。 */
            ~RunningApplication()
            {
                Stop();
            }

            /**
             * @brief 禁止复制运行中的应用包装。
             * @param 1 被禁止复制的源包装。
             */
            RunningApplication(const RunningApplication&) = delete;

            /**
             * @brief 禁止复制赋值运行中的应用包装。
             * @param 1 被禁止赋值的源包装。
             * @return 此操作已禁用，不返回结果。
             */
            auto operator=(const RunningApplication&)
                -> RunningApplication& = delete;

            /**
             * @brief 启动应用并创建运行线程。
             * @return 启动成功且恰好取得一个 TCP 端口时返回 true，否则返回 false。
             */
            [[nodiscard]] auto Start()
                -> bool
            {
                const auto Result = Application_.Start();
                if (!Result || Result->TcpPorts.size() != 1U)
                {
                    return false;
                }
                Port_ = Result->TcpPorts.front();
                OperationsPort_ = Result->OperationsPort;
                Thread_ = std::thread([this] { ExitCode_ = Application_.Run(); });
                return true;
            }

            /** @brief 请求应用停止并 join 运行线程。 */
            auto Stop() noexcept
                -> void
            {
                Application_.Stop();
                if (Thread_.joinable())
                {
                    Thread_.join();
                }
            }

            /**
             * @brief 取得应用监听的 SOCKS5 端口。
             * @return 启动时保存的 TCP 端口。
             */
            [[nodiscard]] auto Port() const noexcept
                -> std::uint16_t
            {
                return Port_;
            }

            /**
             * @brief 取得应用 Operations 端点端口。
             * @return 启动结果保存的 Operations 端口。
             */
            [[nodiscard]] auto OperationsPort() const noexcept
                -> std::uint16_t
            {
                return OperationsPort_;
            }

            /**
             * @brief 取得运行线程记录的应用退出码。
             * @return Application::Run 返回的退出码。
             */
            [[nodiscard]] auto ExitCode() const noexcept
                -> int
            {
                return ExitCode_;
            }

            /**
             * @brief 查询包装持有的应用是否已停止。
             * @return Application::IsStopped 返回的状态。
             */
            [[nodiscard]] auto IsStopped() const noexcept
                -> bool
            {
                return Application_.IsStopped();
            }

        private:
            /** @brief 由本包装持有的真实 Application。 */
            Prism::Application::App Application_;
            /** @brief 调用 Application::Run 的运行线程。 */
            std::thread Thread_;
            /** @brief 应用启动时取得的 SOCKS5 TCP 端口。 */
            std::uint16_t Port_{0};
            /** @brief 应用启动时取得的 Operations 端口。 */
            std::uint16_t OperationsPort_{0};
            /** @brief 运行线程记录的退出码。 */
            int ExitCode_{0};
        };

        /** @brief 为 SOCKS5 入口测试提供本机回显服务。 */
        class LoopbackEchoServer final
        {
        public:
            /** @brief 绑定任意回环端口并启动 acceptor 和回显线程。 */
            LoopbackEchoServer() : Acceptor_(Io_, Tcp::endpoint(Net::ip::address_v4::loopback(), 0))
            {
                Net::co_spawn(Io_, AcceptLoop(), Net::detached);
                Thread_ = std::thread([this] { Io_.run(); });
            }

            /** @brief 停止事件循环并 join 回显线程。 */
            ~LoopbackEchoServer()
            {
                Stop();
            }

            /**
             * @brief 禁止复制回显服务。
             * @param 1 被禁止复制的源服务。
             */
            LoopbackEchoServer(const LoopbackEchoServer&) = delete;

            /**
             * @brief 禁止复制赋值回显服务。
             * @param 1 被禁止赋值的源服务。
             * @return 此操作已禁用，不返回结果。
             */
            auto operator=(const LoopbackEchoServer&)
                -> LoopbackEchoServer& = delete;

            /** @brief 停止事件循环、join 线程并关闭 acceptor。 */
            auto Stop() noexcept
                -> void
            {
                Io_.stop();
                if (Thread_.joinable())
                {
                    Thread_.join();
                }
                boost::system::error_code Error;
                Acceptor_.close(Error);
            }

            /**
             * @brief 取得 acceptor 绑定的回环端口。
             * @return acceptor 当前本地端点端口。
             */
            [[nodiscard]] auto Port() const
                -> std::uint16_t
            {
                return Acceptor_.local_endpoint().port();
            }

        private:
            /**
             * @brief 持续接受连接并为每个连接启动回显协程。
             * @return acceptor 报告错误时结束。
             */
            [[nodiscard]] auto AcceptLoop()
                -> Net::awaitable<void>
            {
                for (;;)
                {
                    Tcp::socket Socket(Io_);
                    boost::system::error_code Error;
                    co_await Acceptor_.async_accept(Socket, Net::redirect_error(Net::use_awaitable, Error));
                    if (Error)
                    {
                        co_return;
                    }
                    Net::co_spawn(Io_, Echo(std::move(Socket)), Net::detached);
                }
            }

            /**
             * @brief 读取连接数据并原样写回。
             * @param Socket 由 acceptor 接受并移入的回显 socket。
             * @return 读到 EOF、读写错误或零字节时结束。
             */
            [[nodiscard]] auto Echo(Tcp::socket Socket)
                -> Net::awaitable<void>
            {
                std::array<char, 4096> Buffer{};
                for (;;)
                {
                    boost::system::error_code Error;
                    const auto Count = co_await Socket.async_read_some(
                        Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
                    if (Error || Count == 0U)
                    {
                        co_return;
                    }
                    Error.clear();
                    co_await Net::async_write(Socket, Net::buffer(Buffer.data(), Count),
                                              Net::redirect_error(Net::use_awaitable, Error));
                    if (Error)
                    {
                        co_return;
                    }
                }
            }

            /** @brief 接受连接和运行回显任务的 I/O 上下文。 */
            Net::io_context Io_;
            /** @brief 绑定回环临时端口的 TCP acceptor。 */
            Tcp::acceptor Acceptor_;
            /** @brief 运行 Io_ 的线程。 */
            std::thread Thread_;
        };

        /** @brief 保存测试入口、管理端和拒绝场景使用的端口。 */
        struct PortSelection final
        {
            /** @brief 选择三个互不相同的本机 TCP 端口。 */
            PortSelection()
                : TcpPort(FindFreePort()), OperationsPort(FindFreePort()), RejectedPort(FindFreePort())
            {
                while (OperationsPort == TcpPort || OperationsPort == RejectedPort)
                {
                    OperationsPort = FindFreePort();
                }
                while (RejectedPort == TcpPort || RejectedPort == OperationsPort)
                {
                    RejectedPort = FindFreePort();
                }
            }

            /** @brief 真实 SOCKS5 入口使用的 TCP 端口。 */
            std::uint16_t TcpPort;
            /** @brief Operations 端点使用的端口。 */
            std::uint16_t OperationsPort;
            /** @brief 拒绝连接场景使用的未监听端口。 */
            std::uint16_t RejectedPort;
        };

    } // namespace
} // namespace Prism::Testing::Socks5AccountIngress
