/**
 * @file SocksCore.hpp
 * @brief SOCKS5 真实入口测试的生命周期与 typed 客户端 fixture。
 */

#pragma once

#include <Prism/Application/App.hpp>
#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/PortLease.hpp>
#include <thread>
#include <utility>

#include "SockEnv.hpp"

namespace Prism::Testing::Socks5AccountIngress
{

    namespace Detail
    {
        /** @brief 声明组合 fixture 的生命周期实现类型。 */
        class FixtureState;
    } // namespace Detail

    /** @brief UserPass 协商结果，区分传输失败和协议状态。 */
    struct UserPassResult final
    {
        /** @brief SOCKS5 协商和认证读写是否完成到可返回状态。 */
        bool TransportOk{false};
        /** @brief 服务器方法或用户名密码认证响应的状态字节。 */
        std::uint8_t Status{0xFFU};
    };

    /** @brief 一次 SOCKS5 CONNECT 请求及其有界回复等待策略。 */
    struct ConnectAttempt final
    {
        /** @brief CONNECT 请求的目标域名。 */
        std::string Host;
        /** @brief CONNECT 请求的目标端口。 */
        std::uint16_t Port{0};
        /** @brief 请求写入和回复读取共用的等待时长。 */
        std::chrono::milliseconds ReplyTimeout{std::chrono::milliseconds{1000}};
    };

    /** @brief SOCKS5 CONNECT 结果，区分传输失败和 typed reply。 */
    struct ConnectResult final
    {
        /** @brief 请求写入和回复读取是否完成到可返回状态。 */
        bool TransportOk{false};
        /** @brief 从 SOCKS5 回复读取或初始化为未知的回复码。 */
        Prism::Socks5::ReplyCode Reply{static_cast<Prism::Socks5::ReplyCode>(0xFFU)};
        /** @brief 最近一次执行到的客户端阶段。 */
        std::string Stage{"not_started"};
        /** @brief CONNECT 请求报告的写入字节数。 */
        std::size_t BytesWritten{0};
        /** @brief CONNECT 回复累计读取的字节数。 */
        std::size_t BytesReceived{0};
        /** @brief 套接字错误或协议校验失败的诊断文本。 */
        std::string SocketError;
        /** @brief 收到的回复字节十六进制文本。 */
        std::string ReplyHex;
        /** @brief CONNECT 尝试从开始到返回的耗时。 */
        std::chrono::milliseconds Elapsed{0};

        /**
         * @brief 生成 CONNECT 阶段、字节和错误的诊断文本。
         * @return 包含阶段、读写字节、套接字错误、耗时和回复十六进制的字符串。
         */
        [[nodiscard]] auto Diagnostic() const
            -> std::string;
    };

    /** @brief 最近一次 Accounts/Sessions Operations 原始响应。 */
    struct OperationsSnapshot final
    {
        /** @brief 最近一次 Accounts Operations 原始响应。 */
        std::string Accounts;
        /** @brief 最近一次 Sessions Operations 原始响应。 */
        std::string Sessions;
    };

    /** @brief Operations 轮询结果，失败时保留最后一对响应用于诊断。 */
    struct OperationsWaitResult final
    {
        /** @brief 最近一次轮询是否满足调用方指定的活动状态。 */
        bool Matched{false};
        /** @brief 最近一次 Accounts 和 Sessions 响应。 */
        OperationsSnapshot Last;
    };

    /**
     * @class SocksCli
     * @brief 持有单个 SOCKS5 测试连接及其 I/O 生命周期。
     * @details 析构时请求关闭连接。
     */
    class SocksCli final
    {
    public:
        /** @brief 创建带独立 I/O 上下文和套接字的测试客户端。 */
        SocksCli();

        /** @brief 关闭测试客户端持有的套接字。 */
        ~SocksCli();

        /**
         * @brief 禁止复制测试客户端。
         * @param 1 被禁止复制的源客户端。
         */
        SocksCli(const SocksCli&) = delete;

        /**
         * @brief 禁止复制赋值测试客户端。
         * @param 1 被禁止赋值的源客户端。
         * @return 此操作已禁用，不返回结果。
         */
        auto operator=(const SocksCli&) -> SocksCli& = delete;

        /**
         * @brief 关闭已有连接并连接本机回环端口。
         * @param Port 目标端口。
         * @return 连接并设置非阻塞成功时为 true，否则为 false。
         */
        [[nodiscard]] auto Connect(std::uint16_t Port)
            -> bool;

        /**
         * @brief 协商用户名密码认证并读取结果。
         * @param User 用户名，调用期间保持有效。
         * @param Password 密码，调用期间保持有效。
         * @return 包含传输状态和认证状态的结果。
         */
        [[nodiscard]] auto Authenticate(std::string_view User, std::string_view Password)
            -> UserPassResult;

        /**
         * @brief 发送 CONNECT 请求并读取回复。
         * @param Attempt 目标及回复等待配置。
         * @return 包含传输状态、协议回复和诊断信息的结果。
         */
        [[nodiscard]] auto ConnectTarget(ConnectAttempt Attempt)
            -> ConnectResult;

        /**
         * @brief 向连接写入全部给定字节。
         * @param Bytes 待写入数据，调用期间保持有效。
         * @return 完整写入时为 true，连接不可用或写入失败时为 false。
         */
        [[nodiscard]] auto Write(std::string_view Bytes)
            -> bool;

        /**
         * @brief 从连接读取指定数量的字节。
         * @param Size 待接收的字节数。
         * @return 完整读取时返回数据；连接不可用或读取失败时返回空值。
         */
        [[nodiscard]] auto Read(std::size_t Size)
            -> std::optional<std::string>;

        /**
         * @brief 检查连接是否读到对端 EOF。
         * @return 读到 EOF 时为 true；读到数据、超时或其他失败时为 false。
         */
        [[nodiscard]] auto ReadClosed()
            -> bool;

        /** @brief 尝试关闭当前连接。 */
        auto Close() noexcept
            -> void;

    private:
        /** @brief 声明保存客户端事件循环和套接字的私有状态。 */
        class State;
        /** @brief 持有客户端事件循环和套接字的唯一状态。 */
        std::unique_ptr<State> State_;
    };

    /**
     * @class Socks5AccountIngressFixture
     * @brief 真实 Application SOCKS5 入口、echo 源站和 Operations 观测的专属 fixture。
     */
    class Socks5AccountIngressFixture final
    {
    public:
        /** @brief 创建真实 SOCKS5 入口测试夹具。 */
        Socks5AccountIngressFixture();

        /** @brief 停止夹具持有的应用并销毁资源。 */
        ~Socks5AccountIngressFixture();

        /**
         * @brief 禁止复制测试夹具。
         * @param 1 被禁止复制的源夹具。
         */
        Socks5AccountIngressFixture(const Socks5AccountIngressFixture&) = delete;

        /**
         * @brief 禁止复制赋值测试夹具。
         * @param 1 被禁止赋值的源夹具。
         * @return 此操作已禁用，不返回结果。
         */
        auto operator=(const Socks5AccountIngressFixture&) -> Socks5AccountIngressFixture& = delete;

        /**
         * @brief 启动真实 Application 和 SOCKS5 入口。
         * @return 应用启动且取得测试端口时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Start()
            -> bool;

        /** @brief 请求停止夹具持有的应用。 */
        auto Stop() noexcept
            -> void;

        /**
         * @brief 取得 SOCKS5 入口监听端口。
         * @return 应用报告的入口端口；状态不可用时为 0。
         */
        [[nodiscard]] auto Port() const noexcept
            -> std::uint16_t;

        /**
         * @brief 取得本机回显源站端口。
         * @return 回显 acceptor 的本地端口；状态不可用时为 0。
         */
        [[nodiscard]] auto EchoPort() const noexcept
            -> std::uint16_t;

        /**
         * @brief 取得用于拒绝连接场景的预保留端口。
         * @return 选定但未监听的端口；状态不可用时为 0。
         */
        [[nodiscard]] auto RejectedPort() const noexcept
            -> std::uint16_t;

        /**
         * @brief 轮询 Operations 响应直到满足期望活动状态或超时。
         * @param Active true 表示等待活动记录，false 表示等待非活动记录。
         * @return 匹配状态和最近一次 Accounts/Sessions 响应。
         */
        [[nodiscard]] auto WaitForOperations(bool Active)
            -> OperationsWaitResult;

        /**
         * @brief 向 Operations 命令端点发送请求。
         * @param Target 要发送 POST 请求的命令路径。
         * @return Operations 响应文本；夹具状态不可用时为空。
         */
        [[nodiscard]] auto CommandOperations(std::string_view Target)
            -> std::string;

        /**
         * @brief 查询指定命令操作记录。
         * @param Operation 非零命令操作标识。
         * @return Operations 响应文本；标识为零或夹具不可用时为空。
         */
        [[nodiscard]] auto QueryCommandOperation(std::uint64_t Operation)
            -> std::string;

        /**
         * @brief 取得应用运行线程报告的退出码。
         * @return 应用退出码；夹具状态不可用时为 0。
         */
        [[nodiscard]] auto ExitCode() const noexcept
            -> int;

        /**
         * @brief 查询夹具持有的应用是否已停止。
         * @return 状态存在且应用已停止时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsStopped() const noexcept
            -> bool;

    private:
        /** @brief 组合端口、回显、配置和应用生命周期的私有状态。 */
        std::unique_ptr<Detail::FixtureState> State_;
    };

    namespace Detail
    {
        /** @brief 组合 fixture 的生命周期、端口和真实 Application 访问面。 */
        class FixtureState final
        {
        public:
            /** @brief 创建 fixture 的端口、回显、配置和应用状态。 */
            FixtureState();

            /** @brief 销毁 fixture 私有实现。 */
            ~FixtureState();

            /**
             * @brief 禁止复制 fixture 状态。
             * @param 1 被禁止复制的源状态。
             */
            FixtureState(const FixtureState&) = delete;

            /**
             * @brief 禁止复制赋值 fixture 状态。
             * @param 1 被禁止赋值的源状态。
             * @return 此操作已禁用，不返回结果。
             */
            auto operator=(const FixtureState&) -> FixtureState& = delete;

            /**
             * @brief 启动 fixture 持有的真实应用。
             * @return 私有实现存在且应用启动成功时返回 true，否则返回 false。
             */
            [[nodiscard]] auto Start()
                -> bool;

            /** @brief 停止 fixture 持有的真实应用。 */
            auto Stop() noexcept
                -> void;

            /**
             * @brief 取得 SOCKS5 入口监听端口。
             * @return 应用报告的入口端口；私有实现不可用时为 0。
             */
            [[nodiscard]] auto Port() const noexcept
                -> std::uint16_t;

            /**
             * @brief 取得本机回显源站端口。
             * @return 回显服务本地端口；私有实现不可用时为 0。
             */
            [[nodiscard]] auto EchoPort() const noexcept
                -> std::uint16_t;

            /**
             * @brief 取得拒绝场景的预保留端口。
             * @return 选定但未监听的端口；私有实现不可用时为 0。
             */
            [[nodiscard]] auto RejectedPort() const noexcept
                -> std::uint16_t;

            /**
             * @brief 取得应用 Operations 端点端口。
             * @return 应用报告的 Operations 端口；私有实现不可用时为 0。
             */
            [[nodiscard]] auto OperationsPort() const noexcept
                -> std::uint16_t;

            /**
             * @brief 取得应用运行线程报告的退出码。
             * @return 应用退出码；私有实现不可用时为 0。
             */
            [[nodiscard]] auto ExitCode() const noexcept
                -> int;

            /**
             * @brief 查询应用是否已经停止。
             * @return 私有实现存在且应用已停止时返回 true，否则返回 false。
             */
            [[nodiscard]] auto IsStopped() const noexcept
                -> bool;

        private:
            /** @brief 保存 fixture 资源的完整私有实现。 */
            class Impl;
            /** @brief 持有 fixture 资源的唯一实现。 */
            std::unique_ptr<Impl> Impl_;
        };
    } // namespace Detail

    namespace Detail
    {

        /** @brief 持有 SOCKS5 测试夹具的端口、回显和应用状态。 */
        class FixtureState::Impl final
        {
        public:
            /** @brief 按端口、配置、回显和应用的依赖顺序创建资源。 */
            Impl()
                : Ports(), Echo(), Configuration(Ports.TcpPort, Ports.OperationsPort),
                  Application(Configuration.Path())
            {
            }

            /** @brief 入口、Operations 和拒绝场景使用的端口。 */
            PortSelection Ports;
            /** @brief 测试源站使用的本机回显服务。 */
            LoopbackEchoServer Echo;
            /** @brief 真实 Application 读取的临时配置。 */
            TemporaryConfiguration Configuration;
            /** @brief 真实 Application 及其运行线程。 */
            RunningApplication Application;
        };

        inline FixtureState::FixtureState() : Impl_(std::make_unique<Impl>())
        {
        }

        inline FixtureState::~FixtureState() = default;

        inline auto FixtureState::Start()
            -> bool
        {
            return Impl_ != nullptr && Impl_->Application.Start();
        }

        inline auto FixtureState::Stop() noexcept
            -> void
        {
            if (Impl_ != nullptr)
            {
                Impl_->Application.Stop();
            }
        }

        inline auto FixtureState::Port() const noexcept
            -> std::uint16_t
        {
            if (Impl_ == nullptr)
            {
                return 0U;
            }
            return Impl_->Application.Port();
        }

        inline auto FixtureState::EchoPort() const noexcept
            -> std::uint16_t
        {
            if (Impl_ == nullptr)
            {
                return 0U;
            }
            return Impl_->Echo.Port();
        }

        inline auto FixtureState::RejectedPort() const noexcept
            -> std::uint16_t
        {
            if (Impl_ == nullptr)
            {
                return 0U;
            }
            return Impl_->Ports.RejectedPort;
        }

        inline auto FixtureState::OperationsPort() const noexcept
            -> std::uint16_t
        {
            if (Impl_ == nullptr)
            {
                return 0U;
            }
            return Impl_->Application.OperationsPort();
        }

        inline auto FixtureState::ExitCode() const noexcept
            -> int
        {
            if (Impl_ == nullptr)
            {
                return 0;
            }
            return Impl_->Application.ExitCode();
        }

        inline auto FixtureState::IsStopped() const noexcept
            -> bool
        {
            return Impl_ != nullptr && Impl_->Application.IsStopped();
        }

    } // namespace Detail

    inline Socks5AccountIngressFixture::Socks5AccountIngressFixture()
        : State_(std::make_unique<Detail::FixtureState>())
    {
    }

    inline Socks5AccountIngressFixture::~Socks5AccountIngressFixture()
    {
        Stop();
    }

    inline auto Socks5AccountIngressFixture::Start()
        -> bool
    {
        return State_ != nullptr && State_->Start();
    }

    inline auto Socks5AccountIngressFixture::Stop() noexcept
        -> void
    {
        if (State_ != nullptr)
        {
            State_->Stop();
        }
    }

    inline auto Socks5AccountIngressFixture::Port() const noexcept
        -> std::uint16_t
    {
        if (State_ == nullptr)
        {
            return 0U;
        }
        return State_->Port();
    }

    inline auto Socks5AccountIngressFixture::EchoPort() const noexcept
        -> std::uint16_t
    {
        if (State_ == nullptr)
        {
            return 0U;
        }
        return State_->EchoPort();
    }

    inline auto Socks5AccountIngressFixture::RejectedPort() const noexcept
        -> std::uint16_t
    {
        if (State_ == nullptr)
        {
            return 0U;
        }
        return State_->RejectedPort();
    }

    inline auto Socks5AccountIngressFixture::ExitCode() const noexcept
        -> int
    {
        if (State_ == nullptr)
        {
            return 0;
        }
        return State_->ExitCode();
    }

    inline auto Socks5AccountIngressFixture::IsStopped() const noexcept
        -> bool
    {
        return State_ != nullptr && State_->IsStopped();
    }
} // namespace Prism::Testing::Socks5AccountIngress
