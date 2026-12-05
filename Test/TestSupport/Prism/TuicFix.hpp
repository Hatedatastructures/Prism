/**
 * @file TuicFix.hpp
 * @brief TUIC factory 测试共用的模拟 provider、认证器与 fixture 声明。
 */

#pragma once

#include <gtest/gtest.h>
#include <Prism/Protocols/Tuic/ConnAdmit.hpp>
#include <Prism/Protocols/Quic/Native.hpp>
#include <TestSupport/Prism/Quic/StreamAct.hpp>
#include <Prism/Foundation/Executor/FatalState.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
#include "../../Prism/Protocols/Tuic/Admission/AssocHelp.hpp"

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace Prism::Testing::TuicFactory
{

    namespace Net = boost::asio;

    /** @brief 单向测试门控使用的无载荷完成通道。 */
    using Gate = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存 TUIC 接纳夹具的配置与服务。 */
    struct AdmissionFixtureOptions final
    {
        /** @brief 创建接入 owner 所需的 TUIC admission 配置。 */
        Prism::Tuic::AdmissionOptions Admission;
        /** @brief 接入 owner 使用的传输、关联和入站服务。 */
        Prism::Tuic::AdmissionServices Services;
    };

    /** @brief 持有 TUIC 接纳回调及会话 owner。 */
    struct AdmissionEvents final
    {
        /** @brief 接收 TLS exporter 的回调。 */
        Prism::Quic::ServerOptions::ExporterHandler OnExporter;
        /** @brief 接收单向认证流的回调。 */
        Prism::Quic::ServerOptions::UnidirectionalHandler OnUnidirectional;
        /** @brief 接收双向业务流的回调。 */
        Prism::Quic::ServerOptions::StreamHandler OnStream;
        /** @brief 接收数据报提供者的回调。 */
        Prism::Quic::ServerOptions::DatagramHandler OnDatagram;
        /** @brief 通知连接关闭的回调。 */
        std::function<void()> OnClosed;
        /** @brief 所有回调共享持有的接入 owner。 */
        std::shared_ptr<Prism::Tuic::ConnAdmit> Owner;
    };

    /** @brief 提供可脚本化输入和写入观察的测试流。 */
    class ScriptedStreamProvider final : public Prism::Quic::StreamProvider
    {
    public:
        /**
         * @brief 创建使用给定输入和活动的测试流。
         * @param Executor 提供者操作使用的执行器。
         * @param Input 按值移交的顺序读取内容。
         */
        ScriptedStreamProvider(Net::any_io_executor Executor, std::vector<std::byte> Input);

        /** @brief 释放脚本状态和活动句柄。 */
        ~ScriptedStreamProvider() override;

        /**
         * @brief 设置首次读取使用的等待通道。
         * @param GateValue 共享的等待通道；为空时首次读取不等待。
         * @note 通道非空时，首次取得活动许可的读取会在读取输入前等待信号。
         */
        auto SetGate(std::shared_ptr<Gate> GateValue)
            -> void;

        /**
         * @brief 获取脚本流执行器。
         * @return 创建状态时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 获取脚本流活动句柄。
         * @return 跟踪操作与关闭的活动句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override;

        /**
         * @brief 从预设输入执行一次部分读取。
         * @param[out] Buffer 接收缓冲，须保持有效至协程完成。
         * @param[out] Error 接收失败结果，须保持有效至协程完成。
         * @return 等待读取；返回复制字节数，活动封印或输入结束时返回零并设置错误。
         */
        [[nodiscard]] auto Read(std::span<std::byte> Buffer, std::error_code &Error)
            -> Net::awaitable<std::size_t> override;

        /**
         * @brief 向脚本流保存一次写入。
         * @param Buffer 输入字节，须保持有效且不变至协程完成。
         * @param[out] Error 接收失败结果，须保持有效至协程完成。
         * @return 等待写入；成功返回完整字节数，关闭或活动封印时返回零并设置错误。
         */
        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, std::error_code &Error)
            -> Net::awaitable<std::size_t> override;

        /**
         * @brief 封止测试流并完成关闭活动。
         * @return 固定返回成功。
         */
        [[nodiscard]] auto Close()
            -> Prism::Quic::StreamProvider::ControlResult override;

        /**
         * @brief 记录测试流的写半关闭已提交。
         * @return 等待活动许可；成功无值，活动封印时返回 Canceled。
         */
        auto ShutdownWrite()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override;

        /**
         * @brief 在写半关闭已提交后交付确认成功。
         * @return 等待检查；活动已封印返回 Canceled，未半关闭返回 InvalidArgument，否则成功。
         * @note 测试替身只检查本地 WriteShutdown 标记，不等待外部 ACK。
         */
        auto WaitForWriteAcknowledgement()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override;

        /**
         * @brief 获取固定测试流标识。
         * @return 当前测试流标识。
         */
        [[nodiscard]] auto StreamId() const noexcept
            -> std::int64_t override;

        /**
         * @brief 查询脚本流是否已关闭。
         * @return 已调用 Close 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override;

        /**
         * @brief 查询已发起的读取次数。
         * @return Read 已经开始执行的次数。
         */
        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t;

    private:
        /** @brief 保存脚本流输入、输出和活动状态。 */
        class Impl;

        /** @brief 独占持有脚本流的可变状态。 */
        std::unique_ptr<Impl> Impl_;
    };

    /** @brief 提供可注入数据报并记录发送的测试实现。 */
    class RecordingDatagramProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        /**
         * @brief 创建使用给定执行器的数据报记录器。
         * @param Executor 完成回调使用的执行器。
         */
        explicit RecordingDatagramProvider(Net::any_io_executor Executor);

        /** @brief 释放数据报队列和已发送记录。 */
        ~RecordingDatagramProvider() override;

        /**
         * @brief 向接收队列追加一个数据报。
         * @param Data 按值移入队列的载荷。
         */
        auto Inject(std::vector<std::byte> Data)
            -> void;

        /**
         * @brief 获取数据报提供者执行器。
         * @return 创建状态时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 从注入队列复制一个数据报。
         * @param[out] Buffer 接收缓冲，须保持有效至协程完成。
         * @param[out] Error 接收失败结果，须保持有效至协程完成。
         * @return 等待读取；关闭或队列为空时返回零并报告 io_error，否则返回复制字节数。
         * @note 载荷大于缓冲时只复制缓冲容量，剩余部分随该队列项丢弃。
         */
        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code &Error)
            -> Net::awaitable<std::size_t> override;

        /**
         * @brief 记录一次完整发送。
         * @param Buffer 待发送字节，须保持有效且不变至协程完成。
         * @param[out] Error 接收失败结果，须保持有效至协程完成。
         * @return 等待发送记录完成；已关闭时返回零并报告 broken_pipe，否则返回完整字节数。
         * @note Cancel 标记不会使此函数返回 operation_canceled。
         */
        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code &Error)
            -> Net::awaitable<std::size_t> override;

        /** @brief 设置关闭标记并增加关闭调用计数。 */
        auto Close()
            -> void override;

        /**
         * @brief 设置取消标记。
         * @note 当前实现不关闭提供者，也不改变 Receive 或 Send 的完成结果。
         */
        auto Cancel()
            -> void override;

        /**
         * @brief 查询关闭标记。
         * @return 已调用 Close 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override;

        /**
         * @brief 查询已发起的接收次数。
         * @return Receive 已经执行的次数，包括失败调用。
         */
        [[nodiscard]] auto ReceiveCalls() const noexcept
            -> std::size_t;

        /**
         * @brief 查询成功发送次数。
         * @return 已保存的发送记录数。
         */
        [[nodiscard]] auto SendCalls() const noexcept
            -> std::size_t;

        /**
         * @brief 查询关闭调用次数。
         * @return Close 已经执行的次数。
         */
        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t;

    private:
        /** @brief 保存注入队列、发送记录和关闭/取消标记。 */
        class Impl;

        /** @brief 独占持有数据报记录器的可变状态。 */
        std::unique_ptr<Impl> Impl_;
    };

    /** @brief 包装认证器并记录测试认证活动。 */
    class RecordingAuthenticator final : public Prism::AuthPort
    {
    public:
        /**
         * @brief 创建委托账户认证器。
         * @param Accounts 非空共享账户目录。
         * @param Record 被观察的账户绑定记录。
         */
        RecordingAuthenticator(
            std::shared_ptr<Prism::Testing::ProvAcct> Accounts,
            std::shared_ptr<const Prism::Account::AcctBind> Record);

        /** @brief 释放委托认证器和账户观察状态。 */
        ~RecordingAuthenticator() override;

        /**
         * @brief 查询凭据是否可由底层目录识别。
         * @param Credential 调用期间借用的凭据视图。
         * @return 底层目录的识别结果或失败。
         */
        [[nodiscard]] auto InspectCredential(
            const Prism::Account::CredentialView &Credential) const noexcept
            -> std::expected<bool, Prism::Fault::Failure> override;

        /**
         * @brief 执行底层认证并记录成功时账户连接数。
         * @param Request 调用期间借用的认证请求。
         * @return 底层认证结果；成功时保留认证租约。
         */
        [[nodiscard]] auto Authenticate(const Prism::AuthenticationRequest &Request) const noexcept
            -> Prism::AuthenticationResult override;

        /**
         * @brief 查询认证调用次数。
         * @return Authenticate 已经执行的次数。
         */
        [[nodiscard]] auto Calls() const noexcept
            -> std::size_t;

        /**
         * @brief 查询最近一次认证成功时是否已持有租约。
         * @return 最近成功认证时账户活动连接数为一时返回 true。
         */
        [[nodiscard]] auto LeaseHeldAtSuccess() const noexcept
            -> bool;

    private:
        /** @brief 保存委托认证器和租约观察状态。 */
        class Impl;

        /** @brief 独占持有认证观察器的可变状态。 */
        std::unique_ptr<Impl> Impl_;
    };

    /**
     * @brief 生成确定性的测试 exporter 输出。
     * @param[out] Output 接收输出字节，调用期间保持有效。
     * @param[in] Label 参与派生且调用期间保持有效的标签。
     * @param Context 参与派生且调用期间保持有效的上下文。
     * @return 输出写入完成后返回 true。
     */
    [[nodiscard]] auto TestExporter(
        std::span<std::uint8_t> Output,
        std::span<const std::uint8_t> Label,
        std::string_view Context)
        -> bool;

    /**
     * @brief 构造 CONNECT 测试消息的 wire 字节。
     * @return 拥有型 wire 字节。
     */
    [[nodiscard]] auto MakeConnectWire()
        -> std::vector<std::byte>;

    /**
     * @brief 构造 PACKET 测试消息的 wire 字节。
     * @return 拥有型 wire 字节。
     */
    [[nodiscard]] auto MakePacketWire()
        -> std::vector<std::byte>;

    /** @brief 管理 TUIC 接纳场景的资源、驱动和关闭排空。 */
    class TuicTestHarness final
    {
    public:
        /** @brief 创建事件循环、账户和认证测试资源。 */
        TuicTestHarness();

        /** @brief 释放 fixture 资源。 */
        ~TuicTestHarness();

        /**
         * @brief 禁止复制 fixture。
         * @param 1 本 fixture。
         */
        TuicTestHarness(const TuicTestHarness &) = delete;

        /**
         * @brief 禁止复制赋值 fixture。
         * @param 1 本 fixture。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const TuicTestHarness &)
            -> TuicTestHarness & = delete;

        /**
         * @brief 使用当前配置创建接入 owner 和事件回调。
         * @return 持有接入 owner 的事件回调集合；创建失败时抛出系统错误。
         * @note 关闭回调借用本 fixture；释放事件和相关 owner 前必须保持 fixture 存活。
         */
        [[nodiscard]] auto Configure()
            -> AdmissionEvents;

        /**
         * @brief 通知关闭、驱动事件循环并等待会话排空。
         * @param Options 释放并重置的接入事件集合。
         */
        auto CloseAndDrain(AdmissionEvents &Options)
            -> void;

        /**
         * @brief 构造可被测试 exporter 接受的认证 wire。
         * @return 拥有型认证帧。
         */
        [[nodiscard]] auto ValidAuthWire() const
            -> std::vector<std::byte>;

        /**
         * @brief 构造被篡改的认证 wire。
         * @return 拥有型无效认证帧。
         */
        [[nodiscard]] auto InvalidAuthWire() const
            -> std::vector<std::byte>;

        /**
         * @brief 查询账户当前活动连接数。
         * @return 账户运行时的活动连接计数。
         */
        [[nodiscard]] auto AccountActiveConnections() const noexcept
            -> std::uint32_t;

        /**
         * @brief 查询账户当前活动流数。
         * @return 账户运行时的活动流计数。
         */
        [[nodiscard]] auto AccountActiveStreams() const noexcept
            -> std::uint32_t;

        /**
         * @brief 查询关闭完成回调次数。
         * @return fixture 观察到的完成调用数。
         */
        [[nodiscard]] auto CompletionCalls() const noexcept
            -> std::size_t;

        /**
         * @brief 查询账户记录是否已安装。
         * @return 初始化时找到账户记录则返回 true。
         */
        [[nodiscard]] auto Installed() const noexcept
            -> bool;

        /**
         * @brief 借用 fixture 当前接入配置。
         * @return 配置引用；fixture 存活期间有效，重置服务后内容会变化。
         */
        [[nodiscard]] auto Binding()
            -> AdmissionFixtureOptions &;

        /**
         * @brief 借用 fixture 保存的认证观察器。
         * @return 共享认证器引用的借用视图。
         */
        [[nodiscard]] auto Authenticator() const
            -> const std::shared_ptr<RecordingAuthenticator> &;

        /** @brief 驱动 fixture 异步任务的事件循环。 */
        Net::io_context Io;

    private:
        /** @brief 保存 fixture 的账户、配置和运行状态。 */
        class Impl;

        /** @brief 独占持有 fixture 的可变状态。 */
        std::unique_ptr<Impl> Impl_;
    };


} // namespace Prism::Testing::TuicFactory

#include <TestSupport/Prism/TuicImpl.hpp>
