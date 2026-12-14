/**
 * @file Session.hpp
 * @brief 单连接会话编排接口与拥有型选项。
 */
#pragma once

#include <Prism/Infra/Support/IngressGuard.hpp>

#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>
#include <Prism/Runtime/Session/Services.hpp>
#include <Prism/Runtime/Session/Trace/Ring.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/address.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>

namespace Prism::Executor
{
    class ClosingResource;
}

namespace Prism::Contract::Ingress
{
    class SessionRetirementOwner;
}

namespace Prism::Transport
{
    class RelaySessionRetirement;
}

namespace Prism::Runtime
{
    namespace Net = boost::asio;
    class ActTrans;
    class SessionControl;

    /** @struct SessionOptions @brief 会话构造所需的拥有型依赖。 */
    struct SessionOptions
    {
        /** @brief 会话运行所需的共享服务。 */
        SharedSessionServices Services{std::make_shared<SessionServices>()};
        /** @brief 可选的共享会话控制器；未提供时由会话创建。 */
        std::shared_ptr<SessionControl> Control{};
        /** @brief 入站连接来源地址文本。 */
        std::string SourceIp;
        /** @brief 持有当前代次运行时快照直至会话销毁（避免每连接复制 SessionServices）。 */
        std::shared_ptr<const void> RuntimeSnapshotPin{};
        /** @brief 已解析的入站连接来源地址，避免认证反馈时再次解析文本。 */
        std::optional<Net::ip::address> SourceAddress{};
    };

    namespace SessionSupport
    {
        struct LogState;
    }

    namespace Detail
    {
        /**
         * @brief admission 延迟样本的 RAII 提交作用域。
         * @details 析构时报告时长。
         */
        class RecognitionLatencyScope final
        {
        public:
            /** @brief 用于测量持续时间的单调时钟。 */
            using Clock = std::chrono::steady_clock;

            /**
             * @brief 开始测量一次识别准入的时长。
             * @param Sink 接收样本的共享观察入口；为空时不测量。
             * @param Sample 记录代次及会话身份的初始样本。
             */
            RecognitionLatencyScope(std::shared_ptr<Prism::Foundation::RecognitionLatencySink> Sink,
                Prism::Foundation::RecognitionLatencySample Sample) noexcept;

            /**
             * @brief 禁止复制测量作用域。
             * @param 1 被禁止复制的作用域。
             */
            RecognitionLatencyScope(const RecognitionLatencyScope&) = delete;

            /**
             * @brief 禁止复制赋值。
             * @param 1 被禁止复制的作用域。
             * @return 此操作已禁用。
             */
            auto operator=(const RecognitionLatencyScope&) -> RecognitionLatencyScope& = delete;

            /** @brief 向非空入口报告本次作用域的测量时长。 */
            ~RecognitionLatencyScope() noexcept;

        private:
            /** @brief 接收识别延迟样本的共享入口。 */
            std::shared_ptr<Prism::Foundation::RecognitionLatencySink> Sink_;
            /** @brief 析构时补入时长并提交的样本。 */
            Prism::Foundation::RecognitionLatencySample Sample_;
            /** @brief 非空入口启用测量时的单调时钟起点。 */
            Clock::time_point Started_{};
        };
    } // namespace Detail

    /**
     * @class Session
     * @brief 单连接会话编排与最终生命周期 owner。
     * @note 数据面 I/O 在传输 executor 上排空；最终关闭由 Control 与 ActTrans 协作完成。
     */
    class Session
    {
    public:
        /**
         * @brief 接管会话服务和可选控制器。
         * @param Options 按值移交的会话选项。
         */
        explicit Session(SessionOptions Options);

        /**
         * @brief 禁止复制会话。
         * @param 1 被禁止复制的会话。
         */
        Session(const Session&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的会话。
         * @return 此操作已禁用。
         */
        auto operator=(const Session&) -> Session& = delete;

        /** @brief 尚未排空时请求延迟清理 owner 退休。 */
        ~Session();

        /**
         * @brief 获取会话控制器的共享句柄。
         * @return 会话持有的控制器。
         */
        [[nodiscard]] auto Control() const noexcept
            -> std::shared_ptr<SessionControl>;

        /**
         * @brief 获取会话服务的共享句柄。
         * @return 构造时指定的服务；调用方提供空服务时为空。
         */
        [[nodiscard]] auto Services() const noexcept
            -> SharedSessionServices;

        /**
         * @brief 设置会话使用的配置代次租约。
         * @param Value 按值移交的租约。
         * @return 租约非空且首次设置时为 true，否则为 false。
         */
        [[nodiscard]] auto SetGenerationUseLease(Prism::Foundation::GenerationUseLease Value) noexcept
            -> bool;

        /**
         * @brief 设置未排空析构时负责清理的 owner。
         * @param Value 按值移交的共享关闭资源，可为空。
         */
        auto SetDeferredCleanup(std::shared_ptr<Prism::Executor::ClosingResource> Value)
            -> void;

        /**
         * @brief 移交会话注册凭据。
         * @param Value 按值移交的注册凭据。
         */
        auto SetRegistration(SessionRegistry::Registration Value)
            -> void;

        /**
         * @brief 设置会话轨迹写入器。
         * @param Value 按值接收的共享写入器，可为空。
         */
        auto SetTraceWriter(std::shared_ptr<SessionTraceWriter> Value) noexcept
            -> void;

        /**
         * @brief 在会话启动前设置入站认证结果的源地址守卫。
         * @param Value 按值持有的守卫；为空时不反馈认证结果。
         */
        auto SetIngressGuard(std::shared_ptr<Prism::Foundation::IngressGuard> Value) noexcept
            -> void;

        /**
         * @brief 请求取消会话。
         * @return 请求成功时无值；交付失败时返回错误，不表示排空已经完成。
         */
        auto Cancel()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 请求执行一次会话关闭。
         * @return 请求成功时无值；关闭请求失败时返回错误，不表示排空已经完成。
         */
        [[nodiscard]] auto Close()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 接管入站载体，执行识别、转发和关闭尝试。
         * @param Inbound 按值交接的入站载体 owner。
         * @return 等待本轮运行和排空尝试结束后返回结果；物理退休状态通过 IsDrained 查询。
         * @note 调用方须保活会话直至协程结束；创建日志状态的分配异常可能传播。
         */
        [[nodiscard]] auto Run(Prism::SharedIoTransport Inbound)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 查询会话是否已完成真实排空。
         * @return 已排空时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDrained() const noexcept
            -> bool;

        /**
         * @brief 查询上次关闭尝试是否保留可重试的 relay owner。
         * @return 可重试时为 true，否则为 false；此结果不表示会话已经退休。
         */
        [[nodiscard]] auto HasRetryableDrain() const noexcept
            -> bool;

        /**
         * @brief 在原工作线程继续已退出数据面的关闭。
         * @return 等待本轮排空尝试结束并返回首因；不可重试时返回 Blocked。
         * @note 不重新启动识别或转发；实际排空状态通过 IsDrained 查询。
         *       调用方须保活会话直至协程结束。
         */
        [[nodiscard]] auto ContinueDrain()
            -> Net::awaitable<Prism::Fault::Failure>;

    private:
        friend class SessionDrainTestAccess;

        /** @brief 分离接入资源的物理退休回执与 drain 首个错误。 */
        struct AdmissionDrainResult final
        {
            /** @brief 接入资源是否已物理退休。 */
            bool PhysicallyRetired{false};
            /** @brief 排空尝试返回的失败。 */
            Prism::Fault::Failure Failure{};
        };

        /**
         * @brief 在入站执行域执行识别、准入和转发。
         * @param Inbound 按值移交的入站载体。
         * @param LogState 调用方持有的日志状态句柄，须保持至协程结束。
         * @return 等待数据面结束，返回运行失败或成功状态。
         */
        [[nodiscard]] auto RunCore(Prism::SharedIoTransport Inbound,
            const std::shared_ptr<SessionSupport::LogState>& LogState)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 尝试排空并释放已退休的入站准入 owner。
         * @return 等待尝试结束，返回物理退休状态与排空失败。
         */
        [[nodiscard]] auto DrainAdmissionOwner()
            -> Net::awaitable<AdmissionDrainResult>;

        /**
         * @brief 完成本轮载体、会话活动和准入资源的排空尝试。
         * @return 等待尝试结束并返回首因；并发尝试时返回 WouldBlock。
         */
        [[nodiscard]] auto FinishDrain()
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 向可选轨迹写入器记录会话关闭。
         * @param Failure 关闭时报告的结果。
         */
        auto RecordClosed(const Prism::Fault::Failure& Failure) noexcept
            -> void;

        /** @brief 构造时接收的会话选项。 */
        SessionOptions Opts_;
        /** @brief 会话运行所需的共享服务。 */
        SharedSessionServices Services_;
        /** @brief 会话注册表中的注册凭据。 */
        SessionRegistry::Registration Registration_;
        /** @brief 会话持有的配置代次使用租约。 */
        Prism::Foundation::GenerationUseLease GenerationUse_;
        /** @brief 流数据面移交的账户租约。 */
        Prism::Account::AccountLease AccountLease_;
        /** @brief 会话控制与取消入口。 */
        std::shared_ptr<SessionControl> Control_;
        /** @brief 可选的会话轨迹写入器。 */
        std::shared_ptr<SessionTraceWriter> TraceWriter_;
        /** @brief 仅在入站准入结束时使用的可选源地址守卫。 */
        std::shared_ptr<Prism::Foundation::IngressGuard> Ingress_;
        /** @brief 活动传输的关闭与退休 owner。 */
        std::shared_ptr<ActTrans> Active_;
        /** @brief 数据面移交的入站准入退休 owner。 */
        std::shared_ptr<Prism::Contract::Ingress::SessionRetirementOwner> AdmissionOwner_;
        /** @brief 入站转发载体的退休 owner。 */
        std::shared_ptr<Prism::Transport::RelaySessionRetirement> InboundRetirement_;
        /** @brief 出站转发载体的退休 owner。 */
        std::shared_ptr<Prism::Transport::RelaySessionRetirement> OutboundRetirement_;
        /** @brief 会话是否已完成真实排空。 */
        std::atomic<bool> Drained_{false};
        /** @brief 运行结果和关闭交付结果是否已准备好排空。 */
        std::atomic<bool> DrainReady_{false};
        /** @brief 是否有排空尝试正在执行。 */
        std::atomic<bool> DrainRunning_{false};
        /** @brief 未完成的排空是否可重试。 */
        std::atomic<bool> RetryableDrain_{false};
        /** @brief 数据面运行或退休尝试的首因。 */
        Prism::Fault::Failure RunFailure_{};
        /** @brief 关闭请求失败。 */
        Prism::Fault::Failure CloseFailure_{};
        /** @brief 关闭交付失败。 */
        Prism::Fault::Failure DeliveryFailure_{};
        /** @brief 数据面结束时是否因进程停机而取消。 */
        bool ShutdownAtRunCompletion_{false};
        /** @brief 会话未排空析构时请求退休的清理 owner。 */
        std::shared_ptr<Prism::Executor::ClosingResource> DeferredCleanup_;
    };
} // namespace Prism::Runtime
