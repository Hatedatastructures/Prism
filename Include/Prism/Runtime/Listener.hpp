/**
 * @file Listener.hpp
 * @brief TCP 监听、亲和性分发和会话 admission owner。
 * @details accept loop 只发布 worker command；Stop/析构关闭 acceptor，
 *          session 由 SessionControl 取消、delivery 和最终 close 收口。
 */
#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Runtime/TcpListenerResources.hpp>
#include <Prism/Runtime/WorkerDispatchResult.hpp>
#include <Prism/Transport/Transmission.hpp>
namespace Prism::Runtime
{
    namespace Net = boost::asio;
    class Session;
    class SessionRegistry;
    class WorkerGroup;
    class GenerationPublication;

    /** @brief 同一代次发布 pin、worker 身份和入站传输的会话准入输入。 */
    struct SessionAdmission
    {
        Prism::SharedTransmission Inbound;
        Prism::WorkerId Worker{};
        std::string SourceIp;
        Prism::Foundation::GenerationPin Generation;
    };

    using SessionAdmissionResult =
        std::expected<std::shared_ptr<Session>, Prism::Fault::Failure>;

    /**
     * @class TcpListener
     * @brief TCP 监听器
     * @details 绑定端点后进入 Accept 循环，每个连接按远端地址
     *          亲和性分发到 worker 并启动会话。
     */
    class TcpListener
    {
    public:
        /// 会话工厂签名：传入远端 IP 仅在调用期间借用；会话需自行复制以延长生命周期。
        using SessionFactory = std::function<SessionAdmissionResult(SessionAdmission)>;
        using FailureHandler = std::function<void(Prism::Fault::Code)>;
        struct Options final
        {
            Net::any_io_executor Executor;
            SessionFactory Factory;
            std::size_t WorkerCount{1};
            /** @brief 无 Resources 时用于私有 quota；注入 Resources 后由其全局上限覆盖。 */
            std::size_t MaxConnections{0};
            /// 借用唯一 Process worker 集合；调用方必须保持其存活到 Shutdown 和已提交 admission 排空。
            WorkerGroup *Workers{nullptr};
            std::shared_ptr<GenerationPublication> Publication;
            Prism::ProcessId Process{};
            std::size_t MailboxCapacity{64};
            FailureHandler OnFailure;
            /**
             * @brief 可选共享资源 owner；为空时按 MaxConnections 创建 listener 独占资源。
             * @details 注入后连接上限由 Resources 决定，listener 的 Shutdown 不会 drain 它。
             */
            std::shared_ptr<TcpListenerResources> Resources;
        };
    private:
        struct Lifetime;
        struct AdmissionRequest;
        struct AcceptCompletionToken;

        [[nodiscard]] static auto MakeLifetime(Options OptionsValue) -> std::shared_ptr<Lifetime>;

        [[nodiscard]] static auto StartOwned(std::shared_ptr<Lifetime> State,
            Net::ip::tcp::endpoint BindEp)
            -> Net::awaitable<Prism::Fault::Code>;
        [[nodiscard]] static auto ShutdownOwned(std::shared_ptr<Lifetime> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        static auto StopOwned(const std::shared_ptr<Lifetime> &State) noexcept -> void;
        static auto NotifyFailure(const std::shared_ptr<Lifetime> &State,
            Prism::Fault::Code Code) noexcept -> void;
    public:
        /** @brief 构造 listener owner；Options 接管 factory 和 worker 配置。 */
        explicit TcpListener(Options OptionsValue);
        TcpListener(const TcpListener &) = delete;
        auto operator=(const TcpListener &) -> TcpListener & = delete;
        TcpListener(TcpListener &&) = delete;
        auto operator=(TcpListener &&) -> TcpListener & = delete;
        /**
         * @brief 析构即请求 listener shutdown（RAII）
         * @details 总是关闭本地 acceptor。仅独占资源时同时封止 Registry 并请求活动会话取消；
         *          注入资源时由资源 owner 统一执行取消。析构不等待真实排空。
         * @note 必须在执行器线程调用（与单 executor 约束一致）。
         */
        ~TcpListener() noexcept;
        /**
         * @brief 绑定并启动监听
         * @param BindEp 绑定端点（端口 0 = 随机）
         * @return 成功或 io_error
         */
        [[nodiscard]] auto Start(const Net::ip::tcp::endpoint &BindEp)
            -> Net::awaitable<Prism::Fault::Code>;
        /**
         * @brief 停止监听（关闭 acceptor，Accept 循环退出）
         */
        void Stop() noexcept;
        [[nodiscard]] auto IsReady() const noexcept -> bool;
        [[nodiscard]] auto IsFailed() const noexcept -> bool;
        /**
         * @brief 获取活动会话注册表
         * @return 此 listener 资源 owner 持有的注册表引用；可能由多个 listener 共用
         */
        [[nodiscard]] auto Registry() noexcept -> SessionRegistry &;
        /**
         * @brief 停止当前 listener；独占资源时同时排空其活动会话
         * @details Stop 只关闭 acceptor。独占资源时同时完成 Registry、quota 与 standalone
         *          task root 的 drain；注入共享资源时只等待本 listener 的 accept loop 退出，
         *          共享资源由调用方在所有 listener 停止后统一 drain。完成后的重复调用成功；
         *          同一 listener 的并发 drain 调用返回 WouldBlock。
         */
        [[nodiscard]] auto Shutdown()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /**
         * @brief 本地端点
         */
        [[nodiscard]] auto LocalEndpoint() const -> Net::ip::tcp::endpoint;
        /**
         * @brief 返回连接并发上限
         * @return 0 表示不限制；注入共享资源时返回所有关联 listener 的总上限
         */
        [[nodiscard]] auto MaxConnections() const noexcept -> std::size_t;
    private:
        static auto RejectAdmission(const std::shared_ptr<AdmissionRequest> &Request,
                                    const std::shared_ptr<Session> &SessionOwner) noexcept -> void;

        /** @brief 在选定 worker executor 上完成 factory、registry 和 tracked start。 */
        static auto StartSession(const std::shared_ptr<AdmissionRequest> &Request) -> void;
        /** @brief mailbox 满时保留单个 admission 并异步等待容量或关闭。 */
        [[nodiscard]] static auto DispatchWithBackpressure(std::shared_ptr<AdmissionRequest> Request)
            -> Net::awaitable<WorkerDispatchResult>;
        [[nodiscard]] static auto AcceptLoop(std::shared_ptr<Lifetime> State)
            -> Net::awaitable<void>;
        std::shared_ptr<Lifetime> State_; ///< accept loop 生命周期状态
    };
} // namespace Prism::Runtime
