/**
 * @file TcpListener.hpp
 * @brief TCP 监听、亲和性分发和会话 admission owner。
 */
#pragma once
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Network/TcpResources.hpp>
#include <Prism/Runtime/PostCode.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace Prism::Runtime
{
    namespace Net = boost::asio;
    class Session;
    class SessionRegistry;
    class WorkGroup;
    class GenPublish;

    /** @brief 同一代次发布 pin、worker 身份和入站传输的会话准入输入。 */
    struct SessionAdmission
    {
        /** @brief 按值交给会话工厂的入站载体。 */
        Prism::SharedIoTransport Inbound;
        /** @brief 已选中的工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 入站连接的对端地址文本。 */
        std::string SourceIp;
        /** @brief 入站连接使用的配置代次。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 同代活动预约由 listener 的关闭 owner 持有至连接真实退休。 */
        bool GenerationUseReserved{false};
        /** @brief 已解析的入站对端 IP 地址；非空时供 Session 跳过字符串反解析。 */
        std::optional<Net::ip::address> SourceAddress{};
    };

    /** @brief 会话工厂交付的共享会话或准入失败。 */
    using SessionAdmissionResult = std::expected<std::shared_ptr<Session>, Prism::Fault::Failure>;

    /**
     * @class TcpListen
     * @brief 接收 TCP 连接，轮转选择工作线程标识并协调会话准入。
     */
    class TcpListen
    {
    public:
        /**
         * @brief 按值接收入站载体、来源地址和代次的会话工厂。
         * @note 显式返回 ResourceUnavailable 只拒绝本连接，其他失败和异常交给 OnFailure。
         */
        using SessionFactory = std::function<SessionAdmissionResult(SessionAdmission)>;
        /** @brief 接收监听器失败码的回调。 */
        using FailureHandler = std::function<void(Prism::Fault::Code)>;
        /** @brief 根据代次取得使用租约的回调。 */
        using GenerationUseAcquirer =
            std::function<std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>(
                const Prism::Foundation::GenerationPin&)>;

        /** @brief 配置监听器的执行器、会话工厂和准入资源。 */
        struct Options final
        {
            /** @brief 监听器和独占资源使用的执行器。 */
            Net::any_io_executor Executor;
            /** @brief 根据入站准入输入创建会话的工厂。 */
            SessionFactory Factory;
            /** @brief 工作线程数配置；当前选择逻辑使用 Workers 的实际数量。 */
            std::size_t WorkerCount{1};
            /** @brief 无 Resources 时用于私有 quota；注入 Resources 后由其全局上限覆盖。 */
            std::size_t MaxConnections{0};
            /** @brief 借用的工作线程组，须保持存活至停机和已提交准入排空。 */
            WorkGroup* Workers{nullptr};
            /** @brief 提供当前配置代次的共享发布器。 */
            std::shared_ptr<GenPublish> Publication;
            /** @brief 进程标识配置；当前监听器构造未读取此字段。 */
            Prism::ProcessId Process{};
            /** @brief 邮箱容量配置；当前监听器构造未读取此字段。 */
            std::size_t MailboxCapacity{64};
            /** @brief 监听器遇到不可恢复错误时调用的观察回调。 */
            FailureHandler OnFailure;
            /**
             * @brief 可选共享资源 owner；为空时按 MaxConnections 创建 listener 独占资源。
             * @note 注入后连接上限由 Resources 决定，listener 的 Shutdown 不会 drain 它。
             */
            std::shared_ptr<TcpRes> Resources;
            /** @brief 从已读取的代次快照取得活动预约，在连接真实退休时归还。 */
            GenerationUseAcquirer AcquireGenerationUse;
            /** @brief 可选的按源 IP 并发、速率与认证失败准入守卫。 */
            std::shared_ptr<Prism::Foundation::IngressGuard> Ingress;
        };

    private:
        /** @brief 跨接受循环和停机操作共享的监听器状态。 */
        struct Lifetime;
        /** @brief 一次连接准入持有的资源和状态。 */
        struct AdmissionRequest;
        /** @brief 监听接受协程完成结果的回调。 */
        struct AcceptCompletionToken;

        /**
         * @brief 创建监听器生命周期状态及所需资源。
         * @param OptionsValue 按值接收的监听器配置。
         * @return 共享持有的监听器状态；资源执行域不匹配时抛出异常。
         */
        [[nodiscard]] static auto MakeLifetime(Options OptionsValue)
            -> std::shared_ptr<Lifetime>;

        /**
         * @brief 为共享状态绑定端点并启动接受循环。
         * @param State 操作期间保活的监听器状态。
         * @param BindEp 按值接收的绑定端点。
         * @return 等待启动结束，返回成功、状态无效或 I/O 错误码。
         */
        [[nodiscard]] static auto StartOwned(std::shared_ptr<Lifetime> State, Net::ip::tcp::endpoint BindEp)
            -> Net::awaitable<Prism::Fault::Code>;

        /**
         * @brief 停止接受循环并排空独占资源。
         * @param State 操作期间保活的监听器状态。
         * @return 等待停机尝试结束；状态无效、并发停机或排空失败时返回错误。
         */
        [[nodiscard]] static auto ShutdownOwned(std::shared_ptr<Lifetime> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 请求关闭接受器并唤醒等待派发的准入。
         * @param State 调用期间借用的监听器状态；空句柄不执行操作。
         */
        static auto StopOwned(const std::shared_ptr<Lifetime>& State) noexcept
            -> void;

        /**
         * @brief 向可选回调报告监听器失败。
         * @param State 调用期间借用的监听器状态。
         * @param Code 待报告的故障码。
         */
        static auto NotifyFailure(const std::shared_ptr<Lifetime>& State, Prism::Fault::Code Code) noexcept
            -> void;

    public:
        /**
         * @brief 根据选项创建监听器 owner。
         * @param OptionsValue 按值接收的工厂、执行器和准入配置。
         */
        explicit TcpListen(Options OptionsValue);

        /**
         * @brief 禁止复制监听器。
         * @param 1 被禁止复制的监听器。
         */
        TcpListen(const TcpListen&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的监听器。
         * @return 此操作已禁用。
         */
        auto operator=(const TcpListen&) -> TcpListen& = delete;

        /**
         * @brief 禁止移动监听器。
         * @param 1 被禁止移动的监听器。
         */
        TcpListen(TcpListen&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的监听器。
         * @return 此操作已禁用。
         */
        auto operator=(TcpListen&&) -> TcpListen& = delete;

        /**
         * @brief 析构时关闭本地 acceptor；独占资源时同时请求其会话停机。
         * @note 注入资源由其 owner 统一取消；析构不等待排空，须在执行器线程调用。
         */
        ~TcpListen() noexcept;

        /**
         * @brief 绑定并启动监听
         * @param BindEp 绑定端点；调用时复制，端口为零时由操作系统分配。
         * @return 等待绑定与启动结束；成功返回 Success，重复启动或已停止返回 InvalidArgument，I/O 失败返回 IoError。
         */
        [[nodiscard]] auto Start(const Net::ip::tcp::endpoint& BindEp)
            -> Net::awaitable<Prism::Fault::Code>;

        /**
         * @brief 请求停止监听，取消并关闭 acceptor。
         * @note 此入口不等待接入循环退出，也不排空会话资源。
         */
        void Stop() noexcept;

        /**
         * @brief 查询监听器是否准备接收连接。
         * @return 已就绪且未停止、未失败时为 true，否则为 false。
         */
        [[nodiscard]] auto IsReady() const noexcept
            -> bool;

        /**
         * @brief 查询监听器是否已记录不可恢复失败。
         * @return 已记录失败时为 true，否则为 false。
         */
        [[nodiscard]] auto IsFailed() const noexcept
            -> bool;

        /**
         * @brief 获取活动会话注册表
         * @return 此 listener 资源 owner 持有的注册表引用；可能由多个 listener 共用，有效期不超过资源 owner。
         */
        [[nodiscard]] auto Registry() noexcept
            -> SessionRegistry&;

        /**
         * @brief 停止 listener 并等待接入循环退出。
         * @return 等待结束后返回排空结果；完成后重复调用成功，并发调用返回 WouldBlock。
         * @note 独占资源时一并排空 Registry、quota 和 task root；共享资源须由调用方统一排空。
         * @note 接入循环完成通知的接收错误不会作为排空错误交付。
         */
        [[nodiscard]] auto Shutdown()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 获取接受器的本地端点。
         * @return 已绑定的本地端点；查询失败时抛出系统错误。
         */
        [[nodiscard]] auto LocalEndpoint() const
            -> Net::ip::tcp::endpoint;

        /**
         * @brief 返回连接并发上限
         * @return 0 表示不限制；注入共享资源时返回所有关联 listener 的总上限
         */
        [[nodiscard]] auto MaxConnections() const noexcept
            -> std::size_t;

    private:
        /**
         * @brief 拒绝已移交载体的准入并请求相应清理。
         * @param Request 按引用借用的准入请求，可为空。
         * @param SessionOwner 按引用借用的会话 owner，可为空。
         */
        static auto RejectAdmission(const std::shared_ptr<AdmissionRequest>& Request,
            const std::shared_ptr<Session>& SessionOwner) noexcept
            -> void;

        /**
         * @brief 在选定 worker executor 上完成 factory、registry 和 tracked start。
         * @param Request 同步借用的准入请求及其共享状态，可为空。
         */
        static auto StartSession(const std::shared_ptr<AdmissionRequest>& Request)
            -> void;

        /**
         * @brief mailbox 满时保留单个 admission 并异步等待容量或关闭。
         * @param Request 等待期间持有的非空准入请求。
         * @return 等待后返回重试派发结果；停止、通知或 worker 不可用时返回 WorkerUnavailable。
         */
        [[nodiscard]] static auto DispatchWithBackpressure(std::shared_ptr<AdmissionRequest> Request)
            -> Net::awaitable<WorkerDispatchResult>;

        /**
         * @brief 持续接受并派发入站连接，直至停止或不可恢复失败。
         * @param State 在循环退出前保活的监听器状态。
         * @return 等待接受循环退栈；失败通过状态和回调报告。
         */
        [[nodiscard]] static auto AcceptLoop(std::shared_ptr<Lifetime> State)
            -> Net::awaitable<void>;

        /** @brief 由监听器和接受循环共享的生命周期状态。 */
        std::shared_ptr<Lifetime> State_;
    };
} // namespace Prism::Runtime
