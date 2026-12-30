/**
 * @file Controller.hpp
 * @brief Operations 管理面的独立 io_context、线程、Router 与 HTTP server owner。
 */

#pragma once

#include <Prism/Application/Admin/Http/Router.hpp>
#include <Prism/Application/Admin/Http/Server.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Admin/SessionStore.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <thread>

namespace Prism::Operations
{

    namespace Net = boost::asio;

    /**
     * @brief 拥有管理路由、HTTP listener 和管理线程的进程级控制器。
     * @details 排空成功且管理循环退出后才能 Join。
     */
    class Controller final
    {
    public:
        /** @brief 管理监听端点类型。 */
        using Endpoint = HttpServer::Endpoint;
        /** @brief 停机时使用的绝对期限类型。 */
        using Deadline = HttpServer::Deadline;
        /** @brief HTTP 服务排空结果类型。 */
        using DrainResult = HttpServer::DrainResult;

        /** @brief 创建管理控制器所需的配置。 */
        struct Options final
        {
            /** @brief 管理 HTTP 监听地址。 */
            Endpoint BindEndpoint{Net::ip::address_v4::loopback(), 9090};
            /** @brief 管理查询与命令的处理器。 */
            RouterHandlers Handlers{};
            /** @brief 路由器保存操作的数量上限。 */
            std::size_t MaxOperations{1024};
            /** @brief HTTP 读取期限。 */
            std::chrono::milliseconds ReadDeadline{std::chrono::milliseconds{5000}};
            /** @brief HTTP 排空超时。 */
            std::chrono::milliseconds DrainTimeout{std::chrono::milliseconds{5000}};
            /** @brief 引导身份的共享快照。 */
            std::shared_ptr<const BootstrapIdentity> Bootstrap;
            /** @brief 管理员会话与认证存储；未配置时 Start 拒绝启动。 */
            std::shared_ptr<SessionStore> Sessions;
            /** @brief 同时允许的最大活动 HTTP 连接数；0 表示不限。 */
            std::size_t MaxConnections{32};
            /** @brief 可选的按源 IP 限流与认证失败封禁守卫。 */
            std::shared_ptr<Prism::Foundation::IngressGuard> Ingress;
        };

        /**
         * @brief 按值接管管理配置并创建独立路由器与 listener 状态。
         * @param OptionsValue 按值接收的管理配置。
         */
        explicit Controller(Options OptionsValue);

        /**
         * @brief 销毁管理控制器并在需要时强制回收管理线程。
         * @details 未经正常 Drain 时将兜底停机并汇合线程。
         */
        ~Controller() noexcept;

        /**
         * @brief 禁止复制控制器。
         * @param 1 被禁止复制的控制器。
         */
        Controller(const Controller&) = delete;

        /**
         * @brief 禁止复制赋值控制器。
         * @param 1 被禁止复制的控制器。
         * @return 此操作已禁用。
         */
        auto operator=(const Controller&) -> Controller& = delete;

        /**
         * @brief 禁止移动控制器。
         * @param 1 被禁止移动的控制器。
         */
        Controller(Controller&&) = delete;

        /**
         * @brief 禁止移动赋值控制器。
         * @param 1 被禁止移动的控制器。
         * @return 此操作已禁用。
         */
        auto operator=(Controller&&) -> Controller& = delete;

        /**
         * @brief 冷启动时绑定 HTTP 端点并启动管理线程。
         * @return 成功返回实际绑定端点；重复启动或 listener 失败时返回错误。
         * @details 此同步入口用于 Application 冷启动。
         * @note 启动协程或线程创建抛出的异常向调用方传播。
         */
        [[nodiscard]] auto Start()
            -> StartRes;

        /**
         * @brief 封闭 HTTP 准入并按绝对 deadline 等待活动响应完整退栈。
         * @param Limit 调用方提供的同一停机绝对期限，不在此处延长。
         * @return 成功表示 listener 排空且管理循环已退出；失败返回首因及可用的剩余连接数。
         * @note 一次 Drain 开始后不接受第二次尝试；失败或取消后调用方必须保留 Controller
         *       并将失败交给应用停机 owner，不能通过 Join 释放其管理线程。
         */
        [[nodiscard]] auto Drain(const Deadline Limit)
            -> Net::awaitable<DrainResult>;

        /**
         * @brief 回收管理线程。
         * @return 回收成功返回空结果；尚未排空、管理循环未退出或线程失败时返回错误。
         * @details 须先成功 Drain 并等待管理循环退出。
         */
        [[nodiscard]] auto Join() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 致命停机或析构兜底路径强制停止管理循环并回收管理线程。
         * @details 禁止从管理线程自身调用。
         */
        auto ForceStopAndJoin() noexcept
            -> void;

        /**
         * @brief 获取管理监听端点。
         * @return 服务端保存的本地端点；Start 成功后为实际绑定地址。
         */
        [[nodiscard]] auto LocalEndpoint() const
            -> Endpoint;

    private:
        /** @brief 管理执行域、服务及其退出状态。 */
        struct State;

        /**
         * @brief 从控制器配置构造路由器选项。
         * @param OptionsValue 同步借用的管理配置。
         * @return 包含监听地址和操作上限的路由器选项。
         */
        [[nodiscard]] static auto MakeRouterOptions(const Options& OptionsValue)
            -> RouterOptions;

        /**
         * @brief 从控制器配置构造 HTTP 服务选项。
         * @param Executor 管理服务使用的执行器。
         * @param OptionsValue 同步借用的管理配置。
         * @param OperationsRouter 要提供给服务的路由器。
         * @return 构造完成的 HTTP 服务选项。
         */
        [[nodiscard]] static auto MakeServerOptions(Net::any_io_executor Executor,
            const Options& OptionsValue, const Router& OperationsRouter)
            -> HttpServer::Options;

        /**
         * @brief 保存管理执行域的首个失败。
         * @param StateValue 接收失败的管理状态。
         * @param Failure 待记录的失败。
         */
        static auto RecordIoFailure(State& StateValue, Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 运行管理事件循环并发布退出结果。
         * @param StateValue 管理线程期间保活的共享状态。
         */
        static auto RunManagementIo(const std::shared_ptr<State>& StateValue) noexcept
            -> void;

        /**
         * @brief 将管理操作异常转换为领域失败。
         * @param Exception 待转换的异常；可为空。
         * @return 原生错误映射后的失败；空异常或未知异常返回 Blocked。
         */
        [[nodiscard]] static auto FailureFromException(const std::exception_ptr& Exception) noexcept
            -> Prism::Fault::Failure;

        /**
         * @brief 等待绝对期限或计时器失败。
         * @param Limit 等待使用的绝对期限。
         * @return 等待结束后返回计时器错误码；正常到期时为空错误码。
         */
        [[nodiscard]] static auto WaitUntil(const Deadline Limit)
            -> Net::awaitable<boost::system::error_code>;

        /**
         * @brief 在管理执行域排空 HTTP 服务。
         * @param StateValue 借用至等待结束的管理状态句柄。
         * @param Limit 排空使用的绝对期限。
         * @return 等待服务排空，返回失败及剩余连接数。
         */
        [[nodiscard]] static auto DrainOnManagementIo(const std::shared_ptr<State>& StateValue,
            const Deadline Limit)
            -> Net::awaitable<DrainResult>;

        /**
         * @brief 向等待者发布管理循环退出时刻。
         * @param StateValue 持有退出回执的管理状态。
         */
        static auto PublishIoExit(const std::shared_ptr<State>& StateValue) noexcept
            -> void;

        /**
         * @brief 管理线程启动失败后关闭准入并处理已排队工作。
         * @param StateValue 待清理的管理状态。
         */
        static auto CloseFailedStart(const std::shared_ptr<State>& StateValue) noexcept
            -> void;

        /** @brief 管理服务和执行域的共享状态。 */
        std::shared_ptr<State> State_;
        /** @brief 运行管理事件循环的线程。 */
        std::thread ManagementThread_;
    };

} // namespace Prism::Operations
