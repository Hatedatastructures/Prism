/**
 * @file Connection.hpp
 * @brief 管理 Operations HTTP 已接受连接及 accept 循环。
 */

#pragma once

#include <Prism/Application/Admin/Controller.hpp>
#include <Prism/Application/Admin/Detail/RequestLifecycle.hpp>
#include <Prism/Application/Admin/Http/Detail/Lifecycle.hpp>
#include <Prism/Application/Admin/Http/Server.hpp>
#include <Prism/Application/Admin/RequestBudget.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Operations
{

    using Tcp = Net::ip::tcp;

    /** @brief 持有管理 HTTP 服务的监听、活动连接和排空状态。 */
    struct HttpServer::State final
    {
        /**
         * @brief 按配置初始化服务状态和绑定状态 strand 的对象。
         * @param OptionsValue 按值接收的监听、路由和共享资源配置。
         */
        explicit State(Options OptionsValue)
            : Executor(std::move(OptionsValue.Executor)), StateStrand(Net::make_strand(Executor)),
              BindEndpoint(OptionsValue.BindEndpoint),
              OperationsRouter(std::move(OptionsValue.OperationsRouter)),
              ReadDeadline(OptionsValue.ReadDeadline), DrainTimeout(OptionsValue.DrainTimeout),
              Bootstrap(std::move(OptionsValue.Bootstrap)),
              WebResources(std::move(OptionsValue.WebResources)),
              MaxConnections(OptionsValue.MaxConnections),
              ExposeBootstrapToken(OptionsValue.ExposeBootstrapToken),
              Ingress(std::move(OptionsValue.Ingress)),
              Acceptor(StateStrand), DrainTimer(StateStrand)
        {
        }

        /** @brief 连接 strand 使用的基础执行器。 */
        Net::any_io_executor Executor;
        /** @brief 串行执行监听与活动连接登记的 strand。 */
        Net::strand<Net::any_io_executor> StateStrand;
        /** @brief 配置的监听端点。 */
        Endpoint BindEndpoint;
        /** @brief 启动时获取的本地端点。 */
        Endpoint LocalEndpoint{};
        /** @brief 管理请求使用的路由句柄。 */
        Router OperationsRouter;
        /** @brief 单次请求读取相对时限。 */
        std::chrono::milliseconds ReadDeadline;
        /** @brief 首次排空使用的相对时限。 */
        std::chrono::milliseconds DrainTimeout;
        /** @brief 可共享的只读引导身份。 */
        std::shared_ptr<const BootstrapIdentity> Bootstrap;
        /** @brief 可选的共享只读 Web 资源目录。 */
        std::shared_ptr<const Web::Catalog> WebResources;
        /** @brief 同时允许的最大活动 HTTP 连接数；0 表示不限。 */
        std::size_t MaxConnections{32};
        /** @brief 是否允许读取 /Operations/Bootstrap 中的命令凭据。 */
        bool ExposeBootstrapToken{false};
        /** @brief 可选的按源 IP 限流与认证失败封禁守卫。 */
        std::shared_ptr<Prism::Foundation::IngressGuard> Ingress;
        /** @brief 所有连接共享的请求预算。 */
        std::shared_ptr<HttpConnection::RequestBudget> RequestBudget{
            std::make_shared<HttpConnection::RequestBudget>()};
        /** @brief 状态 strand 管理的已登记活动连接。 */
        std::vector<std::shared_ptr<HttpConnection::ConnectionState>> ActiveConnections;
        /** @brief 绑定状态 strand 的 TCP 监听器。 */
        Tcp::acceptor Acceptor;
        /** @brief 唤醒排空等待者的状态 strand 计时器。 */
        Net::steady_timer DrainTimer;
        /** @brief 已确定的排空截止时间；重复等待不得延长。 */
        std::optional<std::chrono::steady_clock::time_point> DrainDeadline;
        /** @brief 已记录的首个状态操作失败。 */
        std::optional<Prism::Fault::Failure> DrainFailure;
        /** @brief 排空计时器是否已设置等待期限。 */
        bool DrainTimerArmed{false};
        /** @brief 排空计时器是否已到期。 */
        bool DrainTimerExpired{false};
        /** @brief accept 协程的完成回调是否已处理。 */
        bool AcceptLoopCompleted{true};
        /** @brief 已登记但尚未移除的连接数。 */
        std::atomic<std::size_t> ActiveConnectionCount{0};
        /** @brief 分配请求关联标识使用的递增计数。 */
        std::atomic<std::uint64_t> NextCorrelation{1};
        /** @brief 服务是否处于已启动状态。 */
        std::atomic<bool> Started{false};
        /** @brief 监听运行状态标志。 */
        std::atomic<bool> Running{false};
        /** @brief 是否已记录停止准入请求。 */
        std::atomic<bool> StopRequested{false};
        /** @brief 是否已进入排空过程。 */
        std::atomic<bool> Draining{false};
        /** @brief 是否已观察到 accept 循环结束且活动登记数归零。 */
        std::atomic<bool> Drained{false};
        /** @brief 服务状态操作是否发生失败。 */
        std::atomic<bool> StateOperationFailed{false};
    };

} // namespace Prism::Operations

namespace Prism::Operations::HttpConnection
{

    /**
     * @brief 在状态 strand 登记连接并发起处理；停机或异常时请求关闭。
     * @tparam StateValue 保存监听与连接状态的类型。
     * @param State 调用期间借用的非空服务状态；处理协程及其回调共享保活。
     * @param Connection 调用期间借用的非空连接；成功发起处理后由协程共享保活。
     * @note 发起处理不等待连接退出；异常记录状态失败。
     */
    template <typename StateValue>
    inline auto RegisterConnectionOnStateStrand(const std::shared_ptr<StateValue>& State,
        const std::shared_ptr<ConnectionState>& Connection)
        -> void
    {
        if (State->StopRequested.load(std::memory_order_acquire))
        {
            RequestConnectionCloseOnStateStrand(State, Connection);
            return;
        }
        bool Registered = false;
        try
        {
            State->ActiveConnections.push_back(Connection);
            Registered = true;
            State->ActiveConnectionCount.fetch_add(1U, std::memory_order_acq_rel);
            Net::co_spawn(Connection->Strand, Serve(State, Connection),
                [State](std::exception_ptr Failure) noexcept
                {
                    if (Failure)
                    {
                        State->StateOperationFailed.store(true, std::memory_order_release);
                    }
                });
        }
        catch (...)
        {
            if (Registered)
            {
                const auto It =
                    std::find(State->ActiveConnections.begin(), State->ActiveConnections.end(), Connection);
                if (It != State->ActiveConnections.end())
                {
                    State->ActiveConnections.erase(It);
                }
                (void)State->ActiveConnectionCount.fetch_sub(1U, std::memory_order_acq_rel);
            }
            State->StateOperationFailed.store(true, std::memory_order_release);
            RequestConnectionCloseOnStateStrand(State, Connection);
        }
    }

    /**
     * @brief 在状态 strand 接受连接，直到停止或发生状态错误。
     * @tparam StateValue 保存监听与连接状态的类型。
     * @param State 按值共享持有的非空服务状态。
     * @return 等待结束表示接受循环已退出；不表示活动连接已排空。
     * @note 接受错误或异常记录状态失败并请求关闭；异常记录在排空失败状态中。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto AcceptLoop(std::shared_ptr<StateValue> State)
        -> Net::awaitable<void>
    {
        try
        {
            while (!State->StopRequested.load(std::memory_order_acquire))
            {
                const auto Connection = std::make_shared<ConnectionState>(State->Executor);
                boost::system::error_code Error;
                co_await State->Acceptor.async_accept(*Connection->Socket,
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    if (State->StopRequested.load(std::memory_order_acquire) ||
                        Error == Net::error::operation_aborted)
                    {
                        break;
                    }
                    const bool IsRecoverableAccept = Error == Net::error::connection_aborted ||
                        Error == Net::error::connection_reset || Error == Net::error::interrupted ||
                        Error == Net::error::try_again || Error == Net::error::would_block ||
                        Error == Net::error::no_descriptors || Error == Net::error::no_buffer_space ||
                        Error == Net::error::no_memory;
                    if (IsRecoverableAccept)
                    {
                        if (Error == Net::error::no_descriptors || Error == Net::error::no_buffer_space ||
                            Error == Net::error::no_memory)
                        {
                            Net::steady_timer Backoff(State->Executor, std::chrono::milliseconds{25});
                            boost::system::error_code TimerError;
                            co_await Backoff.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
                        }
                        continue;
                    }
                    State->StateOperationFailed.store(true, std::memory_order_release);
                    State->Running.store(false, std::memory_order_release);
                    CloseOnStateStrand(State);
                    break;
                }
                if (State->StopRequested.load(std::memory_order_acquire))
                {
                    RequestConnectionCloseOnStateStrand(State, Connection);
                    break;
                }
                if (State->MaxConnections > 0U &&
                    State->ActiveConnectionCount.load(std::memory_order_acquire) >= State->MaxConnections)
                {
                    RequestConnectionCloseOnStateStrand(State, Connection);
                    continue;
                }
                boost::system::error_code PeerError;
                const auto Remote = Connection->Socket->remote_endpoint(PeerError);
                if (!PeerError)
                {
                    Connection->RemoteAddress = Remote.address();
                }
                if (State->Ingress && State->Ingress->IsEnabled())
                {
                    if (PeerError)
                    {
                        RequestConnectionCloseOnStateStrand(State, Connection);
                        continue;
                    }
                    auto Admitted = State->Ingress->TryAdmit(Remote.address());
                    if (!Admitted)
                    {
                        RequestConnectionCloseOnStateStrand(State, Connection);
                        continue;
                    }
                    Connection->IpLease = std::move(*Admitted);
                }
                RegisterConnectionOnStateStrand(State, Connection);
                if (State->StateOperationFailed.load(std::memory_order_acquire))
                {
                    CloseOnStateStrand(State);
                    break;
                }
            }
        }
        catch (...)
        {
            if (!State->DrainFailure)
            {
                State->DrainFailure = StateFailureFromException(std::current_exception());
            }
            State->StateOperationFailed.store(true, std::memory_order_release);
            State->Started.store(false, std::memory_order_release);
            State->Running.store(false, std::memory_order_release);
            CloseOnStateStrand(State);
        }
    }

    /**
     * @brief 处理 accept 协程结束并尝试唤醒排空等待者。
     * @tparam StateValue 保存排空状态与计时器的类型。
     * @param State 调用期间借用的非空服务状态。
     * @param Failure 协程完成时携带的异常指针，可以为空。
     * @note 记录异常或计时器取消失败；回调完成不代表活动连接已排空。
     */
    template <typename StateValue>
    inline auto CompleteAcceptLoop(const std::shared_ptr<StateValue>& State,
        const std::exception_ptr Failure) noexcept
        -> void
    {
        if (Failure)
        {
            State->StateOperationFailed.store(true, std::memory_order_release);
            if (!State->DrainFailure)
            {
                State->DrainFailure = StateFailureFromException(Failure);
            }
        }
        State->AcceptLoopCompleted = true;
        boost::system::error_code Error;
        try
        {
            static_cast<void>(State->DrainTimer.cancel());
        }
        catch (const boost::system::system_error& FailureValue)
        {
            Error = FailureValue.code();
        }
        catch (...)
        {
            Error = boost::system::errc::make_error_code(boost::system::errc::io_error);
        }
        if (Error)
        {
            State->StateOperationFailed.store(true, std::memory_order_release);
            if (!State->DrainFailure)
            {
                State->DrainFailure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
            }
        }
    }

    /**
     * @brief 在状态 strand 绑定回环端点并发起 accept 循环。
     * @tparam StateValue 保存监听与启动状态的类型。
     * @param State 调用期间借用的非空服务状态；发起的协程及回调共享保活。
     * @return 成功返回本地端点；状态不允许、非回环或监听操作失败时返回错误。
     * @note 成功表示 accept 循环已发起，不表示连接已接受。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto StartOnStateStrand(const std::shared_ptr<StateValue>& State)
        -> StartRes
    {
        if (State->Started.load(std::memory_order_acquire) ||
            State->StopRequested.load(std::memory_order_acquire) ||
            State->Draining.load(std::memory_order_acquire) ||
            State->Drained.load(std::memory_order_acquire) ||
            State->StateOperationFailed.load(std::memory_order_acquire))
        {
            return std::unexpected(make_error_code(boost::system::errc::operation_canceled));
        }
        if (!State->BindEndpoint.address().is_loopback())
        {
            return std::unexpected(make_error_code(boost::system::errc::permission_denied));
        }
        boost::system::error_code Error;
        State->Acceptor.open(State->BindEndpoint.protocol(), Error);
#if !defined(_WIN32)
        if (!Error)
        {
            State->Acceptor.set_option(Tcp::acceptor::reuse_address(true), Error);
        }
#endif
        if (!Error)
        {
            State->Acceptor.bind(State->BindEndpoint, Error);
        }
        if (!Error)
        {
            State->Acceptor.listen(Net::socket_base::max_listen_connections, Error);
        }
        if (Error)
        {
            boost::system::error_code CloseError;
            State->Acceptor.close(CloseError);
            return std::unexpected(Error);
        }
        State->LocalEndpoint = State->Acceptor.local_endpoint(Error);
        if (Error)
        {
            boost::system::error_code CloseError;
            State->Acceptor.close(CloseError);
            return std::unexpected(Error);
        }
        State->Started.store(true, std::memory_order_release);
        State->Running.store(true, std::memory_order_release);
        State->AcceptLoopCompleted = false;
        try
        {
            Net::co_spawn(State->StateStrand, AcceptLoop(State),
                [State](std::exception_ptr Failure) { CompleteAcceptLoop(State, Failure); });
        }
        catch (...)
        {
            State->StateOperationFailed.store(true, std::memory_order_release);
            State->Started.store(false, std::memory_order_release);
            State->Running.store(false, std::memory_order_release);
            State->AcceptLoopCompleted = true;
            /** @brief 保留 co_spawn 失败主因，计时器清理异常不得阻断 acceptor 关闭。 */
            try
            {
                static_cast<void>(State->DrainTimer.cancel());
            }
            catch (...)
            {
            }
            boost::system::error_code CloseError;
            State->Acceptor.cancel(CloseError);
            State->Acceptor.close(CloseError);
            return std::unexpected(make_error_code(boost::system::errc::operation_canceled));
        }
        return State->LocalEndpoint;
    }

} // namespace Prism::Operations::HttpConnection
