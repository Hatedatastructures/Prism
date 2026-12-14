/**
 * @file Lifecycle.hpp
 * @brief 管理 HTTP socket、准入登记和排空生命周期。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <atomic>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Operations::HttpConnection
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /**
     * @brief 将状态操作中的异常转换为领域失败。
     * @param Failure 待转换的异常指针，可以为空。
     * @return system_error 转换为对应领域和原生值；空指针或其他异常返回 IoError。
     */
    [[nodiscard]] inline auto StateFailureFromException(std::exception_ptr Failure) noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            if (Failure)
                std::rethrow_exception(Failure);
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
        return {Prism::Fault::Code::IoError};
    }

    /** @brief 保存单个管理 HTTP 连接的 socket、执行域和关闭状态。 */
    struct ConnectionState final
    {
        /**
         * @brief 为一个连接创建 strand 和绑定该 strand 的 socket。
         * @param Executor 构造连接 strand 使用的执行器；其上下文须覆盖连接操作。
         */
        explicit ConnectionState(Net::any_io_executor Executor);

        /** @brief 串行执行该连接 socket 操作的 strand。 */
        Net::strand<Net::any_io_executor> Strand;
        /** @brief 由连接共享持有的 TCP socket。 */
        std::shared_ptr<Tcp::socket> Socket;
        /** @brief 请求处理器是否仍在运行。 */
        std::atomic<bool> HandlerActive{false};
        /** @brief 当前连接是否仍有待完成的响应。 */
        std::atomic<bool> ResponseOutstanding{false};
        /** @brief 是否已请求关闭连接。 */
        std::atomic<bool> CloseRequested{false};
        /** @brief 接受连接时记录的对端源地址。 */
        std::optional<Net::ip::address> RemoteAddress;
        /** @brief 归属本连接的源 IP 并发准入租约。 */
        Prism::Foundation::IngressLease IpLease;
    };

    /**
     * @brief 在连接 strand 取消操作并尝试双向关闭 socket。
     * @param Connection 调用期间借用的非空连接；处理器仍活动时只记录关闭请求。
     * @note 取消、shutdown 和 close 的本地错误不从此接口返回。
     */
    auto CloseSocketOnConnectionStrand(const std::shared_ptr<ConnectionState>& Connection) noexcept
        -> void;

    /**
     * @brief 完整响应写完后在连接 strand 尝试半关闭发送方向并关闭 socket。
     * @param Connection 调用期间借用的非空连接；处理器仍活动时只记录关闭请求。
     * @note 半关闭和关闭的本地错误不从此接口返回。
     */
    auto CloseCompletedResponseOnConnectionStrand(const std::shared_ptr<ConnectionState>& Connection) noexcept
        -> void;

    /**
     * @brief 在服务状态 strand 请求关闭一个连接。
     * @tparam StateValue 持有状态操作失败标志的服务状态类型。
     * @param State 调用期间借用的非空服务状态。
     * @param Connection 非空连接；投递成功后由关闭回调共享保活。
     * @note 处理器活动时只记录请求；投递失败记录状态失败，不表示 socket 已关闭。
     */
    template <typename StateValue>
    inline auto RequestConnectionCloseOnStateStrand(const std::shared_ptr<StateValue>& State,
        const std::shared_ptr<ConnectionState>& Connection) noexcept
        -> void
    {
        if (Connection->HandlerActive.load(std::memory_order_acquire))
        {
            Connection->CloseRequested.store(true, std::memory_order_release);
            return;
        }
        if (Connection->CloseRequested.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        try
        {
            Net::post(Connection->Strand, [Connection] { CloseSocketOnConnectionStrand(Connection); });
        }
        catch (...)
        {
            State->StateOperationFailed.store(true, std::memory_order_release);
        }
    }

    /**
     * @brief 在服务状态 strand 停止监听并请求关闭无待响应的连接。
     * @tparam StateValue 持有监听器、活动连接和排空状态的服务状态类型。
     * @param State 调用期间借用的非空服务状态。
     * @note 监听错误记录于状态；连接关闭请求不等待 socket 关闭。
     */
    template <typename StateValue>
    inline auto CloseAdmissionOnStateStrand(const std::shared_ptr<StateValue>& State) noexcept
        -> void
    {
        boost::system::error_code Error;
        if (State->Acceptor.is_open())
        {
            State->Acceptor.cancel(Error);
            if (Error)
            {
                if (!State->DrainFailure)
                {
                    State->DrainFailure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                }
                State->StateOperationFailed.store(true, std::memory_order_release);
                Error.clear();
            }
            State->Acceptor.close(Error);
            if (Error)
            {
                if (!State->DrainFailure)
                {
                    State->DrainFailure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                }
                State->StateOperationFailed.store(true, std::memory_order_release);
            }
        }
        State->Running.store(false, std::memory_order_release);
        for (const auto& Connection : State->ActiveConnections)
        {
            if (Connection && !Connection->ResponseOutstanding.load(std::memory_order_acquire))
            {
                RequestConnectionCloseOnStateStrand(State, Connection);
            }
        }
    }

    /**
     * @brief 在服务状态 strand 请求关闭全部活动连接。
     * @tparam StateValue 持有活动连接及失败标志的服务状态类型。
     * @param State 调用期间借用的非空服务状态。
     * @note 只发出关闭请求，不等待连接退栈。
     */
    template <typename StateValue>
    inline auto CloseConnectionsOnStateStrand(const std::shared_ptr<StateValue>& State) noexcept
        -> void
    {
        for (const auto& Connection : State->ActiveConnections)
        {
            if (Connection)
            {
                RequestConnectionCloseOnStateStrand(State, Connection);
            }
        }
    }

    /**
     * @brief 在服务状态 strand 停止监听并请求关闭全部活动连接。
     * @tparam StateValue 持有监听、连接和排空状态的服务状态类型。
     * @param State 调用期间借用的非空服务状态。
     * @note 返回不表示连接关闭或排空已完成。
     */
    template <typename StateValue>
    inline auto CloseOnStateStrand(const std::shared_ptr<StateValue>& State) noexcept
        -> void
    {
        CloseAdmissionOnStateStrand(State);
        CloseConnectionsOnStateStrand(State);
    }

    /**
     * @brief 在服务状态 strand 移除已登记连接并更新活动数。
     * @tparam StateValue 持有连接登记和排空计时器的服务状态类型。
     * @param State 调用期间借用的非空服务状态。
     * @param Connection 调用期间借用的连接；未登记时无操作。
     * @note 排空期间移除最后一个连接时尝试唤醒排空等待者。
     */
    template <typename StateValue>
    inline auto FinishConnectionOnStateStrand(const std::shared_ptr<StateValue>& State,
        const std::shared_ptr<ConnectionState>& Connection) noexcept
        -> void
    {
        const auto It =
            std::find(State->ActiveConnections.begin(), State->ActiveConnections.end(), Connection);
        if (It == State->ActiveConnections.end())
        {
            return;
        }
        State->ActiveConnections.erase(It);
        const auto LastConnection =
            State->ActiveConnectionCount.fetch_sub(1U, std::memory_order_acq_rel) == 1U;
        if (LastConnection && State->Draining.load(std::memory_order_acquire))
        {
            try
            {
                (void)State->DrainTimer.cancel();
            }
            catch (...)
            {
                State->StateOperationFailed.store(true, std::memory_order_release);
            }
        }
    }

    /**
     * @brief 向服务状态 strand 投递连接登记移除操作。
     * @tparam StateValue 持有服务状态 strand 和连接登记的类型。
     * @param State 非空服务状态；成功投递后由回调共享保活。
     * @param Connection 待移除连接；成功投递后由回调共享保活。
     * @note 投递失败记录状态失败；返回不表示登记已经移除。
     */
    template <typename StateValue>
    inline auto FinishConnection(const std::shared_ptr<StateValue>& State,
        const std::shared_ptr<ConnectionState>& Connection) noexcept
        -> void
    {
        try
        {
            Net::post(State->StateStrand,
                [State, Connection] { FinishConnectionOnStateStrand(State, Connection); });
        }
        catch (...)
        {
            State->StateOperationFailed.store(true, std::memory_order_release);
        }
    }

    /**
     * @brief 离开连接处理范围时请求从服务活动列表中移除连接。
     * @tparam StateValue 持有连接登记的服务状态类型。
     */
    template <typename StateValue>
    class ConnectionGuard final
    {
    public:
        /**
         * @brief 共享持有服务状态和已登记连接。
         * @param StateValueObject 移入的非空服务状态。
         * @param ConnectionValue 移入的非空连接。
         */
        ConnectionGuard(std::shared_ptr<StateValue> StateValueObject,
            std::shared_ptr<ConnectionState> ConnectionValue)
            : State_(std::move(StateValueObject)), Connection_(std::move(ConnectionValue))
        {
        }

        /** @brief 请求在服务状态 strand 移除连接登记；不等待移除完成。 */
        ~ConnectionGuard()
        {
            FinishConnection(State_, Connection_);
        }

        /**
         * @brief 禁止复制连接登记守卫。
         * @param 1 被禁止复制的守卫。
         */
        ConnectionGuard(const ConnectionGuard&) = delete;

        /**
         * @brief 禁止复制赋值连接登记守卫。
         * @param 1 被禁止复制的守卫。
         * @return 此操作已禁用。
         */
        auto operator=(const ConnectionGuard&) -> ConnectionGuard& = delete;

    private:
        /** @brief 保活连接所属的服务状态。 */
        std::shared_ptr<StateValue> State_;
        /** @brief 保活待移除登记的连接。 */
        std::shared_ptr<ConnectionState> Connection_;
    };

} // namespace Prism::Operations::HttpConnection
