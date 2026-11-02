/**
 * @file TcpListenerResources.hpp
 * @brief 多个 TCP listener 共用的会话准入与最终 drain owner。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Runtime
{
    class SessionRegistry;
    class TcpListener;

    /**
     * @brief 统一拥有多个 TCP listener 共用的 Registry、连接 quota 和 standalone task root。
     * @details 注入 listener 后，其 Shutdown 只关闭本地 accept loop；应用应先停止全部 listener，
     *          再调用此 owner 的 Shutdown 完成共享会话、连接及 standalone task 的最终排空。
     *          多个 listener 必须使用同一执行上下文。未注入时 TcpListener 会建立独占 owner。
     */
    class TcpListenerResources final
    {
    public:
        /**
         * @brief 创建共享资源；MaxConnections 是所有关联 listener 的总并发上限，0 表示不限制。
         * @details 所有关联 listener 的 executor 必须属于同一 execution_context。
         */
        explicit TcpListenerResources(boost::asio::any_io_executor Executor, std::size_t MaxConnections);
        ~TcpListenerResources();

        TcpListenerResources(const TcpListenerResources&) = delete;
        auto operator=(const TcpListenerResources&) -> TcpListenerResources& = delete;
        TcpListenerResources(TcpListenerResources&&) = delete;
        auto operator=(TcpListenerResources&&) -> TcpListenerResources& = delete;

        /** @brief 共享会话注册表；所有关联 listener 返回同一对象。 */
        [[nodiscard]] auto Registry() noexcept -> SessionRegistry&;

        /** @brief 所有关联 listener 共用的全局连接并发上限。 */
        [[nodiscard]] auto MaxConnections() const noexcept -> std::size_t;

        /** @brief 幂等地封止新准入并请求当前会话取消，不等待真实排空。 */
        auto BeginShutdown() noexcept -> void;

        /**
         * @brief 幂等地完成共享 Registry、quota 与 standalone task root 的最终排空。
         * @details 排空调用按应用统一关闭顺序串行发起；同一 owner 的并发 drain 请求返回 WouldBlock。
         */
        [[nodiscard]] auto Shutdown() -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        struct State;
        friend class TcpListener;

        static auto BeginShutdownOwned(const std::shared_ptr<State>& Owner) noexcept -> void;
        [[nodiscard]] static auto ShutdownOwned(std::shared_ptr<State> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        std::shared_ptr<State> State_;
    };
} // namespace Prism::Runtime
