/**
 * @file TcpRes.hpp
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
    class SessReg;
    class TcpListen;

    /**
     * @brief 统一拥有多个 TCP listener 共用的 Registry、连接 quota 和 standalone task root。
     * @note 应先停止全部 listener，再调用本 owner 的 Shutdown 排空共享资源。
     */
    class TcpRes final
    {
    public:
        /**
         * @brief 创建共享资源。
         * @param Executor 资源使用的执行器；关联 listener 须属于同一 execution_context。
         * @param MaxConnections 所有关联 listener 的总并发上限，零表示不限制。
         */
        explicit TcpRes(boost::asio::any_io_executor Executor, std::size_t MaxConnections);

        /** @brief 释放本对象持有的共享状态句柄，不隐式等待停机排空。 */
        ~TcpRes();

        /**
         * @brief 禁止复制共享资源 owner。
         * @param 1 被禁止复制的资源 owner。
         */
        TcpRes(const TcpRes&) = delete;

        /**
         * @brief 禁止复制赋值共享资源 owner。
         * @param 1 被禁止复制的资源 owner。
         * @return 此操作已禁用。
         */
        auto operator=(const TcpRes&)
            -> TcpRes& = delete;

        /**
         * @brief 禁止移动共享资源 owner。
         * @param 1 被禁止移动的资源 owner。
         */
        TcpRes(TcpRes&&) = delete;

        /**
         * @brief 禁止移动赋值共享资源 owner。
         * @param 1 被禁止移动的资源 owner。
         * @return 此操作已禁用。
         */
        auto operator=(TcpRes&&)
            -> TcpRes& = delete;

        /**
         * @brief 借用共享会话注册表。
         * @return 所有关联 listener 共用的注册表，有效期不超过本 owner。
         */
        [[nodiscard]] auto Registry() noexcept
            -> SessReg&;

        /**
         * @brief 读取共用的连接并发上限。
         * @return 所有关联 listener 的总上限；零表示不限制。
         */
        [[nodiscard]] auto MaxConnections() const noexcept
            -> std::size_t;

        /** @brief 幂等地封止新准入并请求当前会话取消，不等待真实排空。 */
        auto BeginShutdown() noexcept
            -> void;

        /**
         * @brief 调用共享注册表停机，并顺序排空连接配额及独立任务。
         * @return 等待各步骤完成后返回结果；并发 drain 返回 WouldBlock，其余失败传递对应错误。
         * @note 调用时立即封止新准入，返回的 awaitable 持有资源状态。
         */
        [[nodiscard]] auto Shutdown()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /** @brief 多监听器共用的资源状态。 */
        struct State;
        friend class TcpListen;

        /**
         * @brief 封止连接准入并向已注册会话请求关闭。
         * @param Owner 共享资源状态；为空时不执行操作。
         */
        static auto BeginShutdownOwned(const std::shared_ptr<State>& Owner) noexcept
            -> void;

        /**
         * @brief 先调用注册表停机，再排空连接配额和独立任务。
         * @param Owner 按值保活的资源状态。
         * @return 各步骤成功或先前已完成时成功；状态无效、并发执行或排空失败时返回错误。
         */
        [[nodiscard]] static auto ShutdownOwned(std::shared_ptr<State> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 多 listener 和停机协程共享的资源状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Runtime
