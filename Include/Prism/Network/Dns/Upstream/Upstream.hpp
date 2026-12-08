/**
 * @file Upstream.hpp
 * @brief DNS 多上游解析的公开持有型门面。
 * @details 查询状态要求在同一 strand 上串行访问。
 */
#pragma once

#include <Prism/Network/Dns/Upstream/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Network::Dns
{
    namespace Net = boost::asio;

    namespace Detail
    {
        class UpstreamState;
    }

    /**
     * @class Upstream
     * @brief 拥有异步 DNS 上游查询状态的公开门面。
     * @details 设置和查询须在同一串行执行域调用。
     * @note 调用方保活 executor context 至查询完成；单个 io_context 的多线程 run 不替代串行调用。
     *       socket 生命周期由 QueryExec、连接池和 Link owner 管理；DNS 请求没有流式半关闭。
     */
    class Upstream : public std::enable_shared_from_this<Upstream>
    {
    public:
        /**
         * @brief 创建上游查询门面。
         * @param Executor 所有查询与上游状态使用的执行器。
         * @param Options 上游服务器、查询策略、超时与连接池配置快照。
         */
        explicit Upstream(Net::any_io_executor Executor, UpstreamOptions Options = {});

        /**
         * @brief 禁止复制上游查询门面。
         * @param 1 被禁止复制的门面。
         */
        Upstream(const Upstream&) = delete;

        /**
         * @brief 禁止复制赋值上游查询门面。
         * @param 1 被禁止复制的门面。
         * @return 此操作已禁用。
         */
        auto operator=(const Upstream&) -> Upstream& = delete;

        /** @brief 销毁门面；已创建的查询仍持有内部状态。 */
        ~Upstream();

        /**
         * @brief 替换服务器快照；须与 Resolve 在同一串行执行域调用。
         * @param Servers 按值复制的上游服务器列表。
         */
        auto SetServers(const std::vector<Server>& Servers)
            -> void;

        /**
         * @brief 设置查询策略；须在同一串行域调用。
         * @param QueryMode Fallback、First 或 Fastest 策略。
         */
        auto SetMode(const Mode QueryMode)
            -> void;

        /**
         * @brief 设置后续上游尝试的默认超时；须在同一串行域调用。
         * @param Timeout 默认超时时长。
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void;

        /**
         * @brief 读取服务器数量。
         * @return 当前配置的服务器数。
         */
        [[nodiscard]] auto ServerCount() const
            -> std::size_t;

        /**
         * @brief 读取连接池的空闲连接数。
         * @return TCP、DoT 和 DoH 池中的空闲连接总数。
         */
        [[nodiscard]] auto IdleConnCount() const
            -> std::size_t;

        /**
         * @brief 清理所有过期的空闲上游连接。
         * @return 已清理的连接数。
         */
        auto ClearIdleConns()
            -> std::size_t;

        /**
         * @brief 在返回 awaitable 前固定查询状态和自有域名，再开始异步解析。
         * @param Domain 待解析域名；本方法返回前复制，不借用至协程启动。
         * @param QueryType DNS 查询类型。
         * @return 等待查询结束后返回 DNS 响应；NXDOMAIN 是成功空结果，传输失败保留原始错误。
         * @note 创建 awaitable 时固定查询状态；单服务器和 Fallback 可由栈对象调用，多服务器并发策略
         *       要求对象原本由 shared_ptr 持有。取消时收束未选中的上游任务。
         */
        [[nodiscard]] auto Resolve(const std::string_view Domain, const QType QueryType)
            -> Net::awaitable<QueryResult>;

    private:
        /** @brief 保存上游服务器、查询和连接池的共享状态。 */
        std::shared_ptr<Detail::UpstreamState> State_;
    };
} // namespace Prism::Network::Dns
