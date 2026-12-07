/**
 * @file RouteState.hpp
 * @brief Operations Router 的私有状态与终态发布 seam。
 */
#pragma once

#include <Prism/Application/Admin/Http/Router.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>

#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <utility>

namespace Prism::Operations::Detail
{
    /** @brief Router 独占 strand 上的命令状态与等待者通知 owner。 */
    struct RouteState final
    {
        /**
         * @brief 构造路由执行域、操作状态及处理回调。
         * @param Executor 创建独占 strand 的执行器。
         * @param OptionsValue 按值接收的路由配置；操作容量为零时调整为一。
         * @param Handlers 按值接收的查询与命令处理回调。
         */
        RouteState(boost::asio::any_io_executor Executor, RouterOptions OptionsValue, RouterHandlers Handlers)
            : Strand_(boost::asio::make_strand(std::move(Executor))), OperationChangeTimer_(Strand_),
              Configuration_(std::move(OptionsValue)), QueryHandler_(std::move(Handlers.Query)),
              CommandHandler_(std::move(Handlers.Command))
        {
            if (Configuration_.MaxOperations == 0)
            {
                Configuration_.MaxOperations = 1;
            }
        }

        /** @brief 串行访问路由状态的执行域。 */
        boost::asio::strand<boost::asio::any_io_executor> Strand_;
        /** @brief 等待操作变化或截止时间的定时器。 */
        boost::asio::steady_timer OperationChangeTimer_;
        /** @brief 操作容量等路由配置。 */
        RouterOptions Configuration_;
        /** @brief 查询请求处理回调。 */
        std::function<boost::asio::awaitable<QueryRes>(Query)> QueryHandler_;
        /** @brief 命令请求和终态发布能力的处理回调。 */
        std::function<boost::asio::awaitable<CommandResult>(Command, OperationCompletion)> CommandHandler_;
        /** @brief 按操作标识保存的已受理及终态结果。 */
        std::map<std::uint64_t, CommandResult> Operations_;
        /** @brief 下一个操作标识；零表示标识已耗尽。 */
        std::uint64_t NextOperation_{1};
        /** @brief 是否已有等待先前操作终态的等待者。 */
        bool OperationWaiterActive_{false};
        /** @brief 通知等待者失败时保存的错误。 */
        std::optional<Prism::Fault::Failure> OperationSignalFailure_;
    };

    /**
     * @brief 在路由 strand 上发布已受理操作的终态。
     * @param StateValue 借用至调用返回的路由状态。
     * @param Operation 要完成的操作标识。
     * @param Result 按值接收的终态结果；发布前沿用原关联标识并脱敏。
     * @return 成功返回发布回执；标识或终态无效时返回 InvalidArgument。
     * @note 即使等待者通知失败，终态仍已发布，通知错误记录在回执中。
     */
    [[nodiscard]] auto CompleteOperation(RouteState& StateValue, OperationId Operation, CommandResult Result)
        -> std::expected<OperationPublicationReceipt, Prism::Fault::Failure>;
} // namespace Prism::Operations::Detail
