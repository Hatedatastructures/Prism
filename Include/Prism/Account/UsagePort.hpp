/** @file UsagePort.hpp
 * @brief Account 持久账本的唯一异步端口，不包含 SQL、路径或数据库线程。
 */
#pragma once
#include <Prism/Account/UsageModel.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <boost/asio/awaitable.hpp>
#include <expected>

namespace Prism::Account
{
    /**
     * @brief 异步访问账户持久账本，按值接管请求并在调用方执行器交付结果。
     * @details 已提交事务不因调用方取消回滚。
     * @note 已受理的存储工作不会因调用方取消而停止。
     * @note 调用者须保持端口及相关执行上下文存活并驱动至操作完成。
     */
    class UsagePort
    {
    public:
        /** @brief 销毁持久账本端口接口。 */
        virtual ~UsagePort() = default;

        /**
         * @brief 解析并保存账户的当前结算周期。
         * @param Request 按值接管的账户键、期望周期与当前时间。
         * @return 等待保存后返回当前周期；校验或存储失败时返回错误。
         */
        [[nodiscard]] virtual auto ResolveCycle(UsageCycleRequest Request)
            -> boost::asio::awaitable<std::expected<UsageCycle, Fault::Failure>> = 0;

        /**
         * @brief 读取指定账户和周期的账本快照。
         * @param Request 按值接管的账户键、周期及本次有效上限。
         * @return 等待读取后返回快照，失败时返回错误。
         * @details 不创建额度或重置账本。
         */
        [[nodiscard]] virtual auto Read(UsageReadRequest Request)
            -> boost::asio::awaitable<std::expected<UsageSnapshot, Fault::Failure>> = 0;

        /**
         * @brief 预约一段持久流量额度。
         * @param Request 按值接管的预约请求；重试时须保留请求键和参数。
         * @return 等待后返回已提交或重复请求对应的预约，实际授予量可能小于请求量；失败时返回错误。
         * @note 无可授予额度时可返回 Blocked；请求键对应的参数或状态冲突时返回 ReplayDetected。
         */
        [[nodiscard]] virtual auto Reserve(UsageReservationRequest Request)
            -> boost::asio::awaitable<std::expected<UsageReservation, Fault::Failure>> = 0;

        /**
         * @brief 结算一次预约的累计消费量。
         * @param Request 按值接管的预约标识、累计消费量和最终结算标记。
         * @return 等待结算后返回账本快照，失败时返回错误。
         * @note 最终结算归还未消费额度；相同的最终结果可重复提交。
         */
        [[nodiscard]] virtual auto Settle(UsageSettlementRequest Request)
            -> boost::asio::awaitable<std::expected<UsageSnapshot, Fault::Failure>> = 0;

        /**
         * @brief 按修订号和幂等键调整账户额度。
         * @param Request 按值接管的目标、调整量、修订号、请求键和原因。
         * @return 等待调整后返回账本快照，失败时返回错误。
         * @note 重复请求键必须对应相同参数；修订号或请求参数冲突返回 ReplayDetected。
         */
        [[nodiscard]] virtual auto Adjust(UsageAdjustmentRequest Request)
            -> boost::asio::awaitable<std::expected<UsageSnapshot, Fault::Failure>> = 0;
    };
} // namespace Prism::Account
