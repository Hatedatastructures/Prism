/**
 * @file Delivery.hpp
 * @brief 单次前序命令水位确认，不等待共享 executor 静默。
 */
#pragma once
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>

namespace Prism::Runtime
{
    namespace Net = boost::asio;

    /**
     * @brief 等待原执行器上一次 fence 之前的命令交付。
     * @details 同一 control 的等待须串行进行。
     * @note 此 fence 只覆盖本次投递前的命令；派生关闭动作由 SessionControl 逐层确认。
     */
    class Delivery final
    {
        /** @brief 同步保护通知执行上下文的活动状态。 */
        struct ContextGate;
        /** @brief 在执行上下文关闭时封止通知入口。 */
        class ContextLifetime;
        /** @brief 共享回收器与串行等待状态。 */
        struct State;
        /** @brief 保存 fence 交付通知及上下文活动门。 */
        struct Waiter;
        /** @brief 交付原执行域屏障并处理投递丢失。 */
        struct Fence;
        /** @brief 在等待退栈时释放等待标记。 */
        struct WaitReservation;

    public:
        /**
         * @brief 接管执行原执行器 fence 的回收器句柄。
         * @param Value 用于投递 fence 的回收器；等待时必须有效。
         */
        explicit Delivery(std::shared_ptr<Prism::Executor::ExecutorReaper> Value);

        /**
         * @brief 在调用方执行器上等待原执行器的 fence。
         * @return 成功返回空结果；并发等待为 WouldBlock，投递或交付失败为
         *         Blocked，通知失败返回对应原生错误。
         * @note 等待期间禁用取消；协程共享持有状态，调用方须保活等待执行上下文。
         *       分配或执行上下文服务获取异常可能传播。
         */
        [[nodiscard]] auto Await()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return AwaitState(State_);
        }

    private:
        /**
         * @brief 保活状态并等待本次 fence 交付。
         * @param Value 包含回收器和等待标记的共享状态。
         * @return 成功返回空结果；并发等待为 WouldBlock，投递或交付失败为
         *         Blocked，通知失败返回对应原生错误。
         * @note 等待期间禁用取消；分配或执行上下文服务获取异常可能传播。
         */
        [[nodiscard]] static auto AwaitState(std::shared_ptr<State> Value)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /** @brief 回收器与串行等待状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Runtime
