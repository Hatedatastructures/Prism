/** @file CloseFault.hpp @brief 进程关闭失败观察者接口。 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Foundation/Executor/CloseStore.hpp>

#include <memory>

namespace Prism::Application
{

    /** @brief 观察关闭资源的投递失败并安排应用停机。 */
    class CloseFault final : public Prism::Executor::ClosingFailureObserver
    {
    public:
        /**
         * @brief 关联运行时并创建控制 executor 的回收器。
         * @param State 用于创建回收器的运行时，不能为空；观察者仅保存其弱引用。
         */
        explicit CloseFault(const std::shared_ptr<App::AppState>& State);

        /**
         * @brief 标记排空失败并尝试向控制 executor 投递停机。
         * @note 回收器投递失败时此方法不会再次同步安排停机。
         */
        auto OnDispatchUnavailable() noexcept
            -> void override;

    private:
        /** @brief 被观察运行时的弱引用。 */
        std::weak_ptr<App::AppState> State_;
        /** @brief 向控制 executor 投递停机动作的回收器。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer_;
    };

    /**
     * @brief 登记进程关闭失败观察者；最终停机由原事务驱动。
     * @param State 保存观察者和关闭资源的运行时，不能为空。
     */
    auto ObserveClosingFailures(const std::shared_ptr<App::AppState>& State)
        -> void;

} // namespace Prism::Application
