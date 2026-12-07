/** @file TaskAccess.hpp @brief 生命周期用例对任务私有状态的精确观察入口。 */
#pragma once

#include <Prism/Infra/Lifecycle/Task/State.hpp>

namespace Prism::Lifecycle
{
    /** @brief 仅供同模块测试读取 TaskHandle 的内部 state owner。 */
    class TaskAccess final
    {
    public:
        /**
         * @brief 借用任务句柄保存的状态共享指针。
         * @param Handle 待观察的任务句柄。
         * @return 句柄内共享指针的只读引用；句柄销毁后失效。
         */
        [[nodiscard]] static auto State(const TaskHandle& Handle) noexcept
            -> const std::shared_ptr<TaskState>&
        {
            return Handle.State_;
        }
    };
} // namespace Prism::Lifecycle
