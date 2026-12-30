/**
 * @file PublishReceipt.hpp
 * @brief 操作终态已提交后的独立通知回执。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

namespace Prism::Operations
{
    /**
     * @brief 表示 Router 已存储操作终态的回执。
     * @details 等待者通知失败不撤销已提交终态。
     * @note 通知失败后仍可发布终态事件，不应重新执行业务或重复提交。
     */
    struct OperationPublicationReceipt final
    {
        /** @brief 唤醒其他操作等待者时的失败；未失败时为成功值。 */
        Prism::Fault::Failure WaiterSignalFailure{};
    };
} // namespace Prism::Operations
