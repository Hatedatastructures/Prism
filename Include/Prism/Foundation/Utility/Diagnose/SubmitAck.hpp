/**
 * @file SubmitAck.hpp
 * @brief Diagnose 自有提交结果。
 */
#pragma once

#include <cstdint>
#include <Prism/Foundation/Fault/Failure.hpp>

namespace Prism::Diagnose
{

    /**
     * @brief 表示日志提交或 backend 生命周期操作的结果。
     */
    enum class SubmissionStatus : std::uint8_t
    {
        /** @brief 记录已入异步队列，不代表 sink 已写入或 flush。 */
        Accepted,
        /** @brief 普通记录因级别阈值未提交。 */
        Filtered,
        /** @brief 记录因入队竞争或队列满而未能入队。 */
        Dropped,
        /** @brief backend 未安装或已停止接收新提交。 */
        Stopped,
        /** @brief 提交、后台写入或 flush 失败，Failure 保留原因。 */
        Failed,
        /** @brief 控制线程 drain 屏障未在截止时间前完成。 */
        TimedOut,
        /** @brief 屏障前的队列记录已处理且 sink flush 成功；不承诺 fsync。 */
        Flushed,
        /** @brief 后台 owner 已排空、flush、join 并关闭 sink；不承诺 fsync。 */
        Closed,
    };

    /**
     * @brief 区分普通观测记录和终态审计记录。
     */
    enum class SubmissionKind : std::uint8_t
    {
        /** @brief 遵守级别阈值和普通队列丢弃策略的记录。 */
        Ordinary,
        /** @brief 绕过普通级别阈值；队列满时仍可能丢弃，不保证持久化。 */
        Audit,
    };

    /**
     * @brief 不暴露 backend 类型的提交或生命周期值回执。
     * @details 普通提交无逐条取消句柄。
     */
    struct SubmitAck final
    {
        /** @brief 记录接受、屏障 flush 或最终关闭的阶段结果。 */
        SubmissionStatus Status{SubmissionStatus::Accepted};
        /** @brief Accepted 为入队序号；首次成功 Flushed/Closed 为写入末序号，其它情况为 0。 */
        std::uint64_t Sequence{
            0U};
        /** @brief 观察失败的稳定原因，与业务结果分离。 */
        Prism::Fault::Failure Failure{};

        /**
         * @brief 判断本次操作是否已被异步 backend 接收。
         * @return 状态为 Accepted 时返回 true，否则返回 false；审计记录也可被接收。
         * @note Flushed/Closed 是生命周期回执，不会被解释为普通记录再次 Accepted。
         */
        [[nodiscard]] auto Accepted() const noexcept
            -> bool
        {
            return Status == SubmissionStatus::Accepted;
        }
    };

} // namespace Prism::Diagnose
