/** @file Bridge.hpp
 * @brief facade 请求到唯一有界快照队列的窄边界。
 */
#pragma once
#include <Prism/Telemetry/Diagnostic/Backend/AsyncQueue.hpp>

#include <utility>

namespace Prism::Diagnose::Detail
{
    /** @brief 将调用方日志请求接入异步诊断后端。 */
    class BackBridge final
    {
    public:
        /**
         * @brief 过滤后同步捕获输入，不在提交线程格式化或执行 sink fallback。
         * @param Request 调用期间借用的请求。
         * @param State 借用的后端状态；为空时返回 Stopped。
         * @return 提交、过滤或停止等状态；槽缓存不足时可能分配。
         * @note State 或 Request.Context 为空返回 Stopped，级别非法返回 Failed。
         */
        [[nodiscard]] static auto Submit(const SubmitRequest& Request, BackState* State) noexcept
            -> SubmitAck;
    };
} // namespace Prism::Diagnose::Detail
