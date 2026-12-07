/**
 * @file State.hpp
 * @brief 会话关闭审计的共享状态。
 */

#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Telemetry/Diagnostic/Format/FieldKey.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>

namespace Prism::Runtime::SessionSupport
{

    /** @brief 持有会话日志上下文和关闭审计所需的终态。 */
    struct LogState final
    {
        /** @brief 关联会话的日志上下文。 */
        Prism::Diagnose::LogContext Trace{Prism::Diagnose::LogContext::Empty()};
        /** @brief 是否已取得关闭审计的提交权。 */
        std::atomic<bool> CloseLogged{false};
        /** @brief 异步后端未接收的审计提交次数。 */
        std::atomic<std::uint64_t> AuditFailures{0U};
        /** @brief 计算会话耗时时使用的起点。 */
        std::chrono::steady_clock::time_point StartedAt{std::chrono::steady_clock::now()};
        /** @brief 会话编排发布的最终故障码。 */
        std::atomic<Prism::Fault::Code> FinalCode{Prism::Fault::Code::Success};

        /** @brief 至多提交一次关闭审计，记录最终状态和耗时。 */
        auto LogClose() noexcept
            -> void;
    };

} // namespace Prism::Runtime::SessionSupport
