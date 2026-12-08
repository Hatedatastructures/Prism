/**
 * @file RequestMetadata.hpp
 * @brief 接入与根运行共用的请求观察快照。
 */
#pragma once

#include <Prism/Infra/Lifecycle/Task/State.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>

#include <string>

namespace Prism::Contract
{
    /**
     * @brief 按值保存请求身份、来源和跟踪状态。
     * @note 不保存认证事实或运行时引用。
     */
    struct RequestMetadata final
    {
        /** @brief 请求对应的任务身份。 */
        Prism::Lifecycle::TaskIdentity TaskIdentity{};
        /** @brief 请求来源的 IP 地址文本。 */
        std::string SourceIp;
        /**
         * @brief 请求的诊断跟踪状态。
         * @note 临时文本字段的借用期限不会因复制本值而延长。
         */
        Prism::Diagnose::LogContext Trace{Prism::Diagnose::LogContext::Empty()};
    };
} // namespace Prism::Contract
