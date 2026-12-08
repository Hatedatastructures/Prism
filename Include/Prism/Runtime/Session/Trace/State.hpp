/**
 * @file State.hpp
 * @brief 会话关闭审计的共享状态。
 */

#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Text/FixedText.hpp>
#include <Prism/Telemetry/Diagnostic/Format/FieldKey.hpp>
#include <Prism/Telemetry/Diagnostic/LogContext.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string_view>

namespace Prism::Runtime::SessionSupport
{

    /** @brief 关闭审计使用的连接元信息快照。 */
    struct SessionSummarySnapshot final
    {
        /** @brief 展示用账户名称。 */
        Prism::Text::FixedText<64U> User{};
        /** @brief 协议与载体组合标签。 */
        Prism::Text::FixedText<48U> Protocol{};
        /** @brief 客户端来源地址。 */
        Prism::Text::FixedText<64U> SourceIp{};
        /** @brief 目标主机端口或会话类别。 */
        Prism::Text::FixedText<280U> Target{};
    };

    /** @brief 借用的连接展示元信息增量更新，空字段保持原值。 */
    struct SessionSummaryUpdate final
    {
        /** @brief 账户展示名。 */
        std::string_view User{};
        /** @brief 协议与载体标签。 */
        std::string_view Protocol{};
        /** @brief 客户端来源地址。 */
        std::string_view SourceIp{};
        /** @brief 目标地址或会话类别。 */
        std::string_view Target{};
    };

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
        /** @brief 本次会话记录的上行转发字节数。 */
        std::atomic<std::uint64_t> UploadBytes{0U};
        /** @brief 本次会话记录的下行转发字节数。 */
        std::atomic<std::uint64_t> DownloadBytes{0U};

        /**
         * @brief 记录客户端来源地址。
         * @param Value 调用期间借用的来源地址文本。
         */
        auto SetSourceIp(std::string_view Value) noexcept
            -> void;

        /**
         * @brief 在尚未设置协议标签时补记协议名称。
         * @param Value 调用期间借用的协议标签文本。
         */
        auto SetProtocolIfEmpty(std::string_view Value) noexcept
            -> void;

        /**
         * @brief 更新连接展示元信息。
         * @param Update 借用的增量更新，空字段不覆盖已有值。
         */
        auto UpdateSummary(const SessionSummaryUpdate& Update) noexcept
            -> void;

        /**
         * @brief 读取当前连接展示元信息快照。
         * @return 线程安全复制得到的元信息副本。
         */
        [[nodiscard]] auto SnapshotSummary() const noexcept
            -> SessionSummarySnapshot;

        /** @brief 至多提交一次关闭审计，记录用户、协议、路由、流量与终态。 */
        auto LogClose() noexcept
            -> void;

    private:
        /** @brief 保护连接元信息读写的轻量自旋等待标志。 */
        mutable std::atomic_flag SummaryLock_{};
        /** @brief 连接展示元信息。 */
        SessionSummarySnapshot Summary_{};
    };

} // namespace Prism::Runtime::SessionSupport
