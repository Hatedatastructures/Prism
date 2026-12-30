/**
 * @file State.cpp
 * @brief 会话关闭审计的单次提交实现。
 */
#include <Prism/Infra/Text/FixedText.hpp>
#include <Prism/Runtime/Session/Trace/State.hpp>

#include <chrono>
#include <cstdint>
#include <string_view>

namespace Prism::Runtime::SessionSupport
{
    namespace
    {
        /** @brief 无异常守卫，保证退出作用域时释放轻量锁。 */
        class SummaryLockGuard final
        {
        public:
            /**
             * @brief 获取目标自旋等待标志。
             * @param Flag 借用的原子标志引用。
             */
            explicit SummaryLockGuard(std::atomic_flag& Flag) noexcept
                : Flag_(Flag)
            {
                while (Flag_.test_and_set(std::memory_order_acquire))
                {
                    Flag_.wait(true, std::memory_order_relaxed);
                }
            }

            /** @brief 释放目标自旋等待标志并唤醒等待者。 */
            ~SummaryLockGuard() noexcept
            {
                Flag_.clear(std::memory_order_release);
                Flag_.notify_one();
            }

            SummaryLockGuard(const SummaryLockGuard&) = delete;
            auto operator=(const SummaryLockGuard&) -> SummaryLockGuard& = delete;

        private:
            std::atomic_flag& Flag_;
        };

        /**
         * @brief 按指定单位将字节数格式化为紧凑人类可读文本。
         * @param Bytes 字节总数。
         * @param Unit 单位基准字节数。
         * @param Suffix 单位后缀文本。
         * @return 无分配的紧凑流量文本。
         */
        [[nodiscard]] auto FormatScaledBytes(const std::uint64_t Bytes, const std::uint64_t Unit,
            const std::string_view Suffix) noexcept
            -> Prism::Text::FixedText<24U>
        {
            auto Whole = Bytes / Unit;
            const auto Remainder = Bytes % Unit;
            auto Fraction = (Remainder * 10ULL + (Unit / 2ULL)) / Unit;
            if (Fraction >= 10ULL)
            {
                Whole += 1ULL;
                Fraction = 0ULL;
            }
            Prism::Text::FixedText<24U> Result;
            Result.AppendNumber(Whole);
            if (Fraction != 0ULL)
            {
                Result.PushBack('.');
                Result.AppendNumber(Fraction);
            }
            Result.Append(Suffix);
            return Result;
        }

        /**
         * @brief 将字节数格式化为 B/KB/MB/GB 紧凑文本。
         * @param Bytes 字节总数。
         * @return 无分配的紧凑流量文本。
         */
        [[nodiscard]] auto FormatCompactBytes(const std::uint64_t Bytes) noexcept
            -> Prism::Text::FixedText<24U>
        {
            constexpr std::uint64_t Kilobyte = 1024ULL;
            constexpr std::uint64_t Megabyte = 1024ULL * 1024ULL;
            constexpr std::uint64_t Gigabyte = 1024ULL * 1024ULL * 1024ULL;
            if (Bytes < Kilobyte)
            {
                Prism::Text::FixedText<24U> Result;
                Result.AppendNumber(Bytes);
                Result.PushBack('B');
                return Result;
            }
            if (Bytes < Megabyte)
            {
                return FormatScaledBytes(Bytes, Kilobyte, "KB");
            }
            if (Bytes < Gigabyte)
            {
                return FormatScaledBytes(Bytes, Megabyte, "MB");
            }
            return FormatScaledBytes(Bytes, Gigabyte, "GB");
        }

        /**
         * @brief 返回非空视图或在为空时返回占位符。
         * @param Value 原始文本视图。
         * @return 非空文本或 "-"。
         */
        [[nodiscard]] auto FallbackDash(const std::string_view Value) noexcept
            -> std::string_view
        {
            if (Value.empty())
            {
                return "-";
            }
            return Value;
        }
    } // namespace

    auto LogState::SetSourceIp(const std::string_view Value) noexcept
        -> void
    {
        if (Value.empty())
        {
            return;
        }
        SummaryLockGuard Guard(SummaryLock_);
        Summary_.SourceIp = Prism::Text::FixedText<64U>(Value);
    }

    auto LogState::SetProtocolIfEmpty(const std::string_view Value) noexcept
        -> void
    {
        if (Value.empty())
        {
            return;
        }
        SummaryLockGuard Guard(SummaryLock_);
        if (Summary_.Protocol.Empty())
        {
            Summary_.Protocol = Prism::Text::FixedText<48U>(Value);
        }
    }

    auto LogState::UpdateSummary(const SessionSummaryUpdate& Update) noexcept
        -> void
    {
        SummaryLockGuard Guard(SummaryLock_);
        if (!Update.User.empty())
        {
            Summary_.User = Prism::Text::FixedText<64U>(Update.User);
        }
        if (!Update.Protocol.empty())
        {
            Summary_.Protocol = Prism::Text::FixedText<48U>(Update.Protocol);
        }
        if (!Update.SourceIp.empty())
        {
            Summary_.SourceIp = Prism::Text::FixedText<64U>(Update.SourceIp);
        }
        if (!Update.Target.empty())
        {
            Summary_.Target = Prism::Text::FixedText<280U>(Update.Target);
        }
    }

    auto LogState::SnapshotSummary() const noexcept
        -> SessionSummarySnapshot
    {
        SummaryLockGuard Guard(SummaryLock_);
        return Summary_;
    }

    auto LogState::LogClose() noexcept
        -> void
    {
        if (CloseLogged.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        const auto Code = FinalCode.load(std::memory_order_acquire);
        auto RequiredLevel = Prism::Diagnose::LogLevel::Access;
        if (Prism::Fault::Failed(Code))
        {
            RequiredLevel = Prism::Diagnose::LogLevel::Warn;
        }
        if (!Prism::Diagnose::Detail::IsEnabled(Trace, RequiredLevel))
        {
            return;
        }
        const auto Status = Prism::Text::PascalCaseValue(Prism::Fault::Describe(Code));
        const auto Summary = SnapshotSummary();
        const auto User = FallbackDash(Summary.User.View());
        const auto Protocol = FallbackDash(Summary.Protocol.View());
        const auto SourceIp = FallbackDash(Summary.SourceIp.View());
        const auto Target = FallbackDash(Summary.Target.View());
        const auto Upload = FormatCompactBytes(UploadBytes.load(std::memory_order_acquire));
        const auto Download = FormatCompactBytes(DownloadBytes.load(std::memory_order_acquire));
        bool CompactHuman = false;
        if (const auto& Epoch = Trace.RenderEpoch(); Epoch)
        {
            CompactHuman = Epoch->Value().Settings.Mode == Prism::Diagnose::RenderMode::CompactHuman;
        }
        auto Receipt = Prism::Diagnose::SubmitAck{Prism::Diagnose::SubmissionStatus::Filtered, 0U};
        if (CompactHuman)
        {
            Receipt = Prism::Diagnose::Audit(Trace, "{{{}}} [{}] ({{{}}} -> {{{}}}) ↑{} ↓{} [{}]", User,
                Protocol, SourceIp, Target, Upload, Download, Status);
        }
        else
        {
            const auto Elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - StartedAt)
                                     .count();
            const auto Context =
                Trace.With(Prism::Diagnose::Fields::Stage, std::string_view{"Close"})
                    .With(Prism::Diagnose::Fields::Status, Status.View())
                    .With(Prism::Diagnose::Fields::FaultCode, Status.View())
                    .With(Prism::Diagnose::Fields::ElapsedMs, static_cast<std::uint64_t>(Elapsed));
            Receipt = Prism::Diagnose::Audit(Context, "{{{}}} [{}] ({{{}}} -> {{{}}}) ↑{} ↓{} [{}]", User,
                Protocol, SourceIp, Target, Upload, Download, Status);
        }
        if (!Receipt.Accepted())
        {
            AuditFailures.fetch_add(1U, std::memory_order_relaxed);
        }
    }
} // namespace Prism::Runtime::SessionSupport
