/** @file State.cpp @brief 会话关闭审计的单次提交实现。 */
#include <Prism/Infra/Text/FixedText.hpp>
#include <Prism/Runtime/Session/Trace/State.hpp>

#include <chrono>
#include <cstdint>
#include <string_view>

namespace Prism::Runtime::SessionSupport
{
    auto LogState::LogClose() noexcept
        -> void
    {
        if (CloseLogged.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        const auto Elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - StartedAt)
                                 .count();
        const auto Status =
            Prism::Text::PascalCaseValue(Prism::Fault::Describe(FinalCode.load(std::memory_order_acquire)));
        const auto Context =
            Trace.With(Prism::Diagnose::Fields::Stage, std::string_view{"Close"})
                .With(Prism::Diagnose::Fields::Status, Status.View())
                .With(Prism::Diagnose::Fields::FaultCode, Status.View())
                .With(Prism::Diagnose::Fields::ElapsedMs, static_cast<std::uint64_t>(Elapsed));
        const auto Receipt =
            Prism::Diagnose::Audit(Context, "SessionClosed Status={} ElapsedMs={}", Status, Elapsed);
        if (!Receipt.Accepted())
        {
            AuditFailures.fetch_add(1U, std::memory_order_relaxed);
        }
    }
} // namespace Prism::Runtime::SessionSupport
