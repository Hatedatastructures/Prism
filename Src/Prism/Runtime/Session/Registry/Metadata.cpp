/** @file Metadata.cpp @brief 查询真实会话 TaskReg 活动量。 */
#include <Prism/Runtime/Session/SessReg.hpp>

#include <cstdint>
#include <optional>

namespace Prism::Runtime
{
    auto SessReg::ActiveTasks(const Prism::SessionId Id) const noexcept
        -> std::optional<std::uint64_t>
    {
        if (!State_ || !Id)
        {
            return std::nullopt;
        }
        const auto Current = State_->Records.load(std::memory_order_acquire);
        const auto It = Current->Find(Id.Value());
        if (It == Current->end() || !Storage::IsPublished(It->second.Entry))
        {
            return std::nullopt;
        }
        const auto Control = Storage::GetActiveControl(It->second.Entry);
        if (!Control)
        {
            return std::nullopt;
        }
        const auto Active = Control->Metrics().Active;
        if (!Storage::IsPublished(It->second.Entry))
        {
            return std::nullopt;
        }
        return static_cast<std::uint64_t>(Active);
    }
}
