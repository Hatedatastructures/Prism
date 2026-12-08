/** @file Metadata.cpp @brief 查询真实会话 TaskRegistry 活动量。 */
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <cstdint>
#include <optional>

namespace Prism::Runtime
{
    auto SessionRegistry::ActiveTasks(const Prism::SessionId Id) const noexcept
        -> std::optional<std::uint64_t>
    {
        if (!State_ || !Id)
        {
            return std::nullopt;
        }
        const auto Found = State_->Records.FindCopy(Id.Value());
        if (!Found || !Storage::IsPublished(Found->Entry))
        {
            return std::nullopt;
        }
        const auto Control = Storage::GetActiveControl(Found->Entry);
        if (!Control)
        {
            return std::nullopt;
        }
        const auto Active = Control->Metrics().Active;
        if (!Storage::IsPublished(Found->Entry))
        {
            return std::nullopt;
        }
        return static_cast<std::uint64_t>(Active);
    }
} // namespace Prism::Runtime
