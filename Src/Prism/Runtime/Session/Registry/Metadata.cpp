/**
 * @file Metadata.cpp
 * @brief 查询真实会话 TaskRegistry 活动量。
 */
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <cstdint>
#include <optional>

namespace Prism::Runtime
{
    auto SessionRegistry::ReadActivity(const Prism::SessionId Id) const noexcept
        -> std::optional<Activity>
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
        const auto Snapshot = Control->Metrics();
        const Activity Result{Snapshot.Active + static_cast<std::uint64_t>(Snapshot.RootActive),
            Snapshot.StreamsAvailable};
        if (!Storage::IsPublished(Found->Entry))
        {
            return std::nullopt;
        }
        return Result;
    }

    namespace
    {
        auto CountSession(const SessionInfo& Info, const std::span<std::uint64_t> Ingress,
            const std::span<std::uint64_t> Protocol)
            -> void
        {
            const auto Slot = Info.IngressSlot;
            const bool Known = Slot != 0U && Slot <= Ingress.size();
            if (Known)
            {
                ++Ingress[Slot - 1U];
            }
            if (Info.Protocol < Protocol.size())
            {
                ++Protocol[Info.Protocol];
            }
        }
    } // namespace

    auto SessionRegistry::CountActive(std::span<std::uint64_t> Ingress,
        std::span<std::uint64_t> Protocol) const
        -> void
    {
        State_->Records.ForEach(
            [Ingress, Protocol](std::uint64_t, const Record& Value)
            {
                if (Storage::IsPublished(Value.Entry))
                {
                    CountSession(Value.Info, Ingress, Protocol);
                }
            });
    }
} // namespace Prism::Runtime
