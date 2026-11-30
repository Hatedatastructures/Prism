/** @file ThreadAffinity.hpp @brief 为专用 worker driver 选择稳定的逻辑处理器。 */
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__linux__)
#include <sched.h>
#endif

namespace Prism::Application::Detail
{
    namespace
    {
#if defined(_WIN32) || defined(__linux__)
        [[nodiscard]] constexpr auto SelectProcessor(const std::uint64_t Allowed,
            const std::size_t Ordinal) noexcept -> std::optional<unsigned>
        {
            if (Allowed == 0U)
                return std::nullopt;
            std::size_t Count = 0;
            for (std::uint64_t Bit = 1U; Bit != 0U; Bit <<= 1U)
            {
                if ((Allowed & Bit) != 0U)
                    ++Count;
            }
            if (Count == 0U)
                return std::nullopt;
            auto Target = Ordinal % Count;
            for (unsigned Processor = 0; Processor < 64U; ++Processor)
            {
                if ((Allowed & (std::uint64_t{1} << Processor)) == 0U)
                    continue;
                if (Target == 0U)
                    return Processor;
                --Target;
            }
            return std::nullopt;
        }
#endif

#ifdef _WIN32
        [[nodiscard]] inline auto SelectProcessorCoreMask(
            const std::uint64_t Allowed, const std::size_t Ordinal) noexcept -> std::optional<std::uint64_t>
        {
            try
            {
                DWORD Length = 0;
                if (!::GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &Length) &&
                    ::GetLastError() != ERROR_INSUFFICIENT_BUFFER)
                    return SelectProcessor(Allowed, Ordinal);

                std::vector<std::byte> Storage(Length);
                if (Storage.empty() ||
                    !::GetLogicalProcessorInformationEx(RelationProcessorCore, reinterpret_cast<
                            PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(Storage.data()),
                        &Length))
                    return SelectProcessor(Allowed, Ordinal);

                std::vector<std::pair<BYTE, std::uint64_t>> Candidates;
                const auto* Current =
                    reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(Storage.data());
                const auto* End = reinterpret_cast<const std::byte*>(Storage.data()) + Length;
                while (reinterpret_cast<const std::byte*>(Current) < End)
                {
                    if (Current->Relationship == RelationProcessorCore)
                    {
                        for (WORD Group = 0; Group < Current->Processor.GroupCount; ++Group)
                        {
                            const auto CoreMask = Allowed &
                                static_cast<std::uint64_t>(Current->Processor.GroupMask[Group].Mask);
                            if (CoreMask != 0U)
                                Candidates.emplace_back(Current->Processor.EfficiencyClass, CoreMask);
                        }
                    }
                    if (Current->Size == 0U)
                        break;
                    Current = reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(
                        reinterpret_cast<const std::byte*>(Current) + Current->Size);
                }
                if (Candidates.empty())
                {
                    const auto Processor = SelectProcessor(Allowed, Ordinal);
                    return Processor ? std::optional<std::uint64_t>{std::uint64_t{1} << *Processor}
                                     : std::nullopt;
                }

                std::stable_sort(Candidates.begin(), Candidates.end(),
                    [](const auto& Left, const auto& Right)
                    {
                        return Left.first > Right.first;
                    });
                return Candidates[Ordinal % Candidates.size()].second;
            }
            catch (...)
            {
                return SelectProcessor(Allowed, Ordinal);
            }
        }
#endif

        [[nodiscard]] inline auto PinCurrentThread(
            const std::size_t WorkerIndex, const std::size_t WorkerCount) noexcept -> bool
        {
#ifdef _WIN32
            DWORD_PTR ProcessMask = 0;
            DWORD_PTR SystemMask = 0;
            if (WorkerCount == 0U ||
                !::GetProcessAffinityMask(::GetCurrentProcess(), &ProcessMask, &SystemMask))
                return false;
            const auto ProcessorMask = SelectProcessorCoreMask(
                static_cast<std::uint64_t>(ProcessMask), WorkerIndex);
            if (!ProcessorMask)
                return false;
            return ::SetThreadAffinityMask(
                       ::GetCurrentThread(), static_cast<DWORD_PTR>(*ProcessorMask)) != 0;
#elif defined(__linux__)
            cpu_set_t Allowed;
            CPU_ZERO(&Allowed);
            if (WorkerCount == 0U || ::sched_getaffinity(0, sizeof(Allowed), &Allowed) != 0)
                return false;
            std::uint64_t Mask = 0;
            for (unsigned Processor = 0; Processor < 64U; ++Processor)
            {
                if (CPU_ISSET(Processor, &Allowed))
                    Mask |= std::uint64_t{1} << Processor;
            }
            const auto Processor = SelectProcessor(Mask, WorkerIndex);
            if (!Processor)
                return false;
            cpu_set_t Selected;
            CPU_ZERO(&Selected);
            CPU_SET(*Processor, &Selected);
            return ::sched_setaffinity(0, sizeof(Selected), &Selected) == 0;
#else
            (void)WorkerIndex;
            (void)WorkerCount;
            return false;
#endif
        }
    } // namespace
} // namespace Prism::Application::Detail
