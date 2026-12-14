/** @file EntityId.cpp
 * @brief 进程内 SessionId 单调分配实现。
 */
#include <Prism/Infra/Support/EntityId.hpp>

#include <atomic>
#include <cstdint>
#include <limits>

namespace Prism::Foundation::Identifier
{
    auto ReserveSessionId() noexcept
        -> Prism::SessionId
    {
        constexpr std::uint64_t BlockStride{4096U};
        static std::atomic<std::uint64_t> Next{1U};
        thread_local std::uint64_t LocalCurrent{0U};
        thread_local std::uint64_t LocalLimit{0U};
        if (LocalCurrent < LocalLimit)
        {
            return Prism::SessionId{LocalCurrent++};
        }
        auto Candidate = Next.load(std::memory_order_relaxed);
        while (Candidate != 0U)
        {
            const auto Remaining = std::numeric_limits<std::uint64_t>::max() - Candidate;
            auto Batch = BlockStride;
            auto Following = std::uint64_t{0U};
            if (Remaining >= BlockStride)
            {
                Following = Candidate + BlockStride;
            }
            else
            {
                Batch = Remaining + 1U;
                Following = 0U;
            }
            if (Next.compare_exchange_weak(Candidate, Following, std::memory_order_relaxed,
                    std::memory_order_relaxed))
            {
                LocalCurrent = Candidate + 1U;
                LocalLimit = Candidate + Batch;
                return Prism::SessionId{Candidate};
            }
        }
        return {};
    }
} // namespace Prism::Foundation::Identifier
