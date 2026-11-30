/**
 * @file RealRootTopologySelection.hpp
 * @brief 解析真实 Mux 拓扑性能用例的轮次与 lane 诊断选择。
 */

#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdlib>

namespace Prism::Testing::MuxRealRoot
{
    [[nodiscard]] inline auto TopologyRoundCount() -> std::size_t
    {
        const auto* Value = std::getenv("PRISM_MUX_EGRESS_TOPOLOGY_ROUNDS");
        if (Value == nullptr || *Value == '\0')
        {
            return 1U;
        }
        errno = 0;
        char* End = nullptr;
        const auto Parsed = std::strtoull(Value, &End, 10);
        if (errno != 0 || End == Value || *End != '\0' || Parsed == 0U || Parsed > 8U)
        {
            return 0U;
        }
        return static_cast<std::size_t>(Parsed);
    }

    [[nodiscard]] inline auto TopologyDiagnosticLaneCount() -> std::size_t
    {
        const auto* Value = std::getenv("PRISM_MUX_EGRESS_TOPOLOGY_SINGLE_LANES");
        if (Value == nullptr || *Value == '\0')
        {
            return 1U;
        }
        char* End = nullptr;
        const auto Parsed = std::strtoull(Value, &End, 10);
        return End != Value && *End == '\0' && (Parsed == 1U || Parsed == 2U || Parsed == 4U)
            ? static_cast<std::size_t>(Parsed)
            : 0U;
    }
} // namespace Prism::Testing::MuxRealRoot
