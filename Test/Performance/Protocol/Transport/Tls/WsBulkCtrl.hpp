/** @file WsBulkCtrl.hpp @brief WebSocket bulk 基准的受控输入。 */
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdlib>

namespace Prism::Tests::WsBulkPerfControl
{
    /**
     * @brief 从环境变量读取受白名单约束的帧大小。
     * @return 命中白名单的字节数；缺失或不匹配时返回 64 KiB。
     */
    inline auto ReadFrameBytes()
        -> std::size_t
    {
        const auto* Value = std::getenv("PRISM_WS_PERF_FRAME_BYTES");
        if (!Value || !*Value)
            return 64U * 1024U;
        char* End = nullptr;
        const auto Parsed = std::strtoull(Value, &End, 10);
        if (!End || *End != '\0')
            return 64U * 1024U;
        constexpr std::array<std::size_t, 5> Allowed{64U, 1024U, 4096U, 16384U, 65536U};
        if (std::find(Allowed.begin(), Allowed.end(), Parsed) == Allowed.end())
        {
            return 64U * 1024U;
        }
        return static_cast<std::size_t>(Parsed);
    }

    /**
     * @brief 从环境变量读取并限制 MiB 计数。
     * @param Name 环境变量名。
     * @param Default 变量缺失、解析失败或结果为零时使用的值。
     * @param Maximum 非零解析结果的上限。
     * @return 默认值或不超过 Maximum 的解析结果，单位为 MiB。
     */
    inline auto ReadMebibytes(const char* Name, const std::size_t Default, const std::size_t Maximum)
        -> std::size_t
    {
        const auto* Value = std::getenv(Name);
        if (!Value || !*Value)
            return Default;
        char* End = nullptr;
        const auto Parsed = std::strtoull(Value, &End, 10);
        if (!End || *End != '\0' || Parsed == 0U)
            return Default;
        return static_cast<std::size_t>((std::min)(Parsed, Maximum));
    }

    inline const std::size_t FrameBytes = ReadFrameBytes();
    inline const std::size_t WarmupBytes =
        ReadMebibytes("PRISM_WS_PERF_WARMUP_MIB", 128U, 1024U) * 1024U * 1024U;
    inline const std::size_t MeasuredBytes =
        ReadMebibytes("PRISM_WS_PERF_MEASURED_MIB", 2048U, 4096U) * 1024U * 1024U;
} // namespace Prism::Tests::WsBulkPerfControl
