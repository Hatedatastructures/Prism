/** @file TlsData.hpp @brief TLS 写取消场景的载荷及规模参数。 */
#pragma once

#include <array>
#include <chrono>
#include <cstddef>

namespace
{
    /** @brief 测试载荷的字节数。 */
    constexpr std::size_t PayloadBytes = 64U * 1024U;

    /** @brief 测试门控允许的密文字节数，实际明文前缀由对端解密核验。 */
    constexpr std::size_t GateCiphertextBytes = 16U * 1024U + 22U;

    /** @brief 首个 TLS 记录预期包含的明文字节数。 */
    constexpr std::size_t FirstRecordPlaintextBytes = 16U * 1024U;

    /** @brief 完整写入模式下预期的首批密文请求字节数。 */
    constexpr std::size_t FullInitialOutputBytes = 17U * 1024U;

    /** @brief 单个场景允许的等待时间。 */
    constexpr auto ScenarioDeadline = std::chrono::seconds(15);

    /**
     * @brief 生成可重复的 TLS 写入测试载荷。
     * @return 按固定公式填充的拥有型字节数组。
     */
    [[nodiscard]] auto MakePayload()
        -> std::array<std::byte, PayloadBytes>
    {
        std::array<std::byte, PayloadBytes> Value{};
        for (std::size_t Index = 0; Index < Value.size(); ++Index)
            Value[Index] = static_cast<std::byte>((Index * 131U + Index / 257U + 37U) & 0xffU);
        return Value;
    }
} // namespace
