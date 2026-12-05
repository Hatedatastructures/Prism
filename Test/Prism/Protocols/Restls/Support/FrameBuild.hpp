/**
 * @file FrameBuild.hpp
 * @brief ReSTLS 复用缓冲构造器的测试侧参考实现。
 */

#pragma once

#include <Prism/Protocols/Restls/Detail/Codec.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace Prism::Restls::Detail::TestSupport
{

    /**
     * @brief 按生产记录布局将完整 wire 构造到调用方复用缓冲。
     * @param Input 记录构造参数。
     * @param[out] Wire 可复用输出缓冲；失败时为空。
     * @return 成功返回 None，长度无效时返回 BadLength。
     * @details 测试时与 BuildFrame 对照。
     */
    [[nodiscard]] inline auto BuildFrameInto(const FrameOptions& Input, std::vector<std::uint8_t>& Wire)
        -> Error
    {
        Wire.clear();
        if (Input.Data.size() > MaxDataLength ||
            Input.PaddingLength > MaxRecordPayload - AuthHdrlen - Input.Data.size())
        {
            return Error::BadLength;
        }

        const auto PayloadLength = AuthHdrlen + Input.Data.size() + Input.PaddingLength;
        if (PayloadLength > 0xffffU)
        {
            return Error::BadLength;
        }

        Wire.resize(TlsHdrlen + PayloadLength);
        Wire[0] = TlsApplicationData;
        Wire[1] = 0x03;
        Wire[2] = 0x03;
        Wire[3] = static_cast<std::uint8_t>(PayloadLength >> 8U);
        Wire[4] = static_cast<std::uint8_t>(PayloadLength);

        auto* Payload = Wire.data() + TlsHdrlen;
        Payload[AppdataMaclen] = static_cast<std::uint8_t>(Input.Data.size() >> 8U);
        Payload[AppdataMaclen + 1] = static_cast<std::uint8_t>(Input.Data.size());
        Payload[AppdataMaclen + 2] = Input.Command;
        Payload[AppdataMaclen + 3] = Input.CommandArgument;
        std::copy(Input.Data.begin(), Input.Data.end(), Payload + AuthHdrlen);
        std::fill(Payload + AuthHdrlen + Input.Data.size(), Payload + PayloadLength, 0);

        const auto SampleLength = std::min<std::size_t>(32, PayloadLength - AuthHdrlen);
        const auto Mask = ComputeMask(
            MaskInput{.Secret = Input.Secret,
                      .ServerRandom = Input.ServerRandom,
                      .direction = Input.Direction,
                      .counter = Input.Counter,
                      .PlaintextSample = std::span<const std::uint8_t>(Payload + AuthHdrlen, SampleLength)});
        for (std::size_t Index = 0; Index < 4; ++Index)
        {
            Payload[AppdataMaclen + Index] ^= Mask[Index];
        }

        const auto AuthMac =
            ComputeAuthMac(AuthMacInput{.Secret = Input.Secret,
                                        .ServerRandom = Input.ServerRandom,
                                        .direction = Input.Direction,
                                        .counter = Input.Counter,
                                        .ClientFinished = Input.ClientFinished,
                                        .TlsHeader = std::span<const std::uint8_t>(Wire.data(), TlsHdrlen),
                                        .PayloadAfterMac = std::span<const std::uint8_t>(
                                            Payload + AppdataMaclen, PayloadLength - AppdataMaclen)});
        std::copy(AuthMac.begin(), AuthMac.end(), Payload);
        return Error::None;
    }

} // namespace Prism::Restls::Detail::TestSupport
