/**
 * @file VmessWire.hpp
 * @brief 使用生产编解码构造可控的 VMess 认证请求。
 */
#pragma once

#include <Prism/Foundation/Utility/Crypto/Random.hpp>
#include <Prism/Protocols/Vmess/AuthHeader.hpp>
#include <Prism/Protocols/Vmess/ReqCodec.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <span>
#include <vector>

namespace Prism::Testing::VmessWire
{
    /**
     * @brief 编码并认证测试提供的 VMess 请求。
     * @param Uuid 认证使用的用户身份。
     * @param Header 请求头；调用期间保持有效。
     * @param Metadata 请求元数据，借用的 IV 和密钥在调用期间保持有效。
     * @return 完整认证请求；输入无效或随机源失败时为空。
     */
    [[nodiscard]] inline auto Build(const std::array<std::uint8_t, 16>& Uuid,
                                    const Vmess::RequestHeader& Header,
                                    const Vmess::RequestMeta& Metadata)
        -> std::vector<std::uint8_t>
    {
        const auto Plain = Vmess::BuildRequestHeader(Header, Metadata);
        if (Plain.empty())
        {
            return {};
        }
        std::array<std::uint8_t, 4> AuthRandom{};
        if (!Prism::Crypto::FillRandom(std::span(AuthRandom)))
        {
            return {};
        }
        const auto TimeSeconds = std::chrono::duration_cast<std::chrono::seconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count();
        const auto CommandKey = Vmess::CmdKeyFromUuid(Uuid);
        return Vmess::SealAuthHeader(CommandKey, Vmess::AuthHeaderInput{Plain, TimeSeconds, AuthRandom});
    }
} // namespace Prism::Testing::VmessWire
