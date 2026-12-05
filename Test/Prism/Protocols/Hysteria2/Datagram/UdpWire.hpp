/** @file UdpWire.hpp @brief 构造数据报终态测试使用的帧。 */
#pragma once

#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace
{
    namespace Hysteria = Prism::Hysteria2;

    /**
     * @brief 构造单片测试数据报，可将分片数改为非法值。
     * @param Payload 调用期间借用的负载。
     * @param Malformed 是否将分片数置零。
     * @param SessionId 数据报会话标识。
     * @return 构造成功时返回拥有的编码字节，构造失败时返回空缓冲。
     */
    [[nodiscard]] auto MakeStandardDatagram(
        const std::span<const std::uint8_t> Payload,
        const bool Malformed = false,
        const std::uint32_t SessionId = 7U)
        -> std::vector<std::byte>
    {
        constexpr std::string_view Target{"example.com:443"};
        std::vector<std::uint8_t> Wire;
        const Hysteria::Detail::ReferenceUdpBuildInput Input{
            .SessionId = SessionId,
            .PacketId = 9U,
            .FragmentId = 0U,
            .FragmentCount = 1U,
            .Address = Target,
            .Payload = Payload};
        if (!Hysteria::Detail::BuildReferenceUdpFragment(Input, Wire))
        {
            return {};
        }
        if (Malformed && Wire.size() > 7U)
        {
            Wire[7] = 0U;
        }
        std::vector<std::byte> Result;
        Result.reserve(Wire.size());
        for (const auto Byte : Wire)
        {
            Result.push_back(static_cast<std::byte>(Byte));
        }
        return Result;
    }

} // namespace
