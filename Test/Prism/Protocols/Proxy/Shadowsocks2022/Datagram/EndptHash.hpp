/**
 * @file EndptHash.hpp
 * @brief 测试 endpoint 身份的直接散列。
 */
#pragma once

#include <boost/asio/ip/udp.hpp>

#include <cstddef>
#include <cstdint>

namespace
{
    namespace Net = boost::asio;
    /** @brief 用于身份测试的 UDP 端点。 */
    using Endpoint = Net::ip::udp::endpoint;

    /** @brief 计算包含 IP 地址、IPv6 范围和端口的测试散列。 */
    struct EndptHash final
    {
        /**
         * @brief 计算端点散列。
         * @param Input 待计算的端点。
         * @return 端点的散列值。
         */
        [[nodiscard]] auto operator()(const Endpoint& Input) const noexcept
            -> std::size_t
        {
            std::uint64_t Value = 1469598103934665603ULL;
            if (Input.address().is_v4())
            {
                for (const auto Byte : Input.address().to_v4().to_bytes())
                {
                    Value = (Value * 1099511628211ULL) ^ Byte;
                }
            }
            else
            {
                const auto Address = Input.address().to_v6();
                for (const auto Byte : Address.to_bytes())
                {
                    Value = (Value * 1099511628211ULL) ^ Byte;
                }
                for (std::size_t Index = 0; Index < sizeof(Address.scope_id()); ++Index)
                {
                    const auto Byte = static_cast<std::uint8_t>((Address.scope_id() >> (Index * 8U)) & 0xFFU);
                    Value = (Value * 1099511628211ULL) ^ Byte;
                }
            }
            Value = (Value * 1099511628211ULL) ^ Input.address().is_v4();
            Value = (Value * 1099511628211ULL) ^ (Input.port() >> 8U);
            Value = (Value * 1099511628211ULL) ^ (Input.port() & 0xFFU);
            return static_cast<std::size_t>(Value);
        }
    };

} // namespace
