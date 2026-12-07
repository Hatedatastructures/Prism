/**
 * @file AddrTest.cpp
 * @brief 验证实际协议共用的地址解析和编码。
 */

#include <Prism/Protocols/Common/Address.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace
{
    namespace Common = Prism::Protocol::Common;

    /** @brief 公共地址编码器使用的测试地址类型。 */
    enum class AddressType : std::uint8_t
    {
        /** @brief IPv4 地址。 */
        Ipv4 = 0x01,
        /** @brief 域名地址。 */
        Domain = 0x03,
        /** @brief IPv6 地址。 */
        Ipv6 = 0x04,
    };

    /** @brief 满足公共地址编码器输入契约的值类型。 */
    struct Address
    {
        /** @brief 地址类型。 */
        AddressType Type;
        /** @brief 地址文本。 */
        std::string Host;
        /** @brief 目标端口。 */
        std::uint16_t Port;
    };
} // namespace

TEST(CommonAddress, RejectsEmptyIpv4Segments)
{
    std::array<std::uint8_t, 4> Bytes{};
    EXPECT_FALSE(Common::ParseIpv4Text(".1.2.3", Bytes));
    EXPECT_FALSE(Common::ParseIpv4Text("1..2.3", Bytes));
    EXPECT_FALSE(Common::ParseIpv4Text("1.2.3.", Bytes));
}

TEST(CommonAddress, EncodesDomainAndNumericAddress)
{
    const Address Domain{AddressType::Domain, "example", 443};
    const Address V4{AddressType::Ipv4, "127.0.0.1", 443};
    const Address V6{AddressType::Ipv6, "::1", 443};
    std::vector<std::uint8_t> Wire{0xAA};

    ASSERT_TRUE(Common::EncodeAddress(Domain, Wire));
    EXPECT_EQ(Wire,
        (std::vector<std::uint8_t>{0xAA, 0x03, 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x01, 0xBB}));

    Wire.clear();
    ASSERT_TRUE(Common::EncodeAddress(V4, Wire));
    EXPECT_EQ(Wire, (std::vector<std::uint8_t>{0x01, 127, 0, 0, 1, 0x01, 0xBB}));

    Wire.clear();
    ASSERT_TRUE(Common::EncodeAddress(V6, Wire));
    EXPECT_EQ(Wire,
        (std::vector<std::uint8_t>{0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0xBB}));
}
