/** @file PeerIdTest.cpp @brief 验证端点散列保留地址、范围和端口身份。 */
#include <Prism/Protocols/Shadowsocks2022/Datagram/EndptHash.hpp>

#include <boost/asio/ip/address.hpp>
#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <unordered_map>

namespace
{
    TEST(Ss2022PeerKeyProbe, DirectHashPreservesScopeAndPortIdentity)
    {
        using DirectIdentityMap = std::unordered_map<Endpoint, std::uint64_t, EndptHash>;
        auto FirstAddress = Net::ip::make_address_v6("fe80::1");
        FirstAddress.scope_id(7U);
        auto SecondAddress = Net::ip::make_address_v6("fe80::1");
        SecondAddress.scope_id(7U);
        auto DifferentScope = Net::ip::make_address_v6("fe80::1");
        DifferentScope.scope_id(8U);
        const std::array Peers{Endpoint{FirstAddress, 21000U}, Endpoint{SecondAddress, 21000U},
                               Endpoint{DifferentScope, 21000U}, Endpoint{FirstAddress, 21001U},
                               Endpoint{Net::ip::make_address("127.0.0.1"), 21000U}};
        DirectIdentityMap Values;
        for (std::size_t Index = 0; Index < Peers.size(); ++Index)
        {
            Values.emplace(Peers[Index], Index);
        }
        EXPECT_EQ(Values.size(), 4U);
        EXPECT_EQ(Values.at(Peers[0]), 0U);
        EXPECT_EQ(Values.at(Peers[1]), 0U);
        EXPECT_EQ(Values.at(Peers[2]), 2U);
        EXPECT_EQ(Values.at(Peers[3]), 3U);
        EXPECT_EQ(Values.at(Peers[4]), 4U);
    }
} // namespace
