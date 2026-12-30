/**
 * @file Address.cpp
 * @brief UDP endpoint 到 SOCKS5 wire 地址的转换。
 */
#include "Address.hpp"

namespace Prism::Socks5::Detail
{

    auto EndpointToAddress(const boost::asio::ip::udp::endpoint& Endpoint)
        -> Address
    {
        Address Output;
        if (Endpoint.address().is_v4())
        {
            Output.Type = AddressType::Ipv4;
        }
        else
        {
            Output.Type = AddressType::Ipv6;
        }
        Output.Host = Endpoint.address().to_string();
        Output.Port = Endpoint.port();
        return Output;
    }

} // namespace Prism::Socks5::Detail
