/**
 * @file AddrCodec.hpp
 * @brief VLESS 地址字段的 wire 编解码
 */

#pragma once

#include <boost/asio/ip/address_v6.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Vless/Types.hpp>

namespace Prism::Vless
{

    namespace Net = boost::asio;

    namespace Detail
    {
        /**
         * @brief 编码不含端口的地址体
         * @tparam Alloc 输出缓冲的分配器类型。
         * @param AddressValue 目标地址。
         * @param[in,out] Output 接收追加字节的缓冲。
         * @return 地址合法时返回 true；地址无效时回滚追加字节并返回 false。
         */
        template <typename Alloc>
        inline auto EncodeAddressBody(
            const Address& AddressValue,
            std::vector<std::uint8_t, Alloc>& Output)
            -> bool
        {
            const auto Begin = Output.size();
            const auto Reject = [&Output, Begin]
            {
                Output.resize(Begin);
            };
            Output.push_back(static_cast<std::uint8_t>(AddressValue.Type));
            switch (AddressValue.Type)
            {
            case AddressType::Ipv4: {
                std::array<std::uint8_t, 4> Bytes{};
                if (!Prism::Protocol::Common::ParseIpv4Text(AddressValue.Host, Bytes))
                {
                    Reject();
                    return false;
                }
                Output.insert(Output.end(), Bytes.begin(), Bytes.end());
                break;
            }
            case AddressType::Ipv6: {
                boost::system::error_code ErrorCode;
                const auto Parsed = Net::ip::make_address_v6(AddressValue.Host, ErrorCode);
                if (!ErrorCode)
                {
                    const auto Bytes = Parsed.to_bytes();
                    Output.insert(Output.end(), Bytes.begin(), Bytes.end());
                }
                else if (AddressValue.Host.size() == 16)
                {
                    Output.insert(Output.end(), AddressValue.Host.begin(), AddressValue.Host.end());
                }
                else
                {
                    Reject();
                    return false;
                }
                break;
            }
            case AddressType::Domain:
                if (AddressValue.Host.empty() || AddressValue.Host.size() > 0xFF)
                {
                    Reject();
                    return false;
                }
                Output.push_back(static_cast<std::uint8_t>(AddressValue.Host.size()));
                Output.insert(Output.end(), AddressValue.Host.begin(), AddressValue.Host.end());
                break;
            default:
                Reject();
                return false;
            }
            return true;
        }

        /**
         * @brief 增量解析不含端口的地址体
         * @param Data 输入 wire
         * @param[out] Output 输出地址；失败时可能已部分写入。
         * @param[in,out] Offset 输入起始偏移；成功时指向地址体末尾，失败时可能已推进。
         * @return 成功返回 None；数据不足或类型无效时返回对应错误。
         */
        [[nodiscard]] auto ParseAddressBody(
            std::span<const std::uint8_t> Data,
            Address& Output,
            std::size_t& Offset)
            -> Error;
    } // namespace Detail

} // namespace Prism::Vless
