/**
 * @file Address.hpp
 * @brief VLESS 地址字段的 wire 构建与解析
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Vless/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace Prism::Vless
{

    namespace Net = boost::asio;

    namespace Detail
    {
        /**
         * @brief 构建不含端口的地址体
         * @tparam Alloc 输出缓冲的分配器类型。
         * @param AddressValue 目标地址。
         * @param[in,out] Output 接收追加字节的缓冲。
         * @return 地址合法时返回 true；地址无效时回滚追加字节并返回 false。
         */
        template <typename Alloc>
        inline auto EncodeAddressBody(const Address& AddressValue, std::vector<std::uint8_t, Alloc>& Output)
            -> bool
        {
            return Prism::Protocol::Common::EncodeAddressBody(AddressValue, Output);
        }

        /**
         * @brief 增量解析不含端口的地址体
         * @param Data 输入 wire
         * @param[out] Output 输出地址；失败时可能已部分写入。
         * @param[in,out] Offset 输入起始偏移；成功时指向地址体末尾，失败时可能已推进。
         * @return 成功返回 None；数据不足或类型无效时返回对应错误。
         */
        [[nodiscard]] auto ParseAddressBody(std::span<const std::uint8_t> Data, Address& Output,
            std::size_t& Offset)
            -> Error;
    } // namespace Detail

} // namespace Prism::Vless
