/**
 * @file Address.hpp
 * @brief SOCKS5 地址字段的 wire 构建与解析
 * @details 构建解析地址类型、内容与端口。
 * @note 不依赖握手状态或传输对象。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Socks5
{

    /**
     * @brief 构建地址并追加到调用方持有的缓冲
     * @tparam Alloc 输出向量的分配器类型。
     * @param AddressValue 目标地址；IPv6 的 Host 为 16 字节网络序值。
     * @param Output 输出缓冲
     * @return 地址合法且追加成功返回 true
     * @note 地址构建委托给公共地址构建与解析器。
     */
    template <typename Alloc>
    inline auto EncodeAddress(const Address& AddressValue, std::vector<std::uint8_t, Alloc>& Output)
        -> bool
    {
        return Prism::Protocol::Common::EncodeAddress(AddressValue, Output);
    }

    /**
     * @brief 增量解析地址
     * @param Data 输入 wire
     * @param Output 输出地址；IPv6 Host 保留 16 字节网络序，IPv4 为点分文本。
     * @param Consumed 输出已消费字节数
     * @return 错误码；数据不完整时返回 NeedMore
     * @note 解析失败时 Output 可能已部分修改。
     */
    [[nodiscard]] auto ParseAddress(std::span<const std::uint8_t> Data, Address& Output,
        std::size_t& Consumed)
        -> Error;

    /**
     * @brief 按 SOCKS5 wire 表示读取 ATYP 后的地址体。
     * @tparam ReadExact 精确读取回调的类型。
     * @param[in,out] Output 已设置 Type 的地址，须保持有效至协程结束。
     * @param Read 按值接收的读取回调，返回 true 表示读取失败。
     * @return 等待地址体读取结束；成功返回 None，读取失败返回 IoError，地址无效返回 BadMessage。
     * @details IPv6 保留 16 个网络序字节。
     */
    template <typename ReadExact>
    [[nodiscard]] inline auto ReadAddressBody(Address& Output, ReadExact Read)
        -> boost::asio::awaitable<Error>
    {
        return Prism::Protocol::Common::ReadAddressBody<Prism::Network::HostEncoding::Ipv6Bytes, false>(
            Output, std::move(Read));
    }

} // namespace Prism::Socks5
