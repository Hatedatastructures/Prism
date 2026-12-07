/**
 * @file Address.hpp
 * @brief Trojan 地址字段的 wire 构建与解析
 * @details 构建解析地址类型、内容与端口。
 * @note 不依赖请求状态或传输对象。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Trojan/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace Prism::Trojan
{

    /**
     * @brief 构建地址并追加到调用方持有的缓冲。
     * @tparam Alloc 输出向量的分配器类型。
     * @param AddressValue 目标地址。
     * @param[in,out] Output 追加地址的缓冲。
     * @return 地址合法且追加成功返回 true，否则返回 false。
     */
    template <typename Alloc>
    inline auto EncodeAddress(const Address& AddressValue, std::vector<std::uint8_t, Alloc>& Output)
        -> bool
    {
        return Prism::Protocol::Common::EncodeAddress(AddressValue, Output);
    }

    /**
     * @brief 构建地址
     * @param AddressValue 目标地址
     * @return ATYP、地址内容和大端端口；非法地址返回空缓冲
     */
    [[nodiscard]] auto EncodeAddress(const Address& AddressValue)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析地址。
     * @param Data 输入 wire。
     * @param[out] Output 输出地址；失败时可能已部分修改。
     * @param[out] Consumed 成功时接收消耗字节数；失败时不修改。
     * @return 成功返回 None，数据不足或格式无效时返回对应错误。
     */
    [[nodiscard]] auto ParseAddress(std::span<const std::uint8_t> Data, Address& Output,
        std::size_t& Consumed)
        -> Error;

    /**
     * @brief 按 Trojan wire 表示读取 ATYP 后的地址体。
     * @tparam ReadExact 精确读取回调类型。
     * @param[in,out] Output 已设置 Type 的地址，须保持有效至协程结束。
     * @param Read 按值接收的读取回调；true 表示底层读取失败。
     * @return 等待地址体读取结束，交付成功或对应错误。
     * @details IPv6 保留 16 个网络序字节。
     */
    template <typename ReadExact>
    [[nodiscard]] inline auto ReadAddressBody(Address& Output, ReadExact Read)
        -> boost::asio::awaitable<Error>
    {
        switch (Output.Type)
        {
        case AddressType::Ipv4: {
            std::array<std::uint8_t, 4> Bytes{};
            if (co_await Read(std::span<std::uint8_t>(Bytes)))
            {
                co_return Error::IoError;
            }
            Prism::Protocol::Common::FormatIpv4(std::span<const std::uint8_t, 4>(Bytes), Output.Host);
            break;
        }
        case AddressType::Ipv6: {
            std::array<std::uint8_t, 16> Bytes{};
            if (co_await Read(std::span<std::uint8_t>(Bytes)))
            {
                co_return Error::IoError;
            }
            Output.Host.assign(reinterpret_cast<const char*>(Bytes.data()), Bytes.size());
            break;
        }
        case AddressType::Domain: {
            std::array<std::uint8_t, 1> Length{};
            if (co_await Read(std::span<std::uint8_t>(Length)))
            {
                co_return Error::IoError;
            }
            if (Length[0] == 0)
            {
                co_return Error::BadMessage;
            }
            std::array<std::uint8_t, 255> Bytes{};
            const auto Host = std::span<std::uint8_t>(Bytes.data(), Length[0]);
            if (co_await Read(Host))
            {
                co_return Error::IoError;
            }
            Output.Host.assign(reinterpret_cast<const char*>(Bytes.data()), Length[0]);
            break;
        }
        default:
            co_return Error::BadMessage;
        }
        co_return Error::None;
    }

} // namespace Prism::Trojan
