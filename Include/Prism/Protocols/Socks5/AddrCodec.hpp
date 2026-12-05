/**
 * @file AddrCodec.hpp
 * @brief SOCKS5 地址字段的 wire 编解码
 * @details 编解码地址类型、内容与端口。
 * @note 不依赖握手状态或传输对象。
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>

namespace Prism::Socks5
{

    namespace Detail
    {
        /**
         * @brief 将四字节 IPv4 地址格式化为点分十进制文本
         * @param Bytes 指向四个地址字节的指针，调用期间保持有效。
         * @param[out] Host 成功时写入点分文本；格式化失败时保持原值。
         * @return 格式化成功返回 true，转换失败返回 false。
         */
        [[nodiscard]] auto FormatIpv4(const std::uint8_t* Bytes, std::string& Host)
            -> bool;
    } // namespace Detail

    /**
     * @brief 编码地址并追加到调用方持有的缓冲
     * @tparam Alloc 输出向量的分配器类型。
     * @param AddressValue 目标地址；IPv6 的 Host 为 16 字节网络序值。
     * @param Output 输出缓冲
     * @return 地址合法且追加成功返回 true
     * @note 地址编码委托给公共地址编解码器。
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
        switch (Output.Type)
        {
        case AddressType::Ipv4: {
            std::array<std::uint8_t, 4> Bytes{};
            if (co_await Read(std::span<std::uint8_t>(Bytes)))
            {
                co_return Error::IoError;
            }
            if (!Detail::FormatIpv4(Bytes.data(), Output.Host))
            {
                co_return Error::BadMessage;
            }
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

} // namespace Prism::Socks5
