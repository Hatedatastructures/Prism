/**
 * @file MsgCodec.hpp
 * @brief SOCKS5 Greeting、请求、响应和 UDP 数据报的 wire 编解码
 * @details 只处理无状态消息转换。
 * @note 地址字段由 AddressCodec 处理，RFC 1929 认证子协商由 AuthCodec 处理。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Socks5/AddrCodec.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>

namespace Prism::Socks5
{

    /**
     * @brief 编码 Greeting 并覆盖复用缓冲。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param GreetingValue 待编码的问候消息。
     * @param[out] Output 编码结果；方法列表超过 255 项时为空。
     */
    template <typename Alloc>
    inline auto BuildGreeting(const Greeting& GreetingValue, std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        if (GreetingValue.Methods.size() > 0xFF)
        {
            return;
        }
        Output.reserve(2 + GreetingValue.Methods.size());
        Output.push_back(GreetingValue.Ver);
        Output.push_back(static_cast<std::uint8_t>(GreetingValue.Methods.size()));
        Output.insert(Output.end(), GreetingValue.Methods.begin(), GreetingValue.Methods.end());
    }

    /**
     * @brief 解析 Greeting。
     * @param Data 输入字节。
     * @param[out] Output 解析结果；失败时可能已修改。
     * @param[out] Consumed 成功时写入已消费字节数。
     * @return 成功返回 None；数据不足或版本错误时返回相应错误。
     */
    [[nodiscard]] auto ParseGreeting(std::span<const std::uint8_t> Data, Greeting& Output,
                                     std::size_t& Consumed)
        -> Error;

    /**
     * @brief 解析方法选择回复。
     * @param Data 输入字节。
     * @param[out] Output 解析结果；失败时可能已修改。
     * @return 成功返回 None；数据不足或版本错误时返回相应错误。
     */
    [[nodiscard]] auto ParseMethodReply(std::span<const std::uint8_t> Data, MethodReply& Output)
        -> Error;

    /**
     * @brief 编码请求并覆盖复用缓冲。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param RequestValue 待编码的请求。
     * @param[out] Output 编码结果；地址编码失败时为空。
     */
    template <typename Alloc>
    inline auto BuildRequest(const Request& RequestValue, std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        Output.reserve(3 + RequestValue.Target.Host.size() + 8);
        Output.push_back(RequestValue.Ver);
        Output.push_back(static_cast<std::uint8_t>(RequestValue.Cmd));
        Output.push_back(RequestValue.Rsv);
        if (!EncodeAddress(RequestValue.Target, Output))
        {
            Output.clear();
        }
    }

    /**
     * @brief 编码请求。
     * @param RequestValue 待编码的请求。
     * @return 编码结果；地址编码失败时为空。
     */
    [[nodiscard]] auto BuildRequest(const Request& RequestValue)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析请求。
     * @param Data 输入字节。
     * @param[out] Output 解析结果；失败时可能已修改。
     * @param[out] Consumed 成功时写入已消费字节数。
     * @return 成功返回 None；数据不足、格式错误或命令不支持时返回相应错误。
     */
    [[nodiscard]] auto ParseRequest(std::span<const std::uint8_t> Data, Request& Output,
                                    std::size_t& Consumed)
        -> Error;

    /**
     * @brief 编码响应并覆盖复用缓冲。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param ReplyValue 待编码的响应。
     * @param[out] Output 编码结果；地址编码失败时为空。
     */
    template <typename Alloc>
    inline auto BuildReply(const Reply& ReplyValue, std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        Output.reserve(3 + ReplyValue.Bind.Host.size() + 8);
        Output.push_back(ReplyValue.Ver);
        Output.push_back(static_cast<std::uint8_t>(ReplyValue.Code));
        Output.push_back(ReplyValue.Rsv);
        if (!EncodeAddress(ReplyValue.Bind, Output))
        {
            Output.clear();
        }
    }

    /**
     * @brief 编码响应。
     * @param ReplyValue 待编码的响应。
     * @return 编码结果；地址编码失败时为空。
     */
    [[nodiscard]] auto BuildReply(const Reply& ReplyValue)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析响应。
     * @param Data 输入字节。
     * @param[out] Output 解析结果；失败时可能已修改。
     * @param[out] Consumed 成功时写入已消费字节数。
     * @return 成功返回 None；数据不足或格式错误时返回相应错误。
     */
    [[nodiscard]] auto ParseReply(std::span<const std::uint8_t> Data, Reply& Output, std::size_t& Consumed)
        -> Error;

    /**
     * @brief 编码 SOCKS5 UDP 数据报并覆盖复用缓冲。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param Target 数据报目标地址。
     * @param Payload 数据报载荷。
     * @param[out] Output 编码结果；地址编码失败时为空。
     * @details RSV 和 FRAG 字段固定为 0。
     */
    template <typename Alloc>
    inline auto BuildUdpDatagram(const Address& Target, std::span<const std::uint8_t> Payload,
                                 std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        Output.reserve(3 + Target.Host.size() + 8 + Payload.size());
        Output.push_back(0x00);
        Output.push_back(0x00);
        Output.push_back(0x00);
        if (!EncodeAddress(Target, Output))
        {
            Output.clear();
            return;
        }
        Output.insert(Output.end(), Payload.begin(), Payload.end());
    }

    /**
     * @brief 编码 SOCKS5 UDP 数据报。
     * @param Target 数据报目标地址。
     * @param Payload 数据报载荷。
     * @return 编码结果；地址编码失败时为空。
     */
    [[nodiscard]] auto BuildUdpDatagram(const Address& Target, std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析 SOCKS5 UDP 数据报。
     * @param Data 输入数据报，须在使用载荷视图期间保持有效。
     * @param[out] Target 输出目标地址；失败时可能已修改。
     * @param[out] Payload 成功时写入指向 Data 的载荷视图。
     * @return 成功返回 None；数据不足、格式错误或分片不支持时返回相应错误。
     */
    [[nodiscard]] auto ParseUdpDatagram(std::span<const std::uint8_t> Data, Address& Target,
                                        std::span<const std::uint8_t>& Payload)
        -> Error;

} // namespace Prism::Socks5
