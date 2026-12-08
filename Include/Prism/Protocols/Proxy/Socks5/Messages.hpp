/**
 * @file Messages.hpp
 * @brief SOCKS5 Greeting、请求、响应和 UDP 包的 wire 构建与解析
 * @details 只处理无状态消息转换。
 * @note 地址字段由 AddressCodec 处理，RFC 1929 认证子协商由 AuthCodec 处理。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Proxy/Socks5/Address.hpp>
#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace Prism::Socks5
{

    /**
     * @brief 构建 Greeting 并覆盖复用缓冲。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param GreetingValue 待构建的问候消息。
     * @param[out] Output 构建结果；方法列表超过 255 项时为空。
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
     * @brief 构建请求并覆盖复用缓冲。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param RequestValue 待构建的请求。
     * @param[out] Output 构建结果；地址构建失败时为空。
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
     * @brief 构建请求。
     * @param RequestValue 待构建的请求。
     * @return 构建结果；地址构建失败时为空。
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
     * @brief 构建响应并覆盖复用缓冲。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param ReplyValue 待构建的响应。
     * @param[out] Output 构建结果；地址构建失败时为空。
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
     * @brief 构建响应。
     * @param ReplyValue 待构建的响应。
     * @return 构建结果；地址构建失败时为空。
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
     * @brief 构建 SOCKS5 UDP 包并覆盖复用缓冲。
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param Target 包目标地址。
     * @param Payload 包载荷。
     * @param[out] Output 构建结果；地址构建失败时为空。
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
     * @brief 构建 SOCKS5 UDP 包。
     * @param Target 包目标地址。
     * @param Payload 包载荷。
     * @return 构建结果；地址构建失败时为空。
     */
    [[nodiscard]] auto BuildUdpDatagram(const Address& Target, std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析 SOCKS5 UDP 包。
     * @param Data 输入包，须在使用载荷视图期间保持有效。
     * @param[out] Target 输出目标地址；失败时可能已修改。
     * @param[out] Payload 成功时写入指向 Data 的载荷视图。
     * @return 成功返回 None；数据不足、格式错误或分片不支持时返回相应错误。
     */
    [[nodiscard]] auto ParseUdpDatagram(std::span<const std::uint8_t> Data, Address& Target,
        std::span<const std::uint8_t>& Payload)
        -> Error;

} // namespace Prism::Socks5

namespace Prism::Socks5
{

    /**
     * @brief 构建 RFC 1929 用户名/密码请求并覆盖复用缓冲。
     * @tparam Alloc 输出向量的分配器类型。
     * @param User 用户名
     * @param Password 密码
     * @param Output 覆盖写入的输出缓冲；任一字段超过 255 字节时清空，不生成截断字段。
     */
    template <typename Alloc>
    inline auto BuildUserpass(std::string_view User, std::string_view Password,
        std::vector<std::uint8_t, Alloc>& Output)
        -> void
    {
        Output.clear();
        if (User.size() > 0xFF || Password.size() > 0xFF)
        {
            return;
        }
        Output.reserve(2 + User.size() + 1 + Password.size());
        Output.push_back(0x01);
        Output.push_back(static_cast<std::uint8_t>(User.size()));
        Output.insert(Output.end(), User.begin(), User.end());
        Output.push_back(static_cast<std::uint8_t>(Password.size()));
        Output.insert(Output.end(), Password.begin(), Password.end());
    }

    /**
     * @brief 解析 RFC 1929 用户名/密码响应
     * @param Data 响应 wire
     * @return 数据不足返回 NeedMore，版本无效返回 BadMagic；状态为 0 时返回 None，否则返回 BadAuth。
     */
    [[nodiscard]] auto ParseUserpassReply(std::span<const std::uint8_t> Data)
        -> Error;

} // namespace Prism::Socks5
