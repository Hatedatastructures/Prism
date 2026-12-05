/**
 * @file RespCodec.hpp
 * @brief VMess AEAD 响应头编解码。
 */

#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Vmess/ReqCodec.hpp>
#include <Prism/Protocols/Vmess/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace Prism::Vmess
{

    /**
     * @brief 响应头密封的借用输入。
     */
    struct RespHeaderInput
    {
        /** @brief 响应头 AEAD 初始化向量。 */
        std::span<const std::uint8_t, 12> iv;
        /** @brief 待密封的四字节响应头。 */
        std::span<const std::uint8_t, 4> v;
    };

    /**
     * @brief 响应头解析的借用输入。
     */
    struct RespHeaderParseInput
    {
        /** @brief 响应头 AEAD 初始化向量。 */
        std::span<const std::uint8_t, 12> iv;
        /** @brief 包含认证标签的响应头密文。 */
        std::span<const std::uint8_t> Data;
    };

    /**
     * @brief 密封响应头。
     * @param RespKey 借用的 16 字节响应密钥。
     * @param Input 借用的初始化向量和响应头。
     * @return 成功返回密文及认证标签；密封失败返回空序列。
     */
    [[nodiscard]] auto SealResponseHeader(std::span<const std::uint8_t, 16> RespKey,
                                          const RespHeaderInput& Input)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 验证并打开响应头。
     * @param RespKey 借用的 16 字节响应密钥。
     * @param Input 借用的初始化向量和密文。
     * @param[out] Output 成功时接收响应头。
     * @return 成功返回 None；密文不足、认证失败或明文长度错误时返回对应错误。
     */
    [[nodiscard]] auto OpenResponseHeader(std::span<const std::uint8_t, 16> RespKey,
                                          const RespHeaderParseInput& Input, ResponseHeader& Output)
        -> Error;

    /**
     * @brief 构造 VMess AEAD 响应头。
     * @param MessageValue 提供请求密钥、随机数及响应字段的消息。
     * @param[out] Response 接收响应字节；调用时先清空，失败时保持为空。
     * @return 编码成功返回 false，密封失败返回 true。
     */
    [[nodiscard]] auto MakeResponse(const Message& MessageValue, std::string& Response)
        -> bool;

} // namespace Prism::Vmess
