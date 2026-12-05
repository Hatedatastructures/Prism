/**
 * @file GrpcFrame.hpp
 * @brief gRPC message envelope 与 gun tunnel envelope 编解码。
 */
#pragma once

#include <Prism/Protocols/Gun/Codec.hpp>
#include <Prism/Protocols/Gun/GrpcApi.hpp>

#include <cstddef>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Gun::Grpc
{

    /**
     * @brief 为载荷生成未压缩的 gRPC 消息。
     * @param Payload 待编码的载荷，调用期间保持有效。
     * @return 包含帧头和载荷的字节；载荷长度超过 32 位上限时返回空数组。
     */
    [[nodiscard]] auto EncodeMessage(std::span<const std::byte> Payload)
        -> std::vector<std::byte>;

    /**
     * @brief 将载荷编码为 gun 隧道消息。
     * @param Payload 待编码的载荷，调用期间保持有效。
     * @return 编码后的字节；长度无法表示或编码失败时返回空数组。
     */
    [[nodiscard]] auto EncodeTunMessage(std::span<const std::byte> Payload)
        -> std::vector<std::byte>;

    /**
     * @brief 解码单个 gun 隧道消息。
     * @param Message 包含字段和载荷的消息，调用期间保持有效。
     * @return 成功时返回载荷；字段标记或长度无效时返回空值。
     */
    [[nodiscard]] auto DecodeTunMessage(std::span<const std::byte> Message)
        -> std::optional<std::vector<std::byte>>;

} // namespace Prism::Gun::Grpc
