/**
 * @file CodecState.hpp
 * @brief HTTP/2 会话 HPACK 状态 owner。
 */

#pragma once

#include <cstddef>
#include <optional>
#include <span>
#include <vector>

#include <Prism/Protocols/Http2/Detail/Codec.hpp>

namespace Prism::Http2::Detail
{

    /**
     * @class CodecState
     * @brief 持有一条连接的 HPACK 编码和解码状态。
     * @details 动态表须随会话存活。
     */
    class CodecState final
    {
    public:
        /**
         * @brief 编码一组 HTTP/2 头字段。
         * @param Headers 待编码的字段，调用期间借用。
         * @return 已编码的 HPACK 字节。
         */
        [[nodiscard]] auto EncodeHeaders(const HeaderList& Headers)
            -> std::vector<std::byte>;

        /**
         * @brief 解码一个 HPACK 头块。
         * @param Block 待解码的字节，调用期间借用。
         * @return 成功时返回头字段列表，数据无效时返回空值。
         */
        [[nodiscard]] auto DecodeHeaders(std::span<const std::byte> Block)
            -> std::optional<HeaderList>;

    private:
        /** @brief 发送方向的头编码状态。 */
        HpackEncoder Encoder_;
        /** @brief 接收方向的头解码状态。 */
        HpackDecoder Decoder_;
    };

} // namespace Prism::Http2::Detail
