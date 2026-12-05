/**
 * @file FrameScan.hpp
 * @brief gRPC 终态测试的 HTTP/2 响应帧检查。
 */
#pragma once

#include <Prism/Protocols/Gun/GrpcStream.hpp>
#include <Prism/Protocols/Gun/MsgDecoder.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace
{
    /**
     * @brief 检查完整消息在 trailers 前交付且没有尾部残留。
     * @param Wire 借用至调用返回的 HTTP/2 响应字节。
     * @param Expected 借用至调用返回的预期消息内容。
     * @return 帧序列完整且消息匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto HasResponseBeforeTrailers(
        const std::span<const std::byte> Wire,
        const std::span<const std::byte> Expected)
        -> bool
    {
        Prism::Gun::Grpc::MsgDecoder Decoder;
        std::vector<std::vector<std::byte>> Messages;
        bool ResponseHeaders = false;
        bool Trailers = false;
        auto Offset = std::size_t{0};
        while (Wire.size() - Offset >= 9U)
        {
            const auto Length = (std::to_integer<std::size_t>(Wire[Offset]) << 16U) |
                (std::to_integer<std::size_t>(Wire[Offset + 1U]) << 8U) |
                std::to_integer<std::size_t>(Wire[Offset + 2U]);
            if (Length > Wire.size() - Offset - 9U) return false;
            const auto Type = std::to_integer<std::uint8_t>(Wire[Offset + 3U]);
            const auto Flags = std::to_integer<std::uint8_t>(Wire[Offset + 4U]);
            const auto StreamId =
                ((std::to_integer<std::uint32_t>(Wire[Offset + 5U]) << 24U) |
                 (std::to_integer<std::uint32_t>(Wire[Offset + 6U]) << 16U) |
                 (std::to_integer<std::uint32_t>(Wire[Offset + 7U]) << 8U) |
                 std::to_integer<std::uint32_t>(Wire[Offset + 8U])) & 0x7fffffffU;
            if (StreamId == 1U && Type == 0U)
            {
                if (!ResponseHeaders || Trailers || (Flags & 0x09U) != 0U ||
                    !Decoder.Feed(Wire.subspan(Offset + 9U, Length), Messages)) return false;
            }
            else if (StreamId == 1U && Type == 1U)
            {
                if ((Flags & 1U) != 0U)
                {
                    if (!ResponseHeaders || Trailers || Messages.size() != 1U || !Decoder.Empty())
                        return false;
                    Trailers = true;
                }
                else
                {
                    if (ResponseHeaders || Trailers || !Messages.empty()) return false;
                    ResponseHeaders = true;
                }
            }
            Offset += 9U + Length;
        }
        return Offset == Wire.size() && ResponseHeaders && Trailers && Messages.size() == 1U &&
            std::equal(Messages.front().begin(), Messages.front().end(), Expected.begin(), Expected.end());
    }
} // namespace
