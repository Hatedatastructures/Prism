/**
 * @file FrameScan.hpp
 * @brief gRPC 终态测试的 HTTP/2 响应帧检查。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Http/V2/Types.hpp>
#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>
#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Transport/Gun/MessageParser.hpp>

#include <boost/asio/io_context.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace
{
    /**
     * @brief 检查完整消息在 trailers 前交付且没有尾部残留。
     * @param Wire 借用至调用返回的 HTTP/2 响应字节。
     * @param Expected 借用至调用返回的预期消息内容。
     * @return 帧序列完整且消息匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto HasResponseBeforeTrailers(const std::span<const std::byte> Wire,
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
            if (Length > Wire.size() - Offset - 9U)
                return false;
            const auto Type = std::to_integer<std::uint8_t>(Wire[Offset + 3U]);
            const auto Flags = std::to_integer<std::uint8_t>(Wire[Offset + 4U]);
            const auto StreamId = ((std::to_integer<std::uint32_t>(Wire[Offset + 5U]) << 24U) |
                                      (std::to_integer<std::uint32_t>(Wire[Offset + 6U]) << 16U) |
                                      (std::to_integer<std::uint32_t>(Wire[Offset + 7U]) << 8U) |
                                      std::to_integer<std::uint32_t>(Wire[Offset + 8U])) &
                0x7fffffffU;
            if (StreamId == 1U && Type == 0U)
            {
                if (!ResponseHeaders || Trailers || (Flags & 0x09U) != 0U ||
                    !Decoder.Feed(Wire.subspan(Offset + 9U, Length), Messages))
                    return false;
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
                    if (ResponseHeaders || Trailers || !Messages.empty())
                        return false;
                    ResponseHeaders = true;
                }
            }
            Offset += 9U + Length;
        }
        return Offset == Wire.size() && ResponseHeaders && Trailers && Messages.size() == 1U &&
            std::equal(Messages.front().begin(), Messages.front().end(), Expected.begin(), Expected.end());
    }

    [[nodiscard]] inline auto SelectTerminalFailure(const bool AtEnd, const Prism::Fault::Failure& Terminal)
        -> Prism::Fault::Failure
    {
        if (AtEnd)
        {
            return Terminal;
        }
        return Prism::Fault::Failure{};
    }

    [[nodiscard]] inline auto EncodeTailData(const bool NoCompleteMessage, const std::string_view Text)
        -> std::vector<std::byte>
    {
        if (NoCompleteMessage)
        {
            return std::vector<std::byte>{};
        }
        return Prism::Gun::Grpc::EncodeMessage(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Text.data()), Text.size()));
    }

    [[nodiscard]] inline auto SelectTailEnd(const bool CarrierEof)
        -> Prism::Fault::Failure
    {
        if (CarrierEof)
        {
            return Prism::Fault::Failure{Prism::Fault::Code::Eof};
        }
        return Prism::Fault::Failure{};
    }

    [[nodiscard]] inline auto MakeGrpcSettingsWire(boost::asio::io_context& IoContext)
        -> std::vector<std::byte>
    {
        Prism::Http2::Session Client(IoContext.get_executor(), false);
        const std::array<Prism::Http2::SettingsEntry, 1> Settings{
            {{Prism::Http2::SettingsMaxConcurrentStreams, 10}}};
        Client.SendSettings(Settings);
        std::vector<std::byte> Wire;
        (void)Client.Collect(Wire);
        return Wire;
    }

    [[nodiscard]] inline auto CountSettingsAcknowledgments(Prism::Http2::Session& Session)
        -> std::size_t
    {
        std::vector<std::byte> Output;
        if (!Session.Collect(Output))
        {
            return 0;
        }

        std::size_t Acknowledgments = 0;
        const auto Bytes = std::span<const std::byte>(Output);
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            const auto Remaining = Bytes.subspan(Offset);
            if (Remaining.size() < Prism::Http2::Detail::FrameHeaderSize)
            {
                return 0;
            }

            const auto Header = Prism::Http2::Detail::ParseFrameHeader(Remaining);
            if (!Header)
            {
                return 0;
            }
            const auto FrameSize =
                Prism::Http2::Detail::FrameHeaderSize + static_cast<std::size_t>(Header->Length);
            if (FrameSize > Remaining.size())
            {
                return 0;
            }
            if (Header->Type == Prism::Http2::Detail::FrameType::Settings &&
                (Header->Flags & Prism::Http2::Detail::FlagSettingsAck) != 0)
            {
                if (Header->Length != 0 || Header->StreamId != Prism::Http2::Detail::ConnectionStreamId ||
                    Header->Flags != Prism::Http2::Detail::FlagSettingsAck)
                {
                    return 0;
                }
                ++Acknowledgments;
            }
            Offset += FrameSize;
        }
        return Acknowledgments;
    }

    enum class TailKind
    {
        Malformed,
        StreamEnd,
        CarrierEof,
        OnlyPartial,
        InjectedReadCount,
        InjectedEmpty,
        InjectedAfterEof,
        InjectedAfterEofPending
    };

    [[nodiscard]] inline auto HasStreamFrame(std::span<const std::byte> Wire,
        Prism::Http2::Detail::FrameType Type, std::uint8_t Flags)
        -> bool
    {
        std::size_t Offset = 0;
        while (Offset < Wire.size())
        {
            const auto Remaining = Wire.subspan(Offset);
            if (Remaining.size() < Prism::Http2::Detail::FrameHeaderSize)
                return false;
            const auto Header = Prism::Http2::Detail::ParseFrameHeader(Remaining);
            if (!Header)
                return false;
            const auto Size =
                Prism::Http2::Detail::FrameHeaderSize + static_cast<std::size_t>(Header->Length);
            if (Size > Remaining.size())
                return false;
            if (Header->StreamId == 1U && Header->Type == Type && (Header->Flags & Flags) == Flags)
                return true;
            Offset += Size;
        }
        return false;
    }
} // namespace
