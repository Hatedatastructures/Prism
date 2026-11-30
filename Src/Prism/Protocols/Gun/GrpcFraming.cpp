/**
 * @file GrpcFraming.cpp
 * @brief gRPC 帧信封的编码与解析实现。
 */
#include <Prism/Protocols/Gun/GrpcFraming.hpp>

#include <algorithm>
#include <limits>
#include <utility>

namespace Prism::Gun::Grpc
{

    auto EncodeMessage(const std::span<const std::byte> Payload)
        -> std::vector<std::byte>
    {
        if (Payload.size() > static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)()))
        {
            return {};
        }
        std::vector<std::byte> Output(5U + Payload.size());
        Output[0] = std::byte{0};
        const auto Length = static_cast<std::uint32_t>(Payload.size());
        Output[1] = static_cast<std::byte>((Length >> 24U) & 0xFFU);
        Output[2] = static_cast<std::byte>((Length >> 16U) & 0xFFU);
        Output[3] = static_cast<std::byte>((Length >> 8U) & 0xFFU);
        Output[4] = static_cast<std::byte>(Length & 0xFFU);
        std::copy(Payload.begin(), Payload.end(), Output.begin() + 5);
        return Output;
    }

    auto EncodeTunMessage(const std::span<const std::byte> Payload)
        -> std::vector<std::byte>
    {
        if (Payload.size() > static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)()))
        {
            return {};
        }
        std::array<std::uint8_t, Prism::Gun::MaxVarintLen> Varint{};
        const auto Length = Prism::Gun::EncodeVarint(static_cast<std::uint32_t>(Payload.size()), Varint);
        if (Length == 0U)
        {
            return {};
        }
        std::vector<std::byte> Output;
        Output.reserve(1U + Length + Payload.size());
        Output.push_back(std::byte{0x0A});
        for (std::size_t Index = 0; Index < Length; ++Index)
        {
            Output.push_back(static_cast<std::byte>(Varint[Index]));
        }
        Output.insert(Output.end(), Payload.begin(), Payload.end());
        return Output;
    }

    auto DecodeTunMessage(const std::span<const std::byte> Message)
        -> std::optional<std::vector<std::byte>>
    {
        if (Message.size() < 2U || Message.front() != std::byte{0x0A})
        {
            return std::nullopt;
        }
        const auto Bytes = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(Message.data() + 1), Message.size() - 1U);
        std::uint32_t Length = 0;
        const auto VarintLength = Prism::Gun::DecodeVarint(Bytes, Length);
        if (VarintLength == 0U || static_cast<std::size_t>(Length) != Message.size() - 1U - VarintLength)
        {
            return std::nullopt;
        }
        return std::vector<std::byte>(Message.begin() + static_cast<std::ptrdiff_t>(1U + VarintLength),
            Message.end());
    }

    auto MessageDecoder::Feed(
        const std::span<const std::byte> Data,
        std::vector<std::vector<std::byte>>& Messages) -> bool
    {
        std::size_t Offset = 0;
        while (Offset < Data.size() ||
               (HasExpectedLength_ && Payload_.size() == ExpectedLength_))
        {
            if (!HasExpectedLength_)
            {
                const auto HeaderBytes = (std::min)(5U - HeaderBytes_, Data.size() - Offset);
                std::copy_n(Data.begin() + static_cast<std::ptrdiff_t>(Offset), HeaderBytes,
                    Header_.begin() + static_cast<std::ptrdiff_t>(HeaderBytes_));
                HeaderBytes_ += HeaderBytes;
                Offset += HeaderBytes;
                if (HeaderBytes_ < 5U)
                {
                    continue;
                }
                if (Header_[0] != std::byte{0})
                {
                    return false;
                }
                ExpectedLength_ =
                    (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Header_[1])) << 24U) |
                    (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Header_[2])) << 16U) |
                    (static_cast<std::size_t>(std::to_integer<std::uint8_t>(Header_[3])) << 8U) |
                    static_cast<std::size_t>(std::to_integer<std::uint8_t>(Header_[4]));
                if (ExpectedLength_ > MaxMessageBytes_)
                {
                    return false;
                }
                HasExpectedLength_ = true;
            }

            const auto RemainingPayload = ExpectedLength_ - Payload_.size();
            const auto PayloadBytes = (std::min)(RemainingPayload, Data.size() - Offset);
            if (PayloadBytes != 0U)
            {
                Payload_.insert(Payload_.end(),
                    Data.begin() + static_cast<std::ptrdiff_t>(Offset),
                    Data.begin() + static_cast<std::ptrdiff_t>(Offset + PayloadBytes));
                Offset += PayloadBytes;
            }
            if (Payload_.size() != ExpectedLength_)
            {
                break;
            }
            Messages.emplace_back(std::move(Payload_));
            Payload_.clear();
            HeaderBytes_ = 0;
            ExpectedLength_ = 0;
            HasExpectedLength_ = false;
        }
        return true;
    }

} // namespace Prism::Gun::Grpc
