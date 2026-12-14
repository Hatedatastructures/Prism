/**
 * @file MessageParser.cpp
 * @brief 未压缩 gRPC 消息增量解析实现。
 */
#include <Prism/Protocols/Gun/MessageParser.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace Prism::Gun::Grpc
{

    auto MsgDecoder::Feed(const std::span<const std::byte> Data,
        std::vector<std::vector<std::byte>>& Messages)
        -> bool
    {
        std::size_t Offset = 0;
        while (Offset < Data.size() || (HasExpectedLength_ && Payload_.size() == ExpectedLength_))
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
                constexpr std::size_t MaxEagerReserveBytes = 64U * 1024U;
                const auto ReserveBytes = (std::min)(ExpectedLength_, MaxEagerReserveBytes);
                if (ReserveBytes > Payload_.capacity())
                {
                    Payload_.reserve(ReserveBytes);
                }
                HasExpectedLength_ = true;
            }

            const auto RemainingPayload = ExpectedLength_ - Payload_.size();
            const auto PayloadBytes = (std::min)(RemainingPayload, Data.size() - Offset);
            if (PayloadBytes != 0U)
            {
                Payload_.insert(Payload_.end(), Data.begin() + static_cast<std::ptrdiff_t>(Offset),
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
