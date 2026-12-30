/**
 * @file Classifier.cpp
 * @brief QUIC framing 与 CID 分类实现。
 */
#include <Prism/Network/Packet/Classifier.hpp>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <utility>

namespace Prism::Boundary
{
    DatagramClassifier::DatagramClassifier(DatagramClassifier&& Other) noexcept(
        std::is_nothrow_move_constructible_v<Registry>)
        : RegisteredCids_(std::move(Other.RegisteredCids_)),
          LengthCounts_(std::exchange(Other.LengthCounts_, {})),
          ActiveLengthMask_(std::exchange(Other.ActiveLengthMask_, 0U))
    {
        Other.RegisteredCids_.clear();
    }

    auto DatagramClassifier::operator=(DatagramClassifier Other) noexcept -> DatagramClassifier&
    {
        RegisteredCids_.swap(Other.RegisteredCids_);
        LengthCounts_.swap(Other.LengthCounts_);
        std::swap(ActiveLengthMask_, Other.ActiveLengthMask_);
        return *this;
    }

    auto DatagramClassifier::Classify(std::span<const std::byte> Payload) const
        -> DatagramClassification
    {
        if (Payload.empty())
        {
            return DatagramClassification{DatagramKind::Invalid, 0, DatagramRoute::Malformed,
                QuicHeaderError::Empty, 0, {}};
        }

        const auto First = std::to_integer<std::uint8_t>(Payload.front());
        if ((First & 0x80U) != 0U)
        {
            return ClassifyLongHeader(Payload);
        }
        return ClassifyShortHeader(Payload);
    }

    auto DatagramClassifier::TryRegisterQuicCid(std::span<const std::byte> ConnectionId)
        -> QuicCidRegistration
    {
        QuicCid Key;
        Key = ConnectionId;
        if (Key.empty())
        {
            return QuicCidRegistration::Invalid;
        }
        if (RegisteredCids_.insert(Key).second)
        {
            const auto Slot = Key.size() - 1U;
            ++LengthCounts_[Slot];
            ActiveLengthMask_ |= (std::uint32_t{1} << Slot);
            return QuicCidRegistration::Inserted;
        }
        return QuicCidRegistration::AlreadyRegistered;
    }

    auto DatagramClassifier::RemoveQuicCid(std::span<const std::byte> ConnectionId)
        -> void
    {
        QuicCid Key;
        Key = ConnectionId;
        if (!Key.empty())
        {
            const auto Slot = Key.size() - 1U;
            const auto Erased = RegisteredCids_.erase(Key);
            if (Erased != 0U)
            {
                LengthCounts_[Slot] -= Erased;
                if (LengthCounts_[Slot] == 0U)
                {
                    ActiveLengthMask_ &= ~(std::uint32_t{1} << Slot);
                }
            }
        }
    }

    auto DatagramClassifier::QuicCidCount() const noexcept
        -> std::size_t
    {
        return RegisteredCids_.size();
    }

    auto DatagramClassifier::CidHash::operator()(const QuicCid& Key) const noexcept
        -> std::size_t
    {
        return (*this)(std::span<const std::byte>(Key.data(), Key.size()));
    }

    auto DatagramClassifier::CidHash::operator()(const std::span<const std::byte> Key) const noexcept
        -> std::size_t
    {
        std::uint64_t Hash = static_cast<std::uint64_t>(Key.size()) * 0x9e3779b97f4a7c15ULL;
        const auto* Data = Key.data();
        auto Remaining = Key.size();
        while (Remaining >= 8U)
        {
            std::uint64_t Word = 0;
            std::memcpy(&Word, Data, sizeof(Word));
            Hash ^= Word;
            Hash *= 0xbf58476d1ce4e5b9ULL;
            Hash ^= Hash >> 27U;
            Data += 8U;
            Remaining -= 8U;
        }
        if (Remaining != 0U)
        {
            std::uint64_t Tail = 0;
            std::memcpy(&Tail, Data, Remaining);
            Hash ^= Tail;
            Hash *= 0xbf58476d1ce4e5b9ULL;
        }
        Hash ^= Hash >> 30U;
        Hash *= 0xbf58476d1ce4e5b9ULL;
        Hash ^= Hash >> 27U;
        Hash *= 0x94d049bb133111ebULL;
        Hash ^= Hash >> 31U;
        return static_cast<std::size_t>(Hash);
    }

    auto DatagramClassifier::CidEqual::operator()(const QuicCid& Left, const QuicCid& Right) const noexcept
        -> bool
    {
        return Left == Right;
    }

    auto DatagramClassifier::CidEqual::operator()(const std::span<const std::byte> Left,
        const QuicCid& Right) const noexcept
        -> bool
    {
        return Left.size() == Right.size() &&
            (Left.empty() || std::memcmp(Left.data(), Right.data(), Left.size()) == 0);
    }

    auto DatagramClassifier::CidEqual::operator()(const QuicCid& Left,
        const std::span<const std::byte> Right) const noexcept
        -> bool
    {
        return (*this)(Right, Left);
    }

    auto DatagramClassifier::MakeOrdinary(const QuicHeaderError Error) noexcept
        -> DatagramClassification
    {
        auto Route = DatagramRoute::Malformed;
        if (Error == QuicHeaderError::None)
        {
            Route = DatagramRoute::Ordinary;
        }
        return DatagramClassification{DatagramKind::Ordinary, 0, Route, Error, 0, {}};
    }

    auto DatagramClassifier::ClassifyLongHeader(std::span<const std::byte> Payload) const
        -> DatagramClassification
    {
        LongHeader Header;
        const auto Error = ParseLongHeader(Payload, Header);
        if (Error != QuicHeaderError::None)
        {
            return MakeOrdinary(Error);
        }

        return MakeQuic(Header.Version, Header.DestinationCid, IsRegistered(Header.DestinationCid));
    }

    auto DatagramClassifier::ClassifyShortHeader(std::span<const std::byte> Payload) const
        -> DatagramClassification
    {
        const auto First = std::to_integer<std::uint8_t>(Payload.front());
        if ((First & 0x40U) == 0U)
        {
            return MakeOrdinary(QuicHeaderError::None);
        }
        if (Payload.size() < 2U)
        {
            return MakeOrdinary(QuicHeaderError::Truncated);
        }

        if (const auto MatchedCid = FindExactShortCid(Payload); !MatchedCid.empty())
        {
            return MakeQuic(0, MatchedCid, true);
        }

        auto Result = MakeQuic(0, {}, false);
        Result.ConnectionId = HashPrefix(Payload);
        return Result;
    }

    auto DatagramClassifier::ParseLongHeader(std::span<const std::byte> Payload, LongHeader& Header) noexcept
        -> QuicHeaderError
    {
        if (Payload.size() < 6U)
        {
            return QuicHeaderError::TooShort;
        }

        const auto First = std::to_integer<std::uint8_t>(Payload[0]);
        if ((First & 0x40U) == 0U)
        {
            return QuicHeaderError::FixedBit;
        }
        const auto Version = (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[1])) << 24U) |
            (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[2])) << 16U) |
            (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[3])) << 8U) |
            static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[4]));
        constexpr std::uint32_t QuicVersion1 = 0x00000001U;
        constexpr std::uint32_t QuicVersion2 = 0x6B3343CFU;
        const bool SupportedVersion = Version == QuicVersion1 || Version == QuicVersion2;
        if (!SupportedVersion)
        {
            return QuicHeaderError::UnsupportedVersion;
        }

        // 长头的保留位与包号长度位受头保护；Native QUIC 解开保护前，
        // 入口分类器不能校验这些位的明文值。
        const auto DestinationLength = std::to_integer<std::uint8_t>(Payload[5]);
        if (DestinationLength == 0U || DestinationLength > QuicCid::Capacity)
        {
            return QuicHeaderError::ConnectionIdLength;
        }
        const auto DestinationEnd = 6U + static_cast<std::size_t>(DestinationLength);
        if (Payload.size() <= DestinationEnd)
        {
            return QuicHeaderError::Truncated;
        }
        const auto SourceLength = std::to_integer<std::uint8_t>(Payload[DestinationEnd]);
        if (SourceLength > QuicCid::Capacity)
        {
            return QuicHeaderError::ConnectionIdLength;
        }
        const auto HeaderEnd = DestinationEnd + 1U + static_cast<std::size_t>(SourceLength);
        if (Payload.size() < HeaderEnd)
        {
            return QuicHeaderError::Truncated;
        }

        Header.Version = Version;
        Header.PacketType = static_cast<std::uint8_t>((First >> 4U) & 0x03U);
        Header.DestinationCid = Payload.subspan(6U, DestinationLength);
        return QuicHeaderError::None;
    }

    auto DatagramClassifier::HashPrefix(std::span<const std::byte> Payload) noexcept
        -> std::uint64_t
    {
        constexpr std::uint64_t Offset = 14695981039346656037ULL;
        constexpr std::uint64_t Prime = 1099511628211ULL;
        std::uint64_t Hash = Offset;
        auto Count = Payload.size();
        if (Count > 8U)
        {
            Count = 8U;
        }
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            Hash ^= std::to_integer<std::uint8_t>(Payload[Index]);
            Hash *= Prime;
        }
        if (Hash == 0U)
        {
            return 1U;
        }
        return Hash;
    }

    auto DatagramClassifier::IsRegistered(std::span<const std::byte> ConnectionId) const
        -> bool
    {
        return !ConnectionId.empty() && ConnectionId.size() <= QuicCid::Capacity &&
            RegisteredCids_.contains(ConnectionId);
    }

    auto DatagramClassifier::FindExactShortCid(std::span<const std::byte> Payload) const noexcept
        -> std::span<const std::byte>
    {
        if (ActiveLengthMask_ == 0U)
        {
            return {};
        }
        const auto Suffix = Payload.subspan(1U);
        const auto MaxLen = (std::min)(Suffix.size(), QuicCid::Capacity);
        if (MaxLen == 0U)
        {
            return {};
        }
        std::uint32_t Mask = ActiveLengthMask_ & ((std::uint32_t{1} << MaxLen) - 1U);
        while (Mask != 0U)
        {
            const auto BitIndex = 31U - static_cast<std::uint32_t>(std::countl_zero(Mask));
            Mask &= ~(std::uint32_t{1} << BitIndex);
            const auto Candidate = Suffix.first(static_cast<std::size_t>(BitIndex) + 1U);
            if (RegisteredCids_.contains(Candidate))
            {
                return Candidate;
            }
        }
        return {};
    }

    auto DatagramClassifier::MakeQuic(const std::uint32_t Version, std::span<const std::byte> ConnectionId,
        const bool Registered)
        -> DatagramClassification
    {
        DatagramClassification Result;
        Result.Kind = DatagramKind::Quic;
        if (Registered)
        {
            Result.Route = DatagramRoute::RegisteredCid;
        }
        else
        {
            Result.Route = DatagramRoute::UnknownCid;
        }
        Result.Version = Version;
        (void)Result.ConnectionIdBytes.assign(ConnectionId);
        Result.ConnectionId = 0U;
        if (!ConnectionId.empty())
        {
            Result.ConnectionId = HashPrefix(ConnectionId);
        }
        return Result;
    }
} // namespace Prism::Boundary
