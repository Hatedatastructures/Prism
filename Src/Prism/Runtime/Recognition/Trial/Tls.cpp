/**
 * @file Tls.cpp
 * @brief TLS ClientHello 记录解析实现。
 */
#include <Prism/Runtime/Recognition/Tls.hpp>

#include <algorithm>
#include <array>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Recognition::detail
{
    namespace
    {
        struct SingleRecordView final
        {
            std::size_t RecordEnd{0};
            std::span<const std::uint8_t> Handshake;
        };

        auto AppendHandshake(std::vector<std::uint8_t>& Handshake, const std::span<const std::uint8_t> Bytes)
            -> void
        {
            Handshake.insert(Handshake.end(), Bytes.begin(), Bytes.end());
        }

        [[nodiscard]] auto TrySingleRecordClientHello(const std::span<const std::uint8_t> Data) noexcept
            -> std::optional<SingleRecordView>
        {
            if (Data.size() < TlsRecordHeaderSize || Data[0] != 0x16 || Data[1] != 0x03)
            {
                return std::nullopt;
            }
            const auto PayloadLength =
                static_cast<std::size_t>(Data[3]) << 8 | static_cast<std::size_t>(Data[4]);
            if (PayloadLength > MaxTlsRecordPayload ||
                TlsRecordHeaderSize + PayloadLength > MaxTlsClientHelloBytes)
            {
                return std::nullopt;
            }
            const auto Available = (std::min)(Data.size() - TlsRecordHeaderSize, PayloadLength);
            if (Available < 4 || Data[TlsRecordHeaderSize] != 0x01)
            {
                return std::nullopt;
            }
            const auto HandshakeLength = (static_cast<std::size_t>(Data[TlsRecordHeaderSize + 1]) << 16) |
                (static_cast<std::size_t>(Data[TlsRecordHeaderSize + 2]) << 8) |
                static_cast<std::size_t>(Data[TlsRecordHeaderSize + 3]);
            if (HandshakeLength > MaxTlsClientHelloBytes - 4)
            {
                return std::nullopt;
            }
            const auto MessageSize = 4 + HandshakeLength;
            if (MessageSize > Available)
            {
                return std::nullopt;
            }
            return SingleRecordView{TlsRecordHeaderSize + MessageSize,
                Data.subspan(TlsRecordHeaderSize, MessageSize)};
        }

        [[nodiscard]] auto ScanClientHelloImpl(const std::span<const std::uint8_t> Data,
            const bool CopyHandshake)
            -> ClientHelloScan
        {
            ClientHelloScan Result;
            std::array<std::uint8_t, 4> HeaderPrefix{};
            std::size_t HandshakeBytes = 0;
            std::size_t Offset = 0;
            bool HeaderKnown = false;
            while (true)
            {
                if (Offset > Data.size() || Data.size() - Offset < TlsRecordHeaderSize)
                {
                    Result.Required = Offset + TlsRecordHeaderSize;
                    if (CopyHandshake && !HeaderKnown && HandshakeBytes > 0)
                    {
                        AppendHandshake(Result.Handshake,
                            std::span<const std::uint8_t>(HeaderPrefix.data(), HandshakeBytes));
                    }
                    return Result;
                }
                if (Data[Offset] != 0x16 || Data[Offset + 1] != 0x03)
                {
                    Result.Status = Error::BadMessage;
                    return Result;
                }
                const auto PayloadLength =
                    static_cast<std::size_t>(Data[Offset + 3]) << 8 | static_cast<std::size_t>(Data[Offset + 4]);
                if (PayloadLength > MaxTlsRecordPayload)
                {
                    Result.Status = Error::BadLength;
                    return Result;
                }
                const auto Total = TlsRecordHeaderSize + PayloadLength;
                if (Offset > MaxTlsClientHelloBytes || Total > MaxTlsClientHelloBytes - Offset)
                {
                    Result.Status = Error::BadLength;
                    return Result;
                }
                const auto RecordEnd = Offset + Total;
                const auto PayloadStart = Offset + TlsRecordHeaderSize;
                std::size_t Available = 0;
                if (Data.size() > PayloadStart)
                {
                    Available = (std::min)(Data.size() - PayloadStart, PayloadLength);
                }
                const auto Before = HandshakeBytes;
                std::size_t Copied = 0;
                if (!HeaderKnown && HandshakeBytes < 4 && Available > 0)
                {
                    const auto CopyCount = (std::min)(Available, 4 - HandshakeBytes);
                    std::copy_n(Data.data() + PayloadStart, CopyCount, HeaderPrefix.data() + HandshakeBytes);
                    HandshakeBytes += CopyCount;
                    Copied += CopyCount;
                    if (HeaderPrefix[0] != 0x01)
                    {
                        Result.Status = Error::BadMessage;
                        return Result;
                    }
                    if (HandshakeBytes == 4)
                    {
                        const auto HandshakeLength = (static_cast<std::size_t>(HeaderPrefix[1]) << 16) |
                            (static_cast<std::size_t>(HeaderPrefix[2]) << 8) |
                            static_cast<std::size_t>(HeaderPrefix[3]);
                        if (HandshakeLength > MaxTlsClientHelloBytes - 4)
                        {
                            Result.Status = Error::BadLength;
                            return Result;
                        }
                        Result.MessageSize = 4 + HandshakeLength;
                        HeaderKnown = true;
                        if (CopyHandshake)
                        {
                            Result.Handshake.reserve(Result.MessageSize);
                            AppendHandshake(Result.Handshake, std::span<const std::uint8_t>(HeaderPrefix));
                        }
                    }
                }
                if (HeaderKnown && HandshakeBytes < Result.MessageSize && Available > Copied)
                {
                    const auto CopyCount = (std::min)(Available - Copied, Result.MessageSize - HandshakeBytes);
                    if (CopyHandshake)
                    {
                        AppendHandshake(Result.Handshake, Data.subspan(PayloadStart + Copied, CopyCount));
                    }
                    HandshakeBytes += CopyCount;
                }
                if (HeaderKnown && HandshakeBytes >= Result.MessageSize)
                {
                    Result.Status = Error::None;
                    Result.RecordEnd = PayloadStart + (Result.MessageSize - Before);
                    return Result;
                }
                std::size_t Need = 4;
                if (HeaderKnown)
                {
                    Need = Result.MessageSize;
                }
                std::size_t InRecordNeed = 0;
                if (Need > Before)
                {
                    InRecordNeed = Need - Before;
                }
                if (InRecordNeed <= PayloadLength)
                {
                    Result.Required = PayloadStart + InRecordNeed;
                }
                else
                {
                    Result.Required = RecordEnd;
                }
                if (Data.size() < Result.Required)
                {
                    if (CopyHandshake && !HeaderKnown && HandshakeBytes > 0)
                    {
                        AppendHandshake(Result.Handshake,
                            std::span<const std::uint8_t>(HeaderPrefix.data(), HandshakeBytes));
                    }
                    return Result;
                }
                Offset = RecordEnd;
            }
        }
    } // namespace

    auto ReadU16(const std::span<const std::uint8_t> Data, const std::size_t Offset,
        std::uint16_t& Value) noexcept
        -> bool
    {
        if (Offset > Data.size() || Data.size() - Offset < 2)
        {
            return false;
        }
        Value = static_cast<std::uint16_t>(Data[Offset]) << 8 | static_cast<std::uint16_t>(Data[Offset + 1]);
        return true;
    }

    auto ReadU24(const std::span<const std::uint8_t> Data, const std::size_t Offset,
        std::size_t& Value) noexcept
        -> bool
    {
        if (Offset > Data.size() || Data.size() - Offset < 3)
        {
            return false;
        }
        Value = static_cast<std::size_t>(Data[Offset]) << 16 |
            static_cast<std::size_t>(Data[Offset + 1]) << 8 | static_cast<std::size_t>(Data[Offset + 2]);
        return true;
    }

    auto ParseServerName(const std::span<const std::uint8_t> Data, std::string& ServerName)
        -> bool
    {
        std::uint16_t ListLength = 0;
        if (Data.size() < 2 || !ReadU16(Data, 0, ListLength) || ListLength != Data.size() - 2)
        {
            return false;
        }
        std::size_t Offset = 2;
        const auto End = Offset + ListLength;
        while (Offset < End)
        {
            if (End - Offset < 3)
            {
                return false;
            }
            const auto NameType = Data[Offset++];
            std::uint16_t NameLength = 0;
            if (!ReadU16(Data, Offset, NameLength))
            {
                return false;
            }
            Offset += 2;
            if (NameLength > End - Offset)
            {
                return false;
            }
            if (NameType == 0 && ServerName.empty())
            {
                ServerName.assign(reinterpret_cast<const char*>(Data.data() + Offset), NameLength);
            }
            Offset += NameLength;
        }
        return true;
    }

    auto ParseAlpn(const std::span<const std::uint8_t> Data, std::vector<std::string>& Protocols)
        -> bool
    {
        std::uint16_t ListLength = 0;
        if (Data.size() < 2 || !ReadU16(Data, 0, ListLength) || ListLength != Data.size() - 2)
        {
            return false;
        }
        std::size_t Offset = 2;
        const auto End = Offset + ListLength;
        while (Offset < End)
        {
            const auto Length = static_cast<std::size_t>(Data[Offset++]);
            if (Length == 0 || Length > End - Offset)
            {
                return false;
            }
            Protocols.emplace_back(reinterpret_cast<const char*>(Data.data() + Offset), Length);
            Offset += Length;
        }
        return Offset == End && !Protocols.empty();
    }

    auto ParseVersions(const std::span<const std::uint8_t> Data, std::vector<std::uint16_t>& Versions)
        -> bool
    {
        if (Data.empty())
        {
            return false;
        }
        const auto ListLength = static_cast<std::size_t>(Data.front());
        if (ListLength != Data.size() - 1 || (ListLength % 2) != 0)
        {
            return false;
        }
        for (std::size_t Offset = 1; Offset < Data.size(); Offset += 2)
        {
            std::uint16_t Version = 0;
            if (!ReadU16(Data, Offset, Version))
            {
                return false;
            }
            Versions.push_back(Version);
        }
        return true;
    }

    auto ParseKeyShare(const std::span<const std::uint8_t> Data, ClientHelloFeatures& Features)
        -> bool
    {
        constexpr std::uint16_t X25519Group = 0x001D;
        constexpr std::uint16_t X25519MLKEM768Group = 0x11EC;
        constexpr std::size_t X25519KeySize = 32;
        constexpr std::size_t MLKEM768EncapsulationKeySize = 1184;

        std::uint16_t ListLength = 0;
        if (Data.size() < 2 || !ReadU16(Data, 0, ListLength) || ListLength != Data.size() - 2)
        {
            return false;
        }

        std::array<std::uint8_t, X25519KeySize> HybridX25519Key{};
        bool HasHybridX25519Key = false;
        std::size_t Offset = 2;
        const auto End = Offset + ListLength;
        while (Offset < End)
        {
            if (End - Offset < 4)
            {
                return false;
            }
            std::uint16_t Group = 0;
            std::uint16_t KeyLength = 0;
            if (!ReadU16(Data, Offset, Group) || !ReadU16(Data, Offset + 2, KeyLength))
            {
                return false;
            }
            Offset += 4;
            if (KeyLength > End - Offset)
            {
                return false;
            }

            Features.KeyShareGroups.push_back(Group);
            if (Group == X25519MLKEM768Group)
            {
                Features.HasX25519MLKEM768 = true;
                if (!HasHybridX25519Key && KeyLength == MLKEM768EncapsulationKeySize + X25519KeySize)
                {
                    std::copy_n(Data.data() + Offset + MLKEM768EncapsulationKeySize, X25519KeySize,
                        HybridX25519Key.data());
                    HasHybridX25519Key = true;
                }
            }
            else if (Group == X25519Group && KeyLength == Features.X25519Key.size())
            {
                std::copy_n(Data.data() + Offset, Features.X25519Key.size(), Features.X25519Key.data());
                Features.HasX25519 = true;
            }
            Offset += KeyLength;
        }

        if (!Features.HasX25519 && HasHybridX25519Key)
        {
            Features.X25519Key = HybridX25519Key;
            Features.HasX25519 = true;
        }
        return true;
    }

    auto ScanClientHello(const std::span<const std::uint8_t> Data)
        -> ClientHelloScan
    {
        return ScanClientHelloImpl(Data, true);
    }

    auto MapProbeFill(const ProbeFillResult& Fill) noexcept
        -> Error
    {
        if (Fill.Status == RecognitionStatus::EndOfStream ||
            Prism::Fault::ToCode(Fill.Error) == Prism::Fault::Code::Eof)
        {
            return Error::UnexpectedEof;
        }
        if (Fill.Status == RecognitionStatus::BudgetExceeded)
        {
            return Error::BadLength;
        }
        if (Fill.Status == RecognitionStatus::IoError || Fill.Status == RecognitionStatus::Polluted)
        {
            return Error::IoError;
        }
        return Error::NeedMore;
    }

    auto ParseExtensions(const std::span<const std::uint8_t> Message, std::size_t& Offset,
        ClientHelloFeatures& Features)
        -> bool
    {
        std::uint16_t ExtensionsLength = 0;
        if (!ReadU16(Message, Offset, ExtensionsLength))
        {
            return false;
        }
        Offset += 2;
        if (ExtensionsLength != Message.size() - Offset)
        {
            return false;
        }
        const auto ExtensionsEnd = Offset + ExtensionsLength;
        std::array<std::uint64_t, 4> SeenBloom{};
        std::array<std::uint16_t, 64> StackSeen{};
        std::size_t StackCount = 0;
        std::vector<std::uint16_t> OverflowSeen;
        while (Offset < ExtensionsEnd)
        {
            std::uint16_t Type = 0;
            std::uint16_t Length = 0;
            if (ExtensionsEnd - Offset < 4 || !ReadU16(Message, Offset, Type) ||
                !ReadU16(Message, Offset + 2, Length))
            {
                return false;
            }
            Offset += 4;
            if (Length > ExtensionsEnd - Offset)
            {
                return false;
            }
            const auto Bucket = static_cast<std::size_t>(Type ^ (Type >> 8U)) & 0xFFU;
            const auto Bit = std::uint64_t{1} << (Bucket & 63U);
            auto& Word = SeenBloom[Bucket >> 6U];
            if ((Word & Bit) != 0U)
            {
                const auto StackRange = std::span<const std::uint16_t>(StackSeen.data(), StackCount);
                if (std::find(StackRange.begin(), StackRange.end(), Type) != StackRange.end() ||
                    (!OverflowSeen.empty() &&
                        std::find(OverflowSeen.begin(), OverflowSeen.end(), Type) != OverflowSeen.end()))
                {
                    return false;
                }
            }
            Word |= Bit;
            if (StackCount < StackSeen.size())
            {
                StackSeen[StackCount++] = Type;
            }
            else
            {
                OverflowSeen.push_back(Type);
            }
            const auto Payload = Message.subspan(Offset, Length);
            switch (Type)
            {
            case 0x0000:
                if (!ParseServerName(Payload, Features.ServerName))
                {
                    return false;
                }
                break;
            case 0x0010:
                if (!ParseAlpn(Payload, Features.AlpnProtocols))
                {
                    return false;
                }
                Features.HasAlpn = true;
                break;
            case 0x002B:
                if (!ParseVersions(Payload, Features.Versions))
                {
                    return false;
                }
                break;
            case 0x0033:
                if (!ParseKeyShare(Payload, Features))
                {
                    return false;
                }
                break;
            case 0x0029:
                Features.HasPsk = true;
                break;
            case 0xFE0D:
                Features.HasEch = true;
                break;
            default:
                break;
            }
            Offset += Length;
        }
        return Offset == ExtensionsEnd;
    }

    auto ParseClientHelloMessage(const std::span<const std::uint8_t> Message, ClientHelloFeatures& Features)
        -> Error
    {
        if (Message.size() < 4 || Message[0] != 0x01)
        {
            return Error::BadMessage;
        }
        std::size_t HandshakeLength = 0;
        if (!ReadU24(Message, 1, HandshakeLength) || HandshakeLength != Message.size() - 4 ||
            HandshakeLength < 34)
        {
            return Error::BadMessage;
        }
        Features.RawMessage.assign(Message.begin(), Message.end());

        std::size_t Offset = 4;
        if (!ReadU16(Message, Offset, Features.LegacyVersion))
        {
            return Error::BadMessage;
        }
        Offset += 2;
        if (Message.size() - Offset < Features.Random.size())
        {
            return Error::BadMessage;
        }
        std::copy_n(Message.data() + Offset, Features.Random.size(), Features.Random.data());
        Offset += Features.Random.size();
        if (Offset >= Message.size())
        {
            return Error::BadMessage;
        }
        const auto SessionLength = static_cast<std::size_t>(Message[Offset++]);
        if (SessionLength > MaxTlsSessionIdBytes || SessionLength > Message.size() - Offset)
        {
            return Error::BadMessage;
        }
        Features.SessionId.assign(Message.begin() + Offset, Message.begin() + Offset + SessionLength);
        Offset += SessionLength;

        std::uint16_t CipherLength = 0;
        if (!ReadU16(Message, Offset, CipherLength))
        {
            return Error::BadMessage;
        }
        Offset += 2;
        if ((CipherLength % 2) != 0 || CipherLength > Message.size() - Offset)
        {
            return Error::BadMessage;
        }
        Offset += CipherLength;
        if (Offset >= Message.size())
        {
            return Error::BadMessage;
        }
        const auto CompressionLength = static_cast<std::size_t>(Message[Offset++]);
        if (CompressionLength > Message.size() - Offset)
        {
            return Error::BadMessage;
        }
        Offset += CompressionLength;
        if (Offset == Message.size())
        {
            return Error::None;
        }
        if (!ParseExtensions(Message, Offset, Features))
        {
            return Error::BadMessage;
        }
        return Error::None;
    }
} // namespace Prism::Recognition::detail

namespace Prism::Recognition
{
    namespace
    {
        [[nodiscard]] auto ParseServerNameView(const std::span<const std::uint8_t> Data,
            std::string_view& ServerName) noexcept
            -> bool
        {
            std::uint16_t ListLength = 0;
            if (Data.size() < 2U || !detail::ReadU16(Data, 0, ListLength) || ListLength != Data.size() - 2U)
            {
                return false;
            }
            std::size_t Offset = 2U;
            const auto End = Offset + ListLength;
            while (Offset < End)
            {
                if (End - Offset < 3U)
                {
                    return false;
                }
                const auto NameType = Data[Offset++];
                std::uint16_t NameLength = 0;
                if (!detail::ReadU16(Data, Offset, NameLength))
                {
                    return false;
                }
                Offset += 2U;
                if (NameLength > End - Offset)
                {
                    return false;
                }
                if (NameType == 0U && ServerName.empty())
                {
                    ServerName = std::string_view(reinterpret_cast<const char*>(Data.data() + Offset), NameLength);
                }
                Offset += NameLength;
            }
            return true;
        }

        [[nodiscard]] auto ParseAlpnView(const std::span<const std::uint8_t> Data,
            ClientHelloView& View) noexcept
            -> bool
        {
            std::uint16_t ListLength = 0;
            if (Data.size() < 2U || !detail::ReadU16(Data, 0, ListLength) || ListLength != Data.size() - 2U)
            {
                return false;
            }
            std::size_t Offset = 2U;
            const auto End = Offset + ListLength;
            std::size_t TotalCount = 0;
            while (Offset < End)
            {
                const auto Length = static_cast<std::size_t>(Data[Offset++]);
                if (Length == 0U || Length > End - Offset)
                {
                    return false;
                }
                if (View.AlpnCount < MaxInlineAlpnProtocols)
                {
                    View.AlpnProtocols[View.AlpnCount++] =
                        std::string_view(reinterpret_cast<const char*>(Data.data() + Offset), Length);
                }
                ++TotalCount;
                Offset += Length;
            }
            return Offset == End && TotalCount > 0U;
        }

        [[nodiscard]] auto ValidateVersionsView(const std::span<const std::uint8_t> Data) noexcept
            -> bool
        {
            if (Data.empty())
            {
                return false;
            }
            const auto ListLength = static_cast<std::size_t>(Data.front());
            return ListLength == Data.size() - 1U && (ListLength % 2U) == 0U;
        }

        [[nodiscard]] auto ParseKeyShareView(const std::span<const std::uint8_t> Data,
            ClientHelloView& View) noexcept
            -> bool
        {
            constexpr std::uint16_t X25519Group = 0x001D;
            constexpr std::uint16_t X25519MLKEM768Group = 0x11EC;
            constexpr std::size_t X25519KeySize = 32;
            constexpr std::size_t MLKEM768EncapsulationKeySize = 1184;

            std::uint16_t ListLength = 0;
            if (Data.size() < 2U || !detail::ReadU16(Data, 0, ListLength) || ListLength != Data.size() - 2U)
            {
                return false;
            }
            std::span<const std::uint8_t> HybridX25519Key{};
            std::size_t Offset = 2U;
            const auto End = Offset + ListLength;
            while (Offset < End)
            {
                if (End - Offset < 4U)
                {
                    return false;
                }
                std::uint16_t Group = 0;
                std::uint16_t KeyLength = 0;
                if (!detail::ReadU16(Data, Offset, Group) || !detail::ReadU16(Data, Offset + 2U, KeyLength))
                {
                    return false;
                }
                Offset += 4U;
                if (KeyLength > End - Offset)
                {
                    return false;
                }
                if (Group == X25519MLKEM768Group)
                {
                    View.HasX25519MLKEM768 = true;
                    if (HybridX25519Key.empty() && KeyLength == MLKEM768EncapsulationKeySize + X25519KeySize)
                    {
                        HybridX25519Key = Data.subspan(Offset + MLKEM768EncapsulationKeySize, X25519KeySize);
                    }
                }
                else if (Group == X25519Group && KeyLength == X25519KeySize)
                {
                    View.X25519Key = Data.subspan(Offset, X25519KeySize);
                    View.HasX25519 = true;
                }
                Offset += KeyLength;
            }
            if (!View.HasX25519 && !HybridX25519Key.empty())
            {
                View.X25519Key = HybridX25519Key;
                View.HasX25519 = true;
            }
            return true;
        }

        [[nodiscard]] auto ParseExtensionsView(const std::span<const std::uint8_t> Message,
            std::size_t& Offset, ClientHelloView& View) noexcept
            -> bool
        {
            std::uint16_t ExtensionsLength = 0;
            if (!detail::ReadU16(Message, Offset, ExtensionsLength))
            {
                return false;
            }
            Offset += 2U;
            if (ExtensionsLength != Message.size() - Offset)
            {
                return false;
            }
            const auto ExtensionsEnd = Offset + ExtensionsLength;
            std::array<std::uint64_t, 4> SeenBloom{};
            std::array<std::uint16_t, 64> StackSeen{};
            std::size_t StackCount = 0;
            while (Offset < ExtensionsEnd)
            {
                std::uint16_t Type = 0;
                std::uint16_t Length = 0;
                if (ExtensionsEnd - Offset < 4U || !detail::ReadU16(Message, Offset, Type) ||
                    !detail::ReadU16(Message, Offset + 2U, Length))
                {
                    return false;
                }
                Offset += 4U;
                if (Length > ExtensionsEnd - Offset)
                {
                    return false;
                }
                const auto Bucket = static_cast<std::size_t>(Type ^ (Type >> 8U)) & 0xFFU;
                const auto Bit = std::uint64_t{1} << (Bucket & 63U);
                auto& Word = SeenBloom[Bucket >> 6U];
                if ((Word & Bit) != 0U)
                {
                    for (std::size_t SeenIndex = 0; SeenIndex < StackCount; ++SeenIndex)
                    {
                        if (StackSeen[SeenIndex] == Type)
                        {
                            return false;
                        }
                    }
                }
                Word |= Bit;
                if (StackCount < StackSeen.size())
                {
                    StackSeen[StackCount++] = Type;
                }
                const auto Payload = Message.subspan(Offset, Length);
                switch (Type)
                {
                case 0x0000:
                    if (!ParseServerNameView(Payload, View.ServerName))
                    {
                        return false;
                    }
                    break;
                case 0x0010:
                    if (!ParseAlpnView(Payload, View))
                    {
                        return false;
                    }
                    View.HasAlpn = true;
                    break;
                case 0x002B:
                    if (!ValidateVersionsView(Payload))
                    {
                        return false;
                    }
                    break;
                case 0x0033:
                    if (!ParseKeyShareView(Payload, View))
                    {
                        return false;
                    }
                    break;
                case 0x0029:
                    View.HasPsk = true;
                    break;
                case 0xFE0D:
                    View.HasEch = true;
                    break;
                default:
                    break;
                }
                Offset += Length;
            }
            return Offset == ExtensionsEnd;
        }
    } // namespace

    auto ParseClientHelloMessageView(const std::span<const std::uint8_t> Message,
        ClientHelloView& View) noexcept
        -> Error
    {
        View = {};
        if (Message.size() < 4U || Message[0] != 0x01U)
        {
            return Error::BadMessage;
        }
        std::size_t HandshakeLength = 0;
        if (!detail::ReadU24(Message, 1U, HandshakeLength) || HandshakeLength != Message.size() - 4U ||
            HandshakeLength < 34U)
        {
            return Error::BadMessage;
        }
        View.RawMessage = Message;
        std::size_t Offset = 4U;
        if (!detail::ReadU16(Message, Offset, View.LegacyVersion))
        {
            return Error::BadMessage;
        }
        Offset += 2U;
        if (Message.size() - Offset < 32U)
        {
            return Error::BadMessage;
        }
        View.Random = Message.subspan(Offset, 32U);
        Offset += 32U;
        if (Offset >= Message.size())
        {
            return Error::BadMessage;
        }
        const auto SessionLength = static_cast<std::size_t>(Message[Offset++]);
        if (SessionLength > MaxTlsSessionIdBytes || SessionLength > Message.size() - Offset)
        {
            return Error::BadMessage;
        }
        View.SessionId = Message.subspan(Offset, SessionLength);
        Offset += SessionLength;

        std::uint16_t CipherLength = 0;
        if (!detail::ReadU16(Message, Offset, CipherLength))
        {
            return Error::BadMessage;
        }
        Offset += 2U;
        if ((CipherLength % 2U) != 0U || CipherLength > Message.size() - Offset)
        {
            return Error::BadMessage;
        }
        Offset += CipherLength;
        if (Offset >= Message.size())
        {
            return Error::BadMessage;
        }
        const auto CompressionLength = static_cast<std::size_t>(Message[Offset++]);
        if (CompressionLength > Message.size() - Offset)
        {
            return Error::BadMessage;
        }
        Offset += CompressionLength;
        if (Offset == Message.size())
        {
            return Error::None;
        }
        if (!ParseExtensionsView(Message, Offset, View))
        {
            return Error::BadMessage;
        }
        return Error::None;
    }

    auto ParseClientHelloView(const std::span<const std::uint8_t> RecordSequence,
        ClientHelloView& View) noexcept
        -> Error
    {
        View = {};
        if (RecordSequence.size() < TlsRecordHeaderSize)
        {
            View.RequiredBytes = TlsRecordHeaderSize;
            return Error::NeedMore;
        }
        if (RecordSequence[0] != 0x16U || RecordSequence[1] != 0x03U)
        {
            return Error::BadMessage;
        }
        const auto PayloadLength =
            (static_cast<std::size_t>(RecordSequence[3]) << 8U) | static_cast<std::size_t>(RecordSequence[4]);
        if (PayloadLength > MaxTlsRecordPayload ||
            TlsRecordHeaderSize + PayloadLength > MaxTlsClientHelloBytes)
        {
            return Error::BadLength;
        }
        const auto Available = (std::min)(RecordSequence.size() - TlsRecordHeaderSize, PayloadLength);
        if (Available >= 4U)
        {
            if (RecordSequence[TlsRecordHeaderSize] != 0x01U)
            {
                return Error::BadMessage;
            }
            const auto HandshakeLength =
                (static_cast<std::size_t>(RecordSequence[TlsRecordHeaderSize + 1U]) << 16U) |
                (static_cast<std::size_t>(RecordSequence[TlsRecordHeaderSize + 2U]) << 8U) |
                static_cast<std::size_t>(RecordSequence[TlsRecordHeaderSize + 3U]);
            if (HandshakeLength > MaxTlsClientHelloBytes - 4U)
            {
                return Error::BadLength;
            }
            const auto MessageSize = 4U + HandshakeLength;
            if (MessageSize <= PayloadLength)
            {
                if (MessageSize > Available)
                {
                    View.RequiredBytes = TlsRecordHeaderSize + MessageSize;
                    return Error::NeedMore;
                }
                const auto RecordEnd = TlsRecordHeaderSize + MessageSize;
                const auto Status = ParseClientHelloMessageView(
                    RecordSequence.subspan(TlsRecordHeaderSize, MessageSize), View);
                View.RawRecord = RecordSequence.subspan(0, RecordEnd);
                View.ConsumedBytes = RecordEnd;
                return Status;
            }
        }
        // 极少数跨 TLS 记录分片的 ClientHello，回退非零拷贝扫描只计算边界或拒绝。
        if (RecordSequence.size() < TlsRecordHeaderSize + PayloadLength)
        {
            View.RequiredBytes = TlsRecordHeaderSize + PayloadLength;
            return Error::NeedMore;
        }
        return Error::BadMessage;
    }

    auto ParseClientHelloProgress(const std::span<const std::uint8_t> RecordSequence)
        -> std::pair<Error, ClientHelloFeatures>
    {
        if (const auto Single = detail::TrySingleRecordClientHello(RecordSequence))
        {
            ClientHelloFeatures Features;
            Features.RawRecord.assign(RecordSequence.begin(), RecordSequence.begin() + Single->RecordEnd);
            Features.ConsumedBytes = Single->RecordEnd;
            const auto ErrorCode = detail::ParseClientHelloMessage(Single->Handshake, Features);
            if (ErrorCode != Error::None)
            {
                return {ErrorCode, std::move(Features)};
            }
            return {Error::None, std::move(Features)};
        }
        const auto Scan = detail::ScanClientHello(RecordSequence);
        ClientHelloFeatures Features;
        if (Scan.Status != Error::None)
        {
            return {Scan.Status, std::move(Features)};
        }
        Features.RawRecord.assign(RecordSequence.begin(), RecordSequence.begin() + Scan.RecordEnd);
        Features.ConsumedBytes = Scan.RecordEnd;
        const auto Message = std::span<const std::uint8_t>(Scan.Handshake.data(), Scan.MessageSize);
        const auto ErrorCode = detail::ParseClientHelloMessage(Message, Features);
        if (ErrorCode != Error::None)
        {
            return {ErrorCode, std::move(Features)};
        }
        return {Error::None, std::move(Features)};
    }

    auto ParseClientHello(const std::span<const std::uint8_t> RecordSequence)
        -> std::pair<Error, ClientHelloFeatures>
    {
        auto Result = ParseClientHelloProgress(RecordSequence);
        if (Result.first == Error::NeedMore)
        {
            Result.first = Error::BadMessage;
        }
        return Result;
    }

    auto ReadClientHello(Prism::IoTransport& Transport, ProbeBuf& Buffer)
        -> Net::awaitable<std::pair<Error, ClientHelloFeatures>>
    {
        while (true)
        {
            const auto Data = Buffer.Data();
            const auto Bytes = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(Data.data()), Data.size());
            const auto Scan = detail::ScanClientHelloImpl(Bytes, false);
            if (Scan.Status != Error::NeedMore)
            {
                co_return ParseClientHello(Bytes);
            }
            if (Scan.Required <= Buffer.Size() || Scan.Required > MaxTlsClientHelloBytes)
            {
                co_return std::pair{Error::BadLength, ClientHelloFeatures{}};
            }
            const auto Fill = co_await Buffer.Ensure(Transport, Scan.Required);
            if (Fill.Status != RecognitionStatus::Accepted)
            {
                const auto UpdatedData = Buffer.Data();
                const auto UpdatedBytes = std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(UpdatedData.data()), UpdatedData.size());
                const auto UpdatedScan = detail::ScanClientHelloImpl(UpdatedBytes, false);
                if (UpdatedScan.Status != Error::NeedMore)
                {
                    co_return ParseClientHello(UpdatedBytes);
                }
                co_return std::pair{detail::MapProbeFill(Fill), ClientHelloFeatures{}};
            }
        }
    }

} // namespace Prism::Recognition
