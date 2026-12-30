/**
 * @file Initial.cpp
 * @brief RFC 9001 / RFC 9369 QUIC Initial 首包零分配解密与 SNI/ALPN 提取实现。
 */

#include <Prism/Network/Boundary/QuicInitial.hpp>

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

namespace Prism::Boundary
{
    namespace
    {
        constexpr std::uint32_t QuicVersion1 = 0x00000001U;
        constexpr std::uint32_t QuicVersion2 = 0x6B3343CFU;
        constexpr std::size_t InitialSaltLen = 20U;
        constexpr std::size_t Sha256Len = 32U;
        constexpr std::size_t Aes128KeyLen = 16U;
        constexpr std::size_t Aes128IvLen = 12U;
        constexpr std::size_t Aes128TagLen = 16U;
        constexpr std::size_t MaxInitialPacketBytes = 2048U;

        constexpr std::array<std::uint8_t, InitialSaltLen> QuicV1Salt = {
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
            0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        };

        constexpr std::array<std::uint8_t, InitialSaltLen> QuicV2Salt = {
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
            0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        };

        [[nodiscard]] auto ReadU16Be(const std::span<const std::uint8_t> Data,
            const std::size_t Offset, std::uint16_t& Out) noexcept
            -> bool
        {
            if (Offset > Data.size() || Data.size() - Offset < 2U)
            {
                return false;
            }
            Out = static_cast<std::uint16_t>((static_cast<std::uint16_t>(Data[Offset]) << 8U) |
                static_cast<std::uint16_t>(Data[Offset + 1U]));
            return true;
        }

        [[nodiscard]] auto ReadU24Be(const std::span<const std::uint8_t> Data,
            const std::size_t Offset, std::size_t& Out) noexcept
            -> bool
        {
            if (Offset > Data.size() || Data.size() - Offset < 3U)
            {
                return false;
            }
            Out = (static_cast<std::size_t>(Data[Offset]) << 16U) |
                (static_cast<std::size_t>(Data[Offset + 1U]) << 8U) |
                static_cast<std::size_t>(Data[Offset + 2U]);
            return true;
        }

        [[nodiscard]] auto ReadU32Be(const std::span<const std::uint8_t> Data,
            const std::size_t Offset, std::uint32_t& Out) noexcept
            -> bool
        {
            if (Offset > Data.size() || Data.size() - Offset < 4U)
            {
                return false;
            }
            Out = (static_cast<std::uint32_t>(Data[Offset]) << 24U) |
                (static_cast<std::uint32_t>(Data[Offset + 1U]) << 16U) |
                (static_cast<std::uint32_t>(Data[Offset + 2U]) << 8U) |
                static_cast<std::uint32_t>(Data[Offset + 3U]);
            return true;
        }

        [[nodiscard]] auto ReadVarInt(const std::span<const std::uint8_t> Data,
            std::size_t& Offset, std::uint64_t& Out) noexcept
            -> bool
        {
            if (Offset >= Data.size())
            {
                return false;
            }
            const auto First = Data[Offset];
            const auto Prefix = First >> 6U;
            const auto ByteLen = std::size_t{1U} << Prefix;
            if (Data.size() - Offset < ByteLen)
            {
                return false;
            }
            std::uint64_t Value = static_cast<std::uint64_t>(First & 0x3FU);
            for (std::size_t Index = 1U; Index < ByteLen; ++Index)
            {
                Value = (Value << 8U) | static_cast<std::uint64_t>(Data[Offset + Index]);
            }
            Offset += ByteLen;
            Out = Value;
            return true;
        }

        [[nodiscard]] auto HkdfExpandLabel(const std::span<const std::uint8_t> Secret,
            const std::string_view Label, const std::span<std::uint8_t> Output) noexcept
            -> bool
        {
            constexpr std::string_view TlsPrefix = "tls13 ";
            const auto FullLabelLen = TlsPrefix.size() + Label.size();
            if (FullLabelLen > 64U || Output.size() > 255U)
            {
                return false;
            }
            std::array<std::uint8_t, 80> Info{};
            std::size_t Pos = 0;
            Info[Pos++] = static_cast<std::uint8_t>((Output.size() >> 8U) & 0xFFU);
            Info[Pos++] = static_cast<std::uint8_t>(Output.size() & 0xFFU);
            Info[Pos++] = static_cast<std::uint8_t>(FullLabelLen);
            std::memcpy(Info.data() + Pos, TlsPrefix.data(), TlsPrefix.size());
            Pos += TlsPrefix.size();
            std::memcpy(Info.data() + Pos, Label.data(), Label.size());
            Pos += Label.size();
            Info[Pos++] = 0U; // 空 context 长度。
            return HKDF_expand(Output.data(), Output.size(), EVP_sha256(), Secret.data(), Secret.size(),
                       Info.data(), Pos) == 1;
        }

        [[nodiscard]] auto ParseSniExtension(const std::span<const std::uint8_t> Data,
            QuicInitialHello& Output) noexcept
            -> bool
        {
            std::uint16_t ListLen = 0;
            if (!ReadU16Be(Data, 0, ListLen) || ListLen != Data.size() - 2U)
            {
                return false;
            }
            std::size_t Offset = 2U;
            const auto End = Offset + ListLen;
            while (Offset < End)
            {
                if (End - Offset < 3U)
                {
                    return false;
                }
                const auto NameType = Data[Offset++];
                std::uint16_t NameLen = 0;
                if (!ReadU16Be(Data, Offset, NameLen))
                {
                    return false;
                }
                Offset += 2U;
                if (NameLen > End - Offset)
                {
                    return false;
                }
                if (NameType == 0U && Output.SniLength == 0U && NameLen <= MaxQuicInitialSniBytes)
                {
                    std::memcpy(Output.SniBuffer.data(), Data.data() + Offset, NameLen);
                    Output.SniLength = NameLen;
                }
                Offset += NameLen;
            }
            return true;
        }

        [[nodiscard]] auto ParseAlpnExtension(const std::span<const std::uint8_t> Data,
            QuicInitialHello& Output) noexcept
            -> bool
        {
            std::uint16_t ListLen = 0;
            if (!ReadU16Be(Data, 0, ListLen) || ListLen != Data.size() - 2U)
            {
                return false;
            }
            std::size_t Offset = 2U;
            const auto End = Offset + ListLen;
            std::size_t BufferPos = 0;
            Output.AlpnCount = 0;
            while (Offset < End)
            {
                const auto ProtoLen = static_cast<std::size_t>(Data[Offset++]);
                if (ProtoLen == 0U || ProtoLen > End - Offset)
                {
                    return false;
                }
                if (Output.AlpnCount < MaxQuicInitialAlpns &&
                    BufferPos + ProtoLen <= MaxQuicInitialAlpnBufferBytes)
                {
                    std::memcpy(Output.AlpnBuffer.data() + BufferPos, Data.data() + Offset, ProtoLen);
                    Output.AlpnOffsets[Output.AlpnCount] = static_cast<std::uint16_t>(BufferPos);
                    Output.AlpnLengths[Output.AlpnCount] = static_cast<std::uint8_t>(ProtoLen);
                    ++Output.AlpnCount;
                    BufferPos += ProtoLen;
                }
                Offset += ProtoLen;
            }
            return Offset == End;
        }

        [[nodiscard]] auto ParseClientHelloFromCrypto(const std::span<const std::uint8_t> Crypto,
            QuicInitialHello& Output) noexcept
            -> bool
        {
            if (Crypto.size() < 4U || Crypto[0] != 0x01U)
            {
                return false;
            }
            std::size_t HandshakeLen = 0;
            if (!ReadU24Be(Crypto, 1U, HandshakeLen) || HandshakeLen < 38U)
            {
                return false;
            }
            const bool CompleteMessage = Crypto.size() >= 4U + HandshakeLen;
            const auto MessageLimit = (std::min)(Crypto.size(), 4U + HandshakeLen);
            std::size_t Offset = 4U + 2U + 32U; // type+len + legacy_version + random
            if (Offset >= MessageLimit)
            {
                return false;
            }
            const auto SessionLen = static_cast<std::size_t>(Crypto[Offset++]);
            if (SessionLen > 32U || SessionLen > MessageLimit - Offset)
            {
                return false;
            }
            Offset += SessionLen;
            std::uint16_t CipherLen = 0;
            if (!ReadU16Be(Crypto.first(MessageLimit), Offset, CipherLen))
            {
                return false;
            }
            Offset += 2U;
            if ((CipherLen % 2U) != 0U || CipherLen > MessageLimit - Offset)
            {
                return false;
            }
            Offset += CipherLen;
            if (Offset >= MessageLimit)
            {
                return false;
            }
            const auto CompLen = static_cast<std::size_t>(Crypto[Offset++]);
            if (CompLen > MessageLimit - Offset)
            {
                return false;
            }
            Offset += CompLen;
            if (Offset == MessageLimit)
            {
                return CompleteMessage;
            }
            std::uint16_t ExtTotalLen = 0;
            if (!ReadU16Be(Crypto.first(MessageLimit), Offset, ExtTotalLen))
            {
                return false;
            }
            Offset += 2U;
            const auto ExtEnd = (std::min)(MessageLimit, Offset + static_cast<std::size_t>(ExtTotalLen));
            while (Offset + 4U <= ExtEnd)
            {
                std::uint16_t ExtType = 0;
                std::uint16_t ExtLen = 0;
                if (!ReadU16Be(Crypto.first(ExtEnd), Offset, ExtType) ||
                    !ReadU16Be(Crypto.first(ExtEnd), Offset + 2U, ExtLen))
                {
                    break;
                }
                Offset += 4U;
                if (ExtLen > ExtEnd - Offset)
                {
                    break;
                }
                const auto Payload = Crypto.subspan(Offset, ExtLen);
                if (ExtType == 0x0000U)
                {
                    (void)ParseSniExtension(Payload, Output);
                }
                else if (ExtType == 0x0010U)
                {
                    (void)ParseAlpnExtension(Payload, Output);
                }
                Offset += ExtLen;
            }
            Output.Complete = CompleteMessage;
            if (!CompleteMessage && Output.SniLength == 0U)
            {
                return false;
            }
            return true;
        }

        /**
         * @brief 按 RFC 9000 跳过 Initial 明文中的 ACK 或 ACK_ECN 帧。
         * @param Frames 解密后的完整帧载荷。
         * @param[in,out] FramePos 当前偏移，成功时推进至 ACK 帧末尾。
         * @param HasEcn 是否为携带 ECN 计数的 0x03 帧。
         * @return 帧格式合法且完整跳过时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SkipAckFrame(const std::span<const std::uint8_t> Frames, std::size_t& FramePos,
            const bool HasEcn) noexcept
            -> bool
        {
            constexpr std::uint64_t MaxAckRanges = 256U;
            std::uint64_t LargestAcked = 0;
            std::uint64_t AckDelay = 0;
            std::uint64_t RangeCount = 0;
            std::uint64_t FirstRange = 0;
            if (!ReadVarInt(Frames, FramePos, LargestAcked) || !ReadVarInt(Frames, FramePos, AckDelay) ||
                !ReadVarInt(Frames, FramePos, RangeCount) || !ReadVarInt(Frames, FramePos, FirstRange))
            {
                return false;
            }
            if (RangeCount > MaxAckRanges)
            {
                return false;
            }
            for (std::uint64_t Index = 0; Index < RangeCount; ++Index)
            {
                std::uint64_t Gap = 0;
                std::uint64_t RangeLen = 0;
                if (!ReadVarInt(Frames, FramePos, Gap) || !ReadVarInt(Frames, FramePos, RangeLen))
                {
                    return false;
                }
            }
            if (HasEcn)
            {
                std::uint64_t Ect0 = 0;
                std::uint64_t Ect1 = 0;
                std::uint64_t EcnCe = 0;
                if (!ReadVarInt(Frames, FramePos, Ect0) || !ReadVarInt(Frames, FramePos, Ect1) ||
                    !ReadVarInt(Frames, FramePos, EcnCe))
                {
                    return false;
                }
            }
            return true;
        }
        struct InitialPlaintext final
        {
            std::uint32_t Version{0};
            std::array<std::uint8_t, MaxInitialPacketBytes> Bytes{};
            std::size_t Length{0};
        };

        struct InitialHeaderInfo final
        {
            std::uint32_t Version{0};
            std::uint8_t FirstByte{0};
            std::span<const std::uint8_t> Salt{};
            std::string_view KeyLabel{};
            std::string_view IvLabel{};
            std::string_view HpLabel{};
            std::span<const std::uint8_t> Dcid{};
            std::size_t PnOffset{0};
            std::uint64_t PayloadLength{0};
        };

        [[nodiscard]] auto ParseInitialHeader(const std::span<const std::uint8_t> Raw,
            InitialHeaderInfo& Info) noexcept
            -> bool
        {
            Info.FirstByte = Raw[0];
            if ((Info.FirstByte & 0xC0U) != 0xC0U || !ReadU32Be(Raw, 1U, Info.Version))
                return false;
            const auto PacketType = (Info.FirstByte >> 4U) & 0x03U;
            if (Info.Version == QuicVersion1 && PacketType == 0U)
            {
                Info.Salt = QuicV1Salt;
                Info.KeyLabel = "quic key";
                Info.IvLabel = "quic iv";
                Info.HpLabel = "quic hp";
            }
            else if (Info.Version == QuicVersion2 && PacketType == 1U)
            {
                Info.Salt = QuicV2Salt;
                Info.KeyLabel = "quicv2 key";
                Info.IvLabel = "quicv2 iv";
                Info.HpLabel = "quicv2 hp";
            }
            else
            {
                return false;
            }
            std::size_t Offset = 5U;
            if (Offset >= Raw.size())
                return false;
            const auto DcidLen = static_cast<std::size_t>(Raw[Offset++]);
            if (DcidLen > 20U || DcidLen > Raw.size() - Offset)
                return false;
            Info.Dcid = Raw.subspan(Offset, DcidLen);
            Offset += DcidLen;
            if (Offset >= Raw.size())
                return false;
            const auto ScidLen = static_cast<std::size_t>(Raw[Offset++]);
            if (ScidLen > 20U || ScidLen > Raw.size() - Offset)
                return false;
            Offset += ScidLen;
            std::uint64_t TokenLen = 0;
            if (!ReadVarInt(Raw, Offset, TokenLen) || TokenLen > Raw.size() - Offset)
                return false;
            Offset += static_cast<std::size_t>(TokenLen);
            if (!ReadVarInt(Raw, Offset, Info.PayloadLength) || Info.PayloadLength < 20U ||
                Info.PayloadLength > Raw.size() - Offset)
                return false;
            Info.PnOffset = Offset;
            return Info.PnOffset + 20U <= Raw.size();
        }

        [[nodiscard]] auto DecryptInitialFrames(const std::span<const std::byte> Packet,
            InitialPlaintext& Output) noexcept
            -> bool
        {
            Output.Version = 0;
            Output.Length = 0;
            if (Packet.size() < 32U || Packet.size() > MaxInitialPacketBytes)
                return false;
            const auto Raw = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(Packet.data()), Packet.size());
            InitialHeaderInfo Info{};
            if (!ParseInitialHeader(Raw, Info))
                return false;
            std::array<std::uint8_t, Sha256Len> InitialSecret{};
            std::size_t InitialSecretLen = 0;
            if (HKDF_extract(InitialSecret.data(), &InitialSecretLen, EVP_sha256(), Info.Dcid.data(),
                    Info.Dcid.size(), Info.Salt.data(), Info.Salt.size()) != 1 ||
                InitialSecretLen != Sha256Len)
                return false;
            std::array<std::uint8_t, Sha256Len> ClientSecret{};
            std::array<std::uint8_t, Aes128KeyLen> Key{};
            std::array<std::uint8_t, Aes128IvLen> Iv{};
            std::array<std::uint8_t, Aes128KeyLen> HpKey{};
            if (!HkdfExpandLabel(InitialSecret, "client in", ClientSecret) ||
                !HkdfExpandLabel(ClientSecret, Info.KeyLabel, Key) ||
                !HkdfExpandLabel(ClientSecret, Info.IvLabel, Iv) ||
                !HkdfExpandLabel(ClientSecret, Info.HpLabel, HpKey))
                return false;
            AES_KEY HpSchedule{};
            if (AES_set_encrypt_key(HpKey.data(), 128, &HpSchedule) != 0)
                return false;
            std::array<std::uint8_t, 16> Mask{};
            AES_encrypt(Raw.data() + Info.PnOffset + 4U, Mask.data(), &HpSchedule);
            const auto UnmaskedFirst = static_cast<std::uint8_t>(Info.FirstByte ^ (Mask[0] & 0x0FU));
            const auto PnLen = static_cast<std::size_t>(UnmaskedFirst & 0x03U) + 1U;
            if (PnLen + Aes128TagLen > Info.PayloadLength)
                return false;
            std::array<std::uint8_t, MaxInitialPacketBytes> Header;
            const auto HeaderLen = Info.PnOffset + PnLen;
            std::memcpy(Header.data(), Raw.data(), HeaderLen);
            Header[0] = UnmaskedFirst;
            std::uint64_t PacketNumber = 0;
            for (std::size_t Index = 0; Index < PnLen; ++Index)
            {
                const auto UnmaskedByte =
                    static_cast<std::uint8_t>(Header[Info.PnOffset + Index] ^ Mask[1U + Index]);
                Header[Info.PnOffset + Index] = UnmaskedByte;
                PacketNumber = (PacketNumber << 8U) | static_cast<std::uint64_t>(UnmaskedByte);
            }
            std::array<std::uint8_t, Aes128IvLen> Nonce = Iv;
            for (std::size_t Index = 0; Index < 8U; ++Index)
            {
                Nonce[Aes128IvLen - 1U - Index] ^=
                    static_cast<std::uint8_t>((PacketNumber >> (8U * Index)) & 0xFFU);
            }
            EVP_AEAD_CTX Ctx{};
            if (EVP_AEAD_CTX_init(&Ctx, EVP_aead_aes_128_gcm(), Key.data(), Key.size(), Aes128TagLen,
                    nullptr) != 1)
                return false;
            const auto CipherLen = static_cast<std::size_t>(Info.PayloadLength) - PnLen;
            const int Ok = EVP_AEAD_CTX_open(&Ctx, Output.Bytes.data(), &Output.Length, Output.Bytes.size(),
                Nonce.data(), Nonce.size(), Raw.data() + HeaderLen, CipherLen, Header.data(), HeaderLen);
            EVP_AEAD_CTX_cleanup(&Ctx);
            if (Ok != 1 || Output.Length == 0U)
                return false;
            Output.Version = Info.Version;
            return true;
        }
    } // namespace

    auto ExtractQuicInitialHello(const std::span<const std::byte> Packet,
        QuicInitialHello& Output) noexcept
        -> bool
    {
        Output = {};
        InitialPlaintext Plaintext{};
        if (!DecryptInitialFrames(Packet, Plaintext))
        {
            return false;
        }
        const auto Version = Plaintext.Version;
        const auto Frames = std::span<const std::uint8_t>(Plaintext.Bytes.data(), Plaintext.Length);
        std::size_t FramePos = 0;
        std::span<const std::uint8_t> FirstCrypto;
        std::size_t CryptoFrameCount = 0;
        while (FramePos < Frames.size())
        {
            const auto FrameType = Frames[FramePos++];
            if (FrameType == 0x00U || FrameType == 0x01U)
            {
                continue;
            }
            if (FrameType == 0x02U || FrameType == 0x03U)
            {
                if (!SkipAckFrame(Frames, FramePos, FrameType == 0x03U))
                {
                    break;
                }
                continue;
            }
            if (FrameType == 0x06U)
            {
                std::uint64_t CryptoOffset = 0;
                std::uint64_t CryptoLen = 0;
                if (!ReadVarInt(Frames, FramePos, CryptoOffset) ||
                    !ReadVarInt(Frames, FramePos, CryptoLen) ||
                    CryptoLen > Frames.size() - FramePos)
                {
                    break;
                }
                ++CryptoFrameCount;
                if (CryptoFrameCount == 1U && CryptoOffset == 0U)
                {
                    FirstCrypto = Frames.subspan(FramePos, static_cast<std::size_t>(CryptoLen));
                }
                FramePos += static_cast<std::size_t>(CryptoLen);
                continue;
            }
            break;
        }
        if (CryptoFrameCount == 1U && FirstCrypto.size() >= 42U)
        {
            if (ParseClientHelloFromCrypto(FirstCrypto, Output))
            {
                Output.Version = Version;
                return true;
            }
            return false;
        }
        if (CryptoFrameCount <= 1U)
        {
            return false;
        }
        QuicInitialAssembler Assembler;
        if (!Assembler.Feed(Packet))
        {
            return false;
        }
        return Assembler.TryParseHello(Output);
    }

    auto QuicInitialAssembler::RecordRange(const std::size_t Begin, const std::size_t End) noexcept
        -> void
    {
        if (Begin >= End || Begin >= Capacity)
        {
            return;
        }
        auto ClampedBegin = static_cast<std::uint16_t>(Begin);
        auto ClampedEnd = static_cast<std::uint16_t>((std::min)(End, Capacity));

        std::array<Range, MaxRanges + 1U> Next{};
        std::size_t NextCount = 0;
        bool Inserted = false;
        for (std::size_t Index = 0; Index < RangeCount_; ++Index)
        {
            const auto Current = Ranges_[Index];
            if (Current.End < ClampedBegin)
            {
                Next[NextCount++] = Current;
            }
            else if (ClampedEnd < Current.Begin)
            {
                if (!Inserted)
                {
                    Next[NextCount++] = Range{ClampedBegin, ClampedEnd};
                    Inserted = true;
                }
                Next[NextCount++] = Current;
            }
            else
            {
                ClampedBegin = (std::min)(ClampedBegin, Current.Begin);
                ClampedEnd = (std::max)(ClampedEnd, Current.End);
            }
        }
        if (!Inserted)
        {
            Next[NextCount++] = Range{ClampedBegin, ClampedEnd};
        }

        RangeCount_ = (std::min)(NextCount, MaxRanges);
        for (std::size_t Index = 0; Index < RangeCount_; ++Index)
        {
            Ranges_[Index] = Next[Index];
        }
        ContiguousLen_ = 0;
        if (RangeCount_ > 0U && Ranges_[0].Begin == 0U)
        {
            ContiguousLen_ = Ranges_[0].End;
        }
    }

    auto QuicInitialAssembler::Feed(const std::span<const std::byte> Packet) noexcept
        -> bool
    {
        InitialPlaintext Plaintext{};
        if (!DecryptInitialFrames(Packet, Plaintext))
        {
            return false;
        }
        if (Version_ == 0U)
        {
            Version_ = Plaintext.Version;
        }

        const auto Frames = std::span<const std::uint8_t>(Plaintext.Bytes.data(), Plaintext.Length);
        std::size_t FramePos = 0;
        bool FoundCrypto = false;
        while (FramePos < Frames.size())
        {
            const auto FrameType = Frames[FramePos++];
            if (FrameType == 0x00U || FrameType == 0x01U)
            {
                continue;
            }
            if (FrameType == 0x02U || FrameType == 0x03U)
            {
                if (!SkipAckFrame(Frames, FramePos, FrameType == 0x03U))
                {
                    break;
                }
                continue;
            }
            if (FrameType == 0x06U)
            {
                std::uint64_t CryptoOffset = 0;
                std::uint64_t CryptoLen = 0;
                if (!ReadVarInt(Frames, FramePos, CryptoOffset) ||
                    !ReadVarInt(Frames, FramePos, CryptoLen) ||
                    CryptoLen > Frames.size() - FramePos)
                {
                    break;
                }
                FoundCrypto = true;
                if (CryptoOffset < Capacity && CryptoLen > 0U)
                {
                    const auto CopyLen = (std::min)(static_cast<std::size_t>(CryptoLen),
                        Capacity - static_cast<std::size_t>(CryptoOffset));
                    std::memcpy(Buffer_.data() + static_cast<std::size_t>(CryptoOffset),
                        Frames.data() + FramePos, CopyLen);
                    RecordRange(static_cast<std::size_t>(CryptoOffset),
                        static_cast<std::size_t>(CryptoOffset) + CopyLen);
                }
                FramePos += static_cast<std::size_t>(CryptoLen);
                continue;
            }
            break;
        }
        return FoundCrypto;
    }

    auto QuicInitialAssembler::TryParseHello(QuicInitialHello& Output) const noexcept
        -> bool
    {
        Output = {};
        if (ContiguousLen_ < 42U)
        {
            return false;
        }
        const auto View = std::span<const std::uint8_t>(Buffer_.data(), ContiguousLen_);
        if (!ParseClientHelloFromCrypto(View, Output))
        {
            return false;
        }
        Output.Version = Version_;
        return true;
    }

} // namespace Prism::Boundary
