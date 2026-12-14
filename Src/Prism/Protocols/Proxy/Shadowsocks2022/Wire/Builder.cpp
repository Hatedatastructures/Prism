/**
 * @file Builder.cpp
 * @brief Shadowsocks 2022 分块与 UDP 构建与解析实现。
 */

#include <Prism/Protocols/Common/Address.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Chunk.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Request.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Response.hpp>

#include <openssl/aead.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace Prism::Shadowsocks2022
{
    namespace detail
    {
        [[nodiscard]] auto ValidAeadInput(const AeadInput& Input) noexcept
            -> bool
        {
            constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
            return Input.Key.size() == AesKeyLen && Input.Nonce.size() == AesNonceLen &&
                Input.Data.size() <= MaxInt;
        }

        auto IncNonce(std::span<std::uint8_t> Nonce)
            -> void
        {
            for (std::size_t Index = 0; Index < Nonce.size(); ++Index)
            {
                ++Nonce[Index];
                if (Nonce[Index] != 0)
                {
                    break;
                }
            }
        }

        [[nodiscard]] auto AeadSealSpan(const AeadInput Input, const std::span<const std::uint8_t> Aad,
            std::span<std::uint8_t> Out) noexcept
            -> bool
        {
            constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
            if (!ValidAeadInput(Input) || Aad.size() > MaxInt ||
                Input.Data.size() > (std::numeric_limits<std::size_t>::max)() - AeadTagLen ||
                Out.size() != Input.Data.size() + AeadTagLen)
            {
                return false;
            }
            EVP_AEAD_CTX Ctx;
            EVP_AEAD_CTX_zero(&Ctx);
            if (!EVP_AEAD_CTX_init(&Ctx, EVP_aead_aes_128_gcm(), Input.Key.data(), Input.Key.size(),
                    AeadTagLen, nullptr))
            {
                return false;
            }
            std::size_t OutLen = 0;
            const auto Ok =
                EVP_AEAD_CTX_seal(&Ctx, Out.data(), &OutLen, Out.size(), Input.Nonce.data(),
                    Input.Nonce.size(), Input.Data.data(), Input.Data.size(), Aad.data(), Aad.size()) == 1 &&
                OutLen == Out.size();
            EVP_AEAD_CTX_cleanup(&Ctx);
            return Ok;
        }

        [[nodiscard]] auto AeadOpenSpan(const AeadInput Input, const std::span<const std::uint8_t> Aad,
            std::span<std::uint8_t> Out) noexcept
            -> bool
        {
            constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
            if (Input.Data.size() < AeadTagLen || Aad.size() > MaxInt)
            {
                return false;
            }
            const auto CipherLen = Input.Data.size() - AeadTagLen;
            if (Out.size() != CipherLen ||
                !ValidAeadInput(AeadInput{Input.Key, Input.Nonce, Input.Data.first(CipherLen)}))
            {
                return false;
            }
            EVP_AEAD_CTX Ctx;
            EVP_AEAD_CTX_zero(&Ctx);
            if (!EVP_AEAD_CTX_init(&Ctx, EVP_aead_aes_128_gcm(), Input.Key.data(), Input.Key.size(),
                    AeadTagLen, nullptr))
            {
                return false;
            }
            std::uint8_t EmptyOut = 0;
            auto* OutPtr = Out.data();
            if (Out.empty())
            {
                OutPtr = &EmptyOut;
            }
            std::size_t OutLen = 0;
            const auto Ok =
                EVP_AEAD_CTX_open(&Ctx, OutPtr, &OutLen, Out.size(), Input.Nonce.data(), Input.Nonce.size(),
                    Input.Data.data(), Input.Data.size(), Aad.data(), Aad.size()) == 1 &&
                OutLen == CipherLen;
            EVP_AEAD_CTX_cleanup(&Ctx);
            return Ok;
        }

        [[nodiscard]] auto AeadSeal(const AeadInput Input)
            -> std::vector<std::uint8_t>
        {
            std::vector<std::uint8_t> Out;
            (void)AeadSeal(Input, Out);
            return Out;
        }

        [[nodiscard]] auto AeadOpen(const AeadInput Input)
            -> std::vector<std::uint8_t>
        {
            std::vector<std::uint8_t> Out;
            (void)AeadOpen(Input, Out);
            return Out;
        }

        [[nodiscard]] auto CryptSeparate(std::span<const std::uint8_t> Key,
            std::span<const std::uint8_t, SeparateHdrLen> Input, bool Encrypt)
            -> std::optional<std::array<std::uint8_t, SeparateHdrLen>>
        {
            const auto Cached = MakeSeparateAesKey(Key, Encrypt);
            return CryptSeparateCached(Cached, Input, Encrypt);
        }

        /**
         * @brief 为独立报头构造 AES 加密或解密密钥表。
         * @param Key 同步借用的密钥字节。
         * @param Encrypt 为 true 时生成加密密钥表，否则生成解密密钥表。
         * @return 密钥长度和生成结果有效时返回有效密钥表，否则返回无效状态。
         */
        [[nodiscard]] auto MakeSeparateAesKey(std::span<const std::uint8_t> Key, bool Encrypt)
            -> SeparateAesKey
        {
            SeparateAesKey Result;
            if (Key.size() != AeadKeyLen)
            {
                return Result;
            }
            int Ok;
            if (Encrypt)
            {
                Ok = AES_set_encrypt_key(Key.data(), 128, &Result.Rounds);
            }
            else
            {
                Ok = AES_set_decrypt_key(Key.data(), 128, &Result.Rounds);
            }
            if (Ok != 0)
            {
                return Result;
            }
            Result.Valid = true;
            return Result;
        }

        [[nodiscard]] auto CryptSeparateCached(const SeparateAesKey& Cached,
            std::span<const std::uint8_t, SeparateHdrLen> Input, bool Encrypt)
            -> std::optional<std::array<std::uint8_t, SeparateHdrLen>>
        {
            if (!Cached.Valid)
            {
                return std::nullopt;
            }
            std::array<std::uint8_t, SeparateHdrLen> Output{};
            if (Encrypt)
            {
                AES_encrypt(Input.data(), Output.data(), &Cached.Rounds);
            }
            else
            {
                AES_decrypt(Input.data(), Output.data(), &Cached.Rounds);
            }
            return Output;
        }

        [[nodiscard]] auto UdpSeal(const UdpSealInput& Input)
            -> std::vector<std::uint8_t>
        {
            constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
            if (Input.plain.size() > MaxInt)
            {
                return {};
            }
            std::vector<std::uint8_t> Output(Input.plain.size() + AeadTagLen);
            if (!AeadSealSpan(AeadInput{Input.key, Input.Nonce, Input.plain}, Input.aad, Output))
            {
                return {};
            }
            return Output;
        }

        [[nodiscard]] auto UdpOpen(const UdpOpenInput& Input)
            -> std::optional<std::vector<std::uint8_t>>
        {
            if (Input.cipher.size() < AeadTagLen)
            {
                return std::nullopt;
            }
            std::vector<std::uint8_t> Output(Input.cipher.size() - AeadTagLen);
            if (!AeadOpenSpan(AeadInput{Input.key, Input.Nonce, Input.cipher}, Input.aad, Output))
            {
                return std::nullopt;
            }
            return Output;
        }

        [[nodiscard]] auto DecodeSeparateHeader(std::span<const std::uint8_t> SessionKey,
            std::span<const std::uint8_t> Packet, UdpParseState& State)
            -> Error
        {
            if (SessionKey.size() != AeadKeyLen ||
                Packet.size() < SeparateHdrLen + 1 + UdpTsLen + 1 + 2 + AeadTagLen)
                return Error::BadLength;
            const auto Separate = Packet.first(SeparateHdrLen);
            const auto SeparatePlain = detail::CryptSeparate(SessionKey,
                std::span<const std::uint8_t, SeparateHdrLen>(Separate), false);
            if (!SeparatePlain)
                return Error::BadAuth;
            std::memcpy(State.SessionId.data(), SeparatePlain->data(), SessionIdLen);
            for (std::size_t I = 0; I < PacketIdLen; ++I)
                State.PacketId = (State.PacketId << 8) | SeparatePlain->at(SessionIdLen + I);
            std::memcpy(State.Nonce.data(), SeparatePlain->data() + SessionIdLen / 2, SessionIdLen / 2);
            std::memcpy(State.Nonce.data() + SessionIdLen / 2, SeparatePlain->data() + SessionIdLen,
                PacketIdLen);
            return Error::None;
        }

        [[nodiscard]] auto DecodeSeparateHeaderCached(const SeparateHeaderDecodeInput<>& Input,
            UdpParseState& State)
            -> Error
        {
            const auto SessionKey = Input.SessionKey;
            const auto CachedKey = Input.CachedKey;
            const auto Packet = Input.Packet;
            if (CachedKey == nullptr || !CachedKey->Valid)
            {
                return DecodeSeparateHeader(SessionKey, Packet, State);
            }
            if (SessionKey.size() != AeadKeyLen ||
                Packet.size() < SeparateHdrLen + 1 + UdpTsLen + 1 + 2 + AeadTagLen)
                return Error::BadLength;
            const auto Separate = Packet.first(SeparateHdrLen);
            const auto SeparatePlain = detail::CryptSeparateCached(*CachedKey,
                std::span<const std::uint8_t, SeparateHdrLen>(Separate), false);
            if (!SeparatePlain)
                return Error::BadAuth;
            std::memcpy(State.SessionId.data(), SeparatePlain->data(), SessionIdLen);
            for (std::size_t I = 0; I < PacketIdLen; ++I)
                State.PacketId = (State.PacketId << 8) | SeparatePlain->at(SessionIdLen + I);
            std::memcpy(State.Nonce.data(), SeparatePlain->data() + SessionIdLen / 2, SessionIdLen / 2);
            std::memcpy(State.Nonce.data() + SessionIdLen / 2, SeparatePlain->data() + SessionIdLen,
                PacketIdLen);
            return Error::None;
        }

        [[nodiscard]] auto OpenUdpBody(const UdpParseInput& Input, std::span<const std::uint8_t> Packet,
            UdpParseState& State)
            -> Error
        {
            // 按会话复用 AEAD 时跳过逐包 BLAKE3 派生与 EVP key schedule；
            // 密钥身份由调用方的会话缓存一致性保证，nonce 仍逐包显式传入。
            if (Input.SessionAead)
            {
                State.Body.resize(Packet.size() - SeparateHdrLen - AeadTagLen);
                const auto Opened =
                    Input.SessionAead->Open(Prism::Crypto::OpenInput{std::span<std::uint8_t>(State.Body),
                        Packet.subspan(SeparateHdrLen), std::span<const std::uint8_t>(State.Nonce), {}});
                if (Opened != Prism::Fault::Code::Success)
                    return Error::BadAuth;
                return Error::None;
            }
            const auto Subkey = Prism::Shadowsocks2022::SessionKey(Input.SessionKey,
                std::span<const std::uint8_t>(State.SessionId), AeadKeyLen);
            if (Input.DerivedSubkey)
            {
                *Input.DerivedSubkey = Subkey;
            }
            State.Body.resize(Packet.size() - SeparateHdrLen - AeadTagLen);
            if (!detail::AeadOpenSpan(detail::AeadInput{Subkey, State.Nonce, Packet.subspan(SeparateHdrLen)},
                    {}, std::span<std::uint8_t>(State.Body)))
            {
                State.Body.clear();
                return Error::BadAuth;
            }
            return Error::None;
        }

        /**
         * @brief 校验已解密的 UDP 报文类型、时间戳和填充。
         * @param Input 同步借用的时间窗口及可选远端会话 ID 输出。
         * @param[in,out] State 读取报文并更新类型、时间戳和解析偏移。
         * @return 校验通过返回 None；长度或内容无效时返回对应错误。
         * @note 失败时输出和解析状态可能已部分更新。
         */
        [[nodiscard]] auto ValidateUdpBody(const UdpParseInput& Input, UdpParseState& State)
            -> Error
        {
            if (State.Body.size() < 1 + UdpTsLen + 2)
                return Error::BadLength;
            State.Type = State.Body[0];
            if (State.Type != HeaderTypeClient && State.Type != HeaderTypeServer)
                return Error::BadMessage;
            for (std::size_t I = 0; I < UdpTsLen; ++I)
                State.Timestamp = (State.Timestamp << 8) | State.Body[1 + I];
            std::uint64_t Now;
            if (Input.Now != 0)
            {
                Now = Input.Now;
            }
            else
            {
                Now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                        .count());
            }
            std::uint64_t Difference;
            if (Now >= State.Timestamp)
            {
                Difference = Now - State.Timestamp;
            }
            else
            {
                Difference = State.Timestamp - Now;
            }
            if (Difference > (std::min)(Input.TimeWindow, MaxTimestampSkewSeconds))
                return Error::BadMessage;

            // SIP022 / sing-shadowsocks 的权威顺序：server 帧先携带 client session id。
            State.Offset = 1 + UdpTsLen;
            if (State.Type == HeaderTypeServer)
            {
                if (State.Body.size() - State.Offset < SessionIdLen)
                    return Error::BadLength;
                if (Input.RemoteSessionId)
                    std::memcpy(Input.RemoteSessionId->data(), State.Body.data() + State.Offset,
                        SessionIdLen);
                State.Offset += SessionIdLen;
            }
            if (State.Body.size() - State.Offset < 2)
                return Error::BadLength;
            const auto PaddingLength =
                (static_cast<std::size_t>(State.Body[State.Offset]) << 8) | State.Body[State.Offset + 1];
            State.Offset += 2;
            if (State.Body.size() - State.Offset < PaddingLength)
                return Error::BadLength;
            State.Offset += PaddingLength;
            return Error::None;
        }

        [[nodiscard]] auto ParseUdpAddressPayload(const UdpParseInput& Input, UdpParseState& State)
            -> Error
        {
            std::size_t Consumed = 0;
            const auto AddressError = ParseAddress(
                std::span<const std::uint8_t>(State.Body).subspan(State.Offset), *Input.Target, Consumed);
            if (AddressError != Error::None)
                return AddressError;
            State.Offset += Consumed;
            const auto PayloadLength = State.Body.size() - State.Offset;
            if (PayloadLength > MaxUdpPayload)
                return Error::BadLength;
            Input.Payload->assign(State.Body.begin() + static_cast<std::ptrdiff_t>(State.Offset),
                State.Body.end());
            return Error::None;
        }

    } // namespace detail

    ChunkCodec::ChunkCodec(std::span<const std::uint8_t> Key, std::size_t StartNonce)
    {
        if (Key.size() <= Key_.size())
        {
            std::memcpy(Key_.data(), Key.data(), Key.size());
            KeyLen_ = static_cast<std::uint8_t>(Key.size());
        }
        for (std::size_t I = 0; I < StartNonce; ++I)
        {
            detail::IncNonce12(Nonce_);
        }
    }

    auto ChunkCodec::Context()
        -> Prism::Crypto::AeadContext*
    {
        if (KeyLen_ != detail::AesKeyLen)
        {
            return nullptr;
        }
        if (!Context_)
        {
            try
            {
                Context_.emplace(Prism::Crypto::AeadCipher::Aes128Gcm, Key());
            }
            catch (const std::bad_alloc&)
            {
                return nullptr;
            }
        }
        return &*Context_;
    }

    auto ChunkCodec::OpenBlock(std::span<const std::uint8_t> Data, std::span<std::uint8_t> Out)
        -> bool
    {
        if (Data.size() < AeadTagLen || Out.size() != Data.size() - AeadTagLen ||
            !detail::ValidAeadInput(detail::AeadInput{Key(), Nonce_, Data.first(Out.size())}))
        {
            return false;
        }
        auto* Cipher = Context();
        return Cipher &&
            Cipher->Open(Prism::Crypto::OpenInput{Out, Data, Nonce_, {}}) == Prism::Fault::Code::Success;
    }

    [[nodiscard]] auto ChunkCodec::Seal(std::span<const std::uint8_t> Plain)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Out;
        (void)Seal(Plain, Out);
        return Out;
    }

    [[nodiscard]] auto ChunkCodec::OpenLen(std::span<const std::uint8_t> Head)
        -> std::optional<std::size_t>
    {
        const auto StartNonce = Nonce_;
        if (Head.size() < LenBlockSize)
        {
            return std::nullopt;
        }
        std::array<std::uint8_t, 2> LenPlain{};
        if (!OpenBlock(Head.first(LenBlockSize), std::span<std::uint8_t>(LenPlain)))
        {
            return std::nullopt;
        }
        detail::IncNonce(Nonce_);
        const auto N = static_cast<std::size_t>(LenPlain[0]) << 8 | LenPlain[1];
        if (N > MaxChunkSize)
        {
            Nonce_ = StartNonce;
            return std::nullopt;
        }
        return N;
    }

    [[nodiscard]] auto ChunkCodec::OpenPayload(std::span<const std::uint8_t> Data)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Out;
        (void)OpenPayload(Data, Out);
        return Out;
    }

    [[nodiscard]] auto ChunkCodec::Open(std::span<const std::uint8_t> Data, std::size_t& Consumed)
        -> std::vector<std::uint8_t>
    {
        Consumed = 0;
        const auto StartNonce = Nonce_;
        auto Len = OpenLen(Data);
        if (!Len)
        {
            Nonce_ = StartNonce;
            return {};
        }
        if (Data.size() < LenBlockSize + *Len + AeadTagLen)
        {
            Nonce_ = StartNonce;
            return {};
        }
        if (*Len == 0)
        {
            if (!OpenPayloadTo(Data.subspan(LenBlockSize, AeadTagLen), {}))
            {
                Nonce_ = StartNonce;
                return {};
            }
            Consumed = LenBlockSize + AeadTagLen;
            return {};
        }
        auto Body = OpenPayload(Data.subspan(LenBlockSize, *Len + AeadTagLen));
        if (Body.empty())
        {
            Nonce_ = StartNonce;
            return {};
        }
        Consumed = LenBlockSize + *Len + AeadTagLen;
        return Body;
    }

    [[nodiscard]] auto ChunkCodec::SealRaw(std::span<const std::uint8_t> Plain)
        -> std::vector<std::uint8_t>
    {
        if (!detail::ValidAeadInput(detail::AeadInput{Key(), Nonce_, Plain}) ||
            Plain.size() > (std::numeric_limits<std::size_t>::max)() - AeadTagLen)
        {
            return {};
        }
        auto* Cipher = Context();
        if (!Cipher)
        {
            return {};
        }
        std::vector<std::uint8_t> Out(Plain.size() + AeadTagLen);
        if (Cipher->Seal(Prism::Crypto::SealInput{Out, Plain, Nonce_, {}}) != Prism::Fault::Code::Success)
        {
            return {};
        }
        detail::IncNonce(Nonce_);
        return Out;
    }

    [[nodiscard]] auto ChunkCodec::OpenRaw(std::span<const std::uint8_t> Data)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Out;
        (void)OpenRaw(Data, Out);
        return Out;
    }

    [[nodiscard]] auto ParseFixedHeader(std::uint8_t Type, std::uint64_t TimeSec, std::uint16_t VarLen)
        -> std::array<std::uint8_t, FixedHdrPlain>
    {
        std::array<std::uint8_t, FixedHdrPlain> Output{};
        Output[0] = Type;
        for (std::size_t I = 0; I < 8; ++I)
        {
            Output[1 + I] = static_cast<std::uint8_t>((TimeSec >> (56 - I * 8)) & 0xFF);
        }
        Output[9] = static_cast<std::uint8_t>((VarLen >> 8) & 0xFF);
        Output[10] = static_cast<std::uint8_t>(VarLen & 0xFF);
        return Output;
    }

    [[nodiscard]] auto ParseFixedHeader(std::span<const std::uint8_t> Data, FixedHeader& Output)
        -> Error
    {
        if (Data.size() < FixedHdrPlain)
        {
            return Error::NeedMore;
        }
        Output.Type = Data[0];
        Output.TimeSec = 0;
        for (std::size_t I = 0; I < 8; ++I)
        {
            Output.TimeSec = (Output.TimeSec << 8) | Data[1 + I];
        }
        Output.VarLen = static_cast<std::uint16_t>(Data[9]) << 8 | Data[10];
        return Error::None;
    }

    [[nodiscard]] auto EncodeAddress(const Address& AddressValue)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        if (!EncodeAddress(AddressValue, Output))
        {
            return {};
        }
        return Output;
    }

    [[nodiscard]] auto ParseAddress(std::span<const std::uint8_t> Data, Address& Output, std::size_t& Offset)
        -> Error
    {
        if (Offset >= Data.size())
        {
            return Error::NeedMore;
        }
        Output.Type = static_cast<AddressType>(Data[Offset++]);
        switch (Output.Type)
        {
        case AddressType::Ipv4: {
            if (Data.size() - Offset < 4)
            {
                return Error::NeedMore;
            }
            Prism::Protocol::Common::FormatIpv4(std::span<const std::uint8_t, 4>(Data.data() + Offset, 4),
                Output.Host);
            Offset += 4;
            break;
        }
        case AddressType::Ipv6: {
            if (Data.size() - Offset < 16)
            {
                return Error::NeedMore;
            }
            Output.Host.assign(reinterpret_cast<const char*>(Data.data() + Offset), 16);
            Offset += 16;
            break;
        }
        case AddressType::Domain: {
            if (Offset >= Data.size())
            {
                return Error::NeedMore;
            }
            const auto Length = Data[Offset++];
            if (Length == 0)
            {
                return Error::BadAddress;
            }
            if (Data.size() - Offset < Length)
            {
                return Error::NeedMore;
            }
            Output.Host.assign(reinterpret_cast<const char*>(Data.data() + Offset), Length);
            Offset += Length;
            break;
        }
        default:
            return Error::BadAddress;
        }
        if (Data.size() - Offset < 2)
        {
            return Error::NeedMore;
        }
        Output.Port = static_cast<std::uint16_t>(Data[Offset]) << 8 | Data[Offset + 1];
        Offset += 2;
        return Error::None;
    }

    [[nodiscard]] auto BuildVarHeader(const Address& AddressValue, std::uint16_t PaddingLength,
        std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>
    {
        auto Output = EncodeAddress(AddressValue);
        if (Output.empty())
        {
            return {};
        }
        constexpr auto MaxVarHeaderLength = (std::numeric_limits<std::uint16_t>::max)();
        if (PaddingLength > MaxVarHeaderLength - 2 ||
            Output.size() > MaxVarHeaderLength - 2 - PaddingLength ||
            Payload.size() > MaxVarHeaderLength - 2 - PaddingLength - Output.size())
        {
            return {};
        }
        Output.push_back(static_cast<std::uint8_t>((PaddingLength >> 8) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>(PaddingLength & 0xFF));
        for (std::uint16_t I = 0; I < PaddingLength; ++I)
        {
            Output.push_back(0);
        }
        Output.insert(Output.end(), Payload.begin(), Payload.end());
        return Output;
    }

    [[nodiscard]] auto ParseVarHeader(std::span<const std::uint8_t> Data, Address& Output,
        std::span<const std::uint8_t>& Payload)
        -> Error
    {
        if (Data.size() < 2)
        {
            return Error::NeedMore;
        }
        std::size_t Off = 0;
        const auto AddressError = ParseAddress(Data, Output, Off);
        if (AddressError != Error::None)
        {
            return AddressError;
        }
        if (Data.size() - Off < 2)
        {
            return Error::NeedMore;
        }
        const auto PaddingLength = static_cast<std::size_t>(Data[Off]) << 8 | Data[Off + 1];
        Off += 2;
        if (Data.size() - Off < PaddingLength)
        {
            return Error::NeedMore;
        }
        Off += PaddingLength;
        Payload = Data.subspan(Off);
        return Error::None;
    }

    [[nodiscard]] auto BuildUdpPacket(const UdpBuildInput& Input)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Output;
        if (!BuildUdpPacket(Input, Output))
        {
            return {};
        }
        return Output;
    }

    [[nodiscard]] auto detail::ParseDecodedUdpPacket(const UdpParseInput& Input, UdpParseState& State)
        -> Error
    {
        if (!Input.Target || !Input.Payload)
            return Error::BadLength;
        Input.Payload->clear();
        if (Input.Packet.size() < MinUdpPacketSize || Input.Packet.size() > MaxUdpPacketSize)
        {
            return Error::BadLength;
        }
        auto ErrorValue = detail::OpenUdpBody(Input, Input.Packet, State);
        if (ErrorValue != Error::None)
            return ErrorValue;
        ErrorValue = detail::ValidateUdpBody(Input, State);
        if (ErrorValue != Error::None)
            return ErrorValue;
        ErrorValue = detail::ParseUdpAddressPayload(Input, State);
        if (ErrorValue != Error::None)
            return ErrorValue;
        if (Input.SessionId)
            std::memcpy(Input.SessionId->data(), State.SessionId.data(), SessionIdLen);
        if (Input.PacketId)
            *Input.PacketId = State.PacketId;
        if (Input.HeaderType)
            *Input.HeaderType = State.Type;
        if (Input.Timestamp)
            *Input.Timestamp = State.Timestamp;
        return Error::None;
    }

    [[nodiscard]] auto ParseUdpPacket(const UdpParseInput& Input)
        -> Error
    {
        if (!Input.Target || !Input.Payload)
            return Error::BadLength;
        Input.Payload->clear();
        if (Input.Packet.size() < MinUdpPacketSize || Input.Packet.size() > MaxUdpPacketSize)
            return Error::BadLength;
        detail::UdpParseState State;
        const auto ErrorValue = detail::DecodeSeparateHeaderCached(
            detail::SeparateHeaderDecodeInput<>{Input.SessionKey, Input.HeaderKey, Input.Packet}, State);
        if (ErrorValue != Error::None)
            return ErrorValue;
        return detail::ParseDecodedUdpPacket(Input, State);
    }

} // namespace Prism::Shadowsocks2022
