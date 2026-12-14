/**
 * @file Auth.cpp
 * @brief VMess 认证与加密构建与解析实现。
 */

#include <Prism/Infra/Crypto/Hkdf.hpp>
#include <Prism/Infra/Crypto/Random.hpp>
#include <Prism/Infra/Text/Hex.hpp>
#include <Prism/Protocols/Common/Provider/UuidPicker.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Crypto.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Id.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Kdf.hpp>

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <limits>
#include <vector>

namespace Prism::Vmess
{
    namespace Detail
    {
        struct KdfPads final
        {
            std::span<const std::array<std::uint8_t, 64>> Ipads;
            std::span<const std::array<std::uint8_t, 64>> Opads;
        };

        [[nodiscard]] auto EvalKdfLevel(const KdfPads& Pads, const std::size_t Level,
            std::span<const std::uint8_t> Message)
            -> std::array<std::uint8_t, 32>
        {
            if (Level == 0U)
            {
                return detail::HmacSha256(detail::AsBytes(KdfInnerMarker), Message);
            }
            const auto& Ipad = Pads.Ipads[Level - 1U];
            const auto& Opad = Pads.Opads[Level - 1U];
            std::array<std::uint8_t, 32> Inner{};
            const auto Needed = 64U + Message.size();
            if (Needed <= 320U)
            {
                std::array<std::uint8_t, 320U> InnerIn;
                std::memcpy(InnerIn.data(), Ipad.data(), 64U);
                if (!Message.empty())
                {
                    std::memcpy(InnerIn.data() + 64U, Message.data(), Message.size());
                }
                Inner = EvalKdfLevel(Pads, Level - 1U,
                    std::span<const std::uint8_t>(InnerIn.data(), Needed));
            }
            else
            {
                std::vector<std::uint8_t> InnerIn(Needed);
                std::memcpy(InnerIn.data(), Ipad.data(), 64U);
                std::memcpy(InnerIn.data() + 64U, Message.data(), Message.size());
                Inner = EvalKdfLevel(Pads, Level - 1U, InnerIn);
            }
            std::array<std::uint8_t, 64U + 32U> OuterIn;
            std::memcpy(OuterIn.data(), Opad.data(), 64U);
            std::memcpy(OuterIn.data() + 64U, Inner.data(), 32U);
            return EvalKdfLevel(Pads, Level - 1U, OuterIn);
        }

        [[nodiscard]] auto EvalKdf(std::span<const std::uint8_t> Key,
            std::span<const std::span<const std::uint8_t>> Paths)
            -> std::array<std::uint8_t, 32>
        {
            if (Paths.size() <= 4U)
            {
                std::array<std::array<std::uint8_t, 64>, 4> Ipads{};
                std::array<std::array<std::uint8_t, 64>, 4> Opads{};
                for (std::size_t I = 0; I < Paths.size(); ++I)
                {
                    Ipads[I] = detail::XorPad(Paths[I], 0x36);
                    Opads[I] = detail::XorPad(Paths[I], 0x5C);
                }
                const KdfPads Pads{
                    std::span<const std::array<std::uint8_t, 64>>(Ipads.data(), Paths.size()),
                    std::span<const std::array<std::uint8_t, 64>>(Opads.data(), Paths.size())};
                return EvalKdfLevel(Pads, Paths.size(), Key);
            }
            std::vector<std::array<std::uint8_t, 64>> Ipads(Paths.size());
            std::vector<std::array<std::uint8_t, 64>> Opads(Paths.size());
            for (std::size_t I = 0; I < Paths.size(); ++I)
            {
                Ipads[I] = detail::XorPad(Paths[I], 0x36);
                Opads[I] = detail::XorPad(Paths[I], 0x5C);
            }
            const KdfPads Pads{Ipads, Opads};
            return EvalKdfLevel(Pads, Paths.size(), Key);
        }
    } // namespace Detail

    namespace detail
    {
        [[nodiscard]] auto HmacSha256(std::span<const std::uint8_t> Key, std::span<const std::uint8_t> Data)
            -> std::array<std::uint8_t, 32>
        {
            return Prism::Crypto::HmacSha256(Key, Data).value_or(std::array<std::uint8_t, 32>{});
        }

        [[nodiscard]] auto Md5(std::span<const std::uint8_t> Data)
            -> std::array<std::uint8_t, 16>
        {
            std::array<std::uint8_t, 16> Output{};
            unsigned int Len = 0;
            EVP_Digest(Data.data(), Data.size(), Output.data(), &Len, EVP_md5(), nullptr);
            return Output;
        }

        [[nodiscard]] auto Sha256(std::span<const std::uint8_t> Data)
            -> std::array<std::uint8_t, 32>
        {
            return Prism::Crypto::Sha256(Data).value_or(std::array<std::uint8_t, 32>{});
        }

        [[nodiscard]] auto XorPad(std::span<const std::uint8_t> Path, std::uint8_t Mask)
            -> std::array<std::uint8_t, 64>
        {
            std::array<std::uint8_t, 64> Output{};
            const auto Count = std::min(Path.size(), Output.size());
            std::copy(Path.begin(), Path.begin() + static_cast<std::ptrdiff_t>(Count), Output.begin());
            for (auto& Byte : Output)
            {
                Byte ^= Mask;
            }
            return Output;
        }

        [[nodiscard]] auto ValidAesGcmInput(const SealInput& Input) noexcept
            -> bool
        {
            constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
            return Input.Key.size() == 16 && Input.Nonce.size() == 12 && Input.Plain.size() <= MaxInt &&
                Input.Aad.size() <= MaxInt;
        }

        [[nodiscard]] auto ValidAesGcmInput(const OpenInput& Input) noexcept
            -> bool
        {
            constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
            return Input.Key.size() == 16 && Input.Nonce.size() == 12 && Input.Cipher.size() <= MaxInt &&
                Input.Aad.size() <= MaxInt;
        }

        [[nodiscard]] auto AesGcmSeal(const SealInput& Input)
            -> std::vector<std::uint8_t>
        {
            if (!ValidAesGcmInput(Input))
            {
                return {};
            }
            std::vector<std::uint8_t> Output(Input.Plain.size() + 16);
            EVP_AEAD_CTX Context{};
            if (EVP_AEAD_CTX_init(&Context, EVP_aead_aes_128_gcm(), Input.Key.data(), Input.Key.size(), 16,
                    nullptr) != 1)
            {
                return {};
            }
            std::size_t OutLen = 0;
            const bool Ok = EVP_AEAD_CTX_seal(&Context, Output.data(), &OutLen, Output.size(),
                                Input.Nonce.data(), Input.Nonce.size(), Input.Plain.data(),
                                Input.Plain.size(), Input.Aad.data(), Input.Aad.size()) == 1;
            EVP_AEAD_CTX_cleanup(&Context);
            if (!Ok || OutLen != Input.Plain.size() + 16)
            {
                return {};
            }
            Output.resize(OutLen);
            return Output;
        }

        [[nodiscard]] auto AesGcmOpen(const OpenInput& Input)
            -> std::vector<std::uint8_t>
        {
            if (Input.Cipher.size() < 16)
            {
                return {};
            }
            const auto CipherLen = Input.Cipher.size() - 16;
            const OpenInput ValidInput{Input.Key, Input.Nonce,
                std::span<const std::uint8_t>(Input.Cipher).subspan(0, CipherLen), Input.Aad};
            if (!ValidAesGcmInput(ValidInput))
            {
                return {};
            }
            std::vector<std::uint8_t> Output(CipherLen);
            EVP_AEAD_CTX Context{};
            if (EVP_AEAD_CTX_init(&Context, EVP_aead_aes_128_gcm(), Input.Key.data(), Input.Key.size(), 16,
                    nullptr) != 1)
            {
                return {};
            }
            std::size_t OutLen = 0;
            std::array<std::uint8_t, 1> Dummy{};
            std::uint8_t* OutPtr = Dummy.data();
            if (!Output.empty())
            {
                OutPtr = Output.data();
            }
            const bool Ok = EVP_AEAD_CTX_open(&Context, OutPtr, &OutLen, CipherLen, Input.Nonce.data(),
                                Input.Nonce.size(), Input.Cipher.data(), Input.Cipher.size(),
                                Input.Aad.data(), Input.Aad.size()) == 1;
            EVP_AEAD_CTX_cleanup(&Context);
            if (!Ok || OutLen != CipherLen)
            {
                return {};
            }
            Output.resize(OutLen);
            return Output;
        }

        [[nodiscard]] auto Fnv1a32(std::span<const std::uint8_t> Data)
            -> std::uint32_t
        {
            std::uint32_t H = 0x811C9DC5;
            for (const auto Byte : Data)
            {
                H ^= Byte;
                H *= 0x01000193;
            }
            return H;
        }

        [[nodiscard]] auto AesEcbEncrypt(std::span<const std::uint8_t, 16> Key,
            std::span<const std::uint8_t, 16> Plain)
            -> std::array<std::uint8_t, 16>
        {
            std::array<std::uint8_t, 16> Out{};
            AES_KEY AesKey{};
            if (AES_set_encrypt_key(Key.data(), 128, &AesKey) != 0)
            {
                return {};
            }
            AES_encrypt(Plain.data(), Out.data(), &AesKey);
            return Out;
        }

        [[nodiscard]] auto AesEcbDecrypt(std::span<const std::uint8_t, 16> Key,
            std::span<const std::uint8_t, 16> Cipher)
            -> std::array<std::uint8_t, 16>
        {
            std::array<std::uint8_t, 16> Out{};
            AES_KEY AesKey{};
            if (AES_set_decrypt_key(Key.data(), 128, &AesKey) != 0)
            {
                return {};
            }
            AES_decrypt(Cipher.data(), Out.data(), &AesKey);
            return Out;
        }

        [[nodiscard]] auto HexNibble(const char Character) noexcept
            -> int
        {
            return Prism::Text::HexNibble(Character);
        }

        constexpr auto MakeCrc32Table() noexcept
            -> std::array<std::uint32_t, 256>
        {
            std::array<std::uint32_t, 256> Table{};
            for (std::uint32_t Index = 0; Index < 256U; ++Index)
            {
                std::uint32_t Value = Index;
                for (int Bit = 0; Bit < 8; ++Bit)
                {
                    if ((Value & 1U) != 0U)
                    {
                        Value = (Value >> 1U) ^ 0xEDB88320U;
                    }
                    else
                    {
                        Value >>= 1U;
                    }
                }
                Table[Index] = Value;
            }
            return Table;
        }

        inline constexpr auto Crc32Table = MakeCrc32Table();

        [[nodiscard]] auto Crc32(std::span<const std::uint8_t> Data)
            -> std::uint32_t
        {
            std::uint32_t Crc = 0xFFFFFFFFU;
            for (const auto Byte : Data)
            {
                Crc = Crc32Table[(Crc ^ Byte) & 0xFFU] ^ (Crc >> 8U);
            }
            return Crc ^ 0xFFFFFFFFU;
        }

        [[nodiscard]] auto EncodeTimestamp(std::int64_t Ts)
            -> std::array<std::uint8_t, 8>
        {
            std::array<std::uint8_t, 8> Output{};
            const auto U = static_cast<std::uint64_t>(Ts);
            for (std::size_t I = 0; I < 8; ++I)
            {
                Output[7 - I] = static_cast<std::uint8_t>((U >> (I * 8)) & 0xFF);
            }
            return Output;
        }

    } // namespace detail

    [[nodiscard]] auto CmdKeyFromUuid(std::span<const std::uint8_t, 16> Uuid)
        -> std::array<std::uint8_t, 16>
    {
        struct CmdKeyCacheEntry final
        {
            std::array<std::uint8_t, 16> Uuid{};
            std::array<std::uint8_t, 16> CmdKey{};
            bool Valid{false};
        };
        thread_local std::array<CmdKeyCacheEntry, 8> Cache{};
        thread_local std::size_t NextSlot = 0;
        for (const auto& Entry : Cache)
        {
            if (Entry.Valid && std::memcmp(Entry.Uuid.data(), Uuid.data(), 16U) == 0)
            {
                return Entry.CmdKey;
            }
        }
        std::array<std::uint8_t, 16 + 36> Input{};
        std::copy(Uuid.begin(), Uuid.end(), Input.begin());
        const auto Salt = detail::AsBytes(UuidSalt);
        std::copy(Salt.begin(), Salt.end(), Input.begin() + 16);
        const auto Result = detail::Md5(Input);
        auto& Slot = Cache[NextSlot++ & 7U];
        std::memcpy(Slot.Uuid.data(), Uuid.data(), 16U);
        Slot.CmdKey = Result;
        Slot.Valid = true;
        return Result;
    }

    [[nodiscard]] auto ParseUuid(std::string_view Uuid, std::span<std::uint8_t, 16> Output)
        -> bool
    {
        const auto Parsed = Prism::Protocols::Common::ParseUuid(Uuid);
        if (!Parsed)
        {
            return false;
        }
        std::copy(Parsed->begin(), Parsed->end(), Output.begin());
        return true;
    }

    [[nodiscard]] auto CreateAuthId(std::span<const std::uint8_t, 16> CmdKey, std::int64_t TimeSec,
        std::span<const std::uint8_t, 4> RandomBytes)
        -> std::array<std::uint8_t, 16>
    {
        std::array<std::uint8_t, 16> Plain{};
        const auto Ts = detail::EncodeTimestamp(TimeSec);
        std::copy(Ts.begin(), Ts.end(), Plain.begin());
        std::copy(RandomBytes.begin(), RandomBytes.end(), Plain.begin() + TimestampLen);
        const auto Crc =
            detail::Crc32(std::span<const std::uint8_t>(Plain.data(), TimestampLen + AuthRandomLen));
        for (std::size_t I = 0; I < sizeof(Crc); ++I)
        {
            Plain[TimestampLen + AuthRandomLen + I] =
                static_cast<std::uint8_t>(Crc >> (8 * (sizeof(Crc) - 1 - I)));
        }
        const auto AuthKey = Kdf(CmdKey, KdfAuthId);
        return detail::AesEcbEncrypt(std::span<const std::uint8_t, 16>(AuthKey.data(), 16), Plain);
    }

    [[nodiscard]] auto SealAuthHeader(std::span<const std::uint8_t, 16> CmdKey, const AuthHeaderInput& Input,
        const RandomSource& Source)
        -> std::vector<std::uint8_t>
    {
        if (Input.Body.size() > (std::numeric_limits<std::uint16_t>::max)())
        {
            return {};
        }
        const auto AuthId = CreateAuthId(CmdKey, Input.TimeSec, Input.random);
        std::array<std::uint8_t, 8> Nonce8{};
        bool Filled = false;
        if (Source)
        {
            Filled = Prism::Crypto::FillRandom(std::span<std::uint8_t>(Nonce8), Source).has_value();
        }
        else
        {
            Filled = Prism::Crypto::FillRandom(std::span<std::uint8_t>(Nonce8)).has_value();
        }
        if (!Filled)
        {
            return {};
        }

        std::array<std::uint8_t, 2> LenPlain{static_cast<std::uint8_t>(Input.Body.size() >> 8),
            static_cast<std::uint8_t>(Input.Body.size() & 0xFF)};
        const auto LenKey = Kdf(CmdKey, KdfHeaderLenKey, AuthId, Nonce8);
        const auto LenIv = Kdf(CmdKey, KdfHeaderLenIv, AuthId, Nonce8);
        const auto LenEnc =
            detail::AesGcmSeal(detail::SealInput{std::span<const std::uint8_t>(LenKey.data(), 16),
                std::span<const std::uint8_t>(LenIv.data(), 12), LenPlain, AuthId});
        if (LenEnc.size() != 18)
        {
            return {};
        }

        const auto HdrKey = Kdf(CmdKey, KdfHeaderKey, AuthId, Nonce8);
        const auto HdrIv = Kdf(CmdKey, KdfHeaderIv, AuthId, Nonce8);
        const auto HdrEnc =
            detail::AesGcmSeal(detail::SealInput{std::span<const std::uint8_t>(HdrKey.data(), 16),
                std::span<const std::uint8_t>(HdrIv.data(), 12), Input.Body, AuthId});
        if (HdrEnc.size() != Input.Body.size() + 16)
        {
            return {};
        }

        std::vector<std::uint8_t> Output;
        Output.reserve(16 + LenEnc.size() + 8 + HdrEnc.size());
        Output.insert(Output.end(), AuthId.begin(), AuthId.end());
        Output.insert(Output.end(), LenEnc.begin(), LenEnc.end());
        Output.insert(Output.end(), Nonce8.begin(), Nonce8.end());
        Output.insert(Output.end(), HdrEnc.begin(), HdrEnc.end());
        return Output;
    }

    [[nodiscard]] auto SealAuthHeader(std::span<const std::uint8_t, 16> CmdKey, const AuthHeaderInput& Input)
        -> std::vector<std::uint8_t>
    {
        return SealAuthHeader(CmdKey, Input, {});
    }

    auto ValidateAuthId(std::span<const std::uint8_t, 16> CmdKey, std::span<const std::uint8_t, 16> AuthId)
        -> Error
    {
        struct AuthKeyCacheEntry final
        {
            std::array<std::uint8_t, 16> CmdKey{};
            AES_KEY DecryptKey{};
            bool Valid{false};
        };
        thread_local std::array<AuthKeyCacheEntry, 8> Cache{};
        thread_local std::size_t NextSlot = 0;
        const AES_KEY* CachedKey = nullptr;
        for (const auto& Entry : Cache)
        {
            if (Entry.Valid && std::memcmp(Entry.CmdKey.data(), CmdKey.data(), 16U) == 0)
            {
                CachedKey = &Entry.DecryptKey;
                break;
            }
        }
        if (CachedKey == nullptr)
        {
            const auto AuthKey = Kdf(CmdKey, KdfAuthId);
            auto& Slot = Cache[NextSlot++ & 7U];
            if (AES_set_decrypt_key(AuthKey.data(), 128, &Slot.DecryptKey) != 0)
            {
                return Error::BadAuth;
            }
            std::memcpy(Slot.CmdKey.data(), CmdKey.data(), 16U);
            Slot.Valid = true;
            CachedKey = &Slot.DecryptKey;
        }
        std::array<std::uint8_t, 16> AuthPlain{};
        AES_decrypt(AuthId.data(), AuthPlain.data(), CachedKey);
        const auto ExpectedCrc =
            detail::Crc32(std::span<const std::uint8_t>(AuthPlain.data(), TimestampLen + AuthRandomLen));
        std::uint32_t CrcDifference = 0;
        for (std::size_t I = 0; I < sizeof(ExpectedCrc); ++I)
        {
            const auto ExpectedByte =
                static_cast<std::uint8_t>(ExpectedCrc >> (8 * (sizeof(ExpectedCrc) - 1 - I)));
            CrcDifference |=
                static_cast<std::uint32_t>(AuthPlain[TimestampLen + AuthRandomLen + I] ^ ExpectedByte);
        }
        if (CrcDifference != 0)
        {
            return Error::BadAuth;
        }
        std::uint64_t AuthTimestamp = 0;
        for (std::size_t I = 0; I < TimestampLen; ++I)
        {
            AuthTimestamp = (AuthTimestamp << 8) | AuthPlain[I];
        }
        const auto CurrentTime = std::time(nullptr);
        if (CurrentTime < 0)
        {
            return Error::BadAuth;
        }
        const auto Now = static_cast<std::uint64_t>(CurrentTime);
        const auto Tolerance = static_cast<std::uint64_t>(TimeTolerance);
        std::uint64_t Difference = 0;
        if (Now >= AuthTimestamp)
        {
            Difference = Now - AuthTimestamp;
        }
        else
        {
            Difference = AuthTimestamp - Now;
        }
        if (Difference > Tolerance)
        {
            return Error::BadAuth;
        }
        return Error::None;
    }

    [[nodiscard]] auto OpenAuthHeader(std::span<const std::uint8_t, 16> CmdKey,
        std::span<const std::uint8_t> Header, std::vector<std::uint8_t>& Output)
        -> Error
    {
        constexpr std::size_t AuthIdLength = 16;
        constexpr std::size_t LengthCipherLength = 18;
        constexpr std::size_t NonceLength = 8;
        constexpr std::size_t AeadTagLength = 16;
        constexpr std::size_t MinimumBodyLength = 2;
        constexpr std::size_t BodyOffset = AuthIdLength + LengthCipherLength + NonceLength;
        if (Header.size() < BodyOffset + MinimumBodyLength + AeadTagLength)
        {
            return Error::NeedMore;
        }
        const auto AuthId = Header.first(AuthIdLength);
        if (ValidateAuthId(CmdKey, std::span<const std::uint8_t, 16>(AuthId.data(), 16)) != Error::None)
        {
            return Error::BadAuth;
        }
        const auto LenEnc = Header.subspan(AuthIdLength, LengthCipherLength);
        const auto Nonce8 = Header.subspan(BodyOffset - NonceLength, NonceLength);
        const auto LenKey = Kdf(CmdKey, KdfHeaderLenKey, AuthId, Nonce8);
        const auto LenIv = Kdf(CmdKey, KdfHeaderLenIv, AuthId, Nonce8);
        const auto LenPlain =
            detail::AesGcmOpen(detail::OpenInput{std::span<const std::uint8_t>(LenKey.data(), 16),
                std::span<const std::uint8_t>(LenIv.data(), 12), LenEnc, AuthId});
        if (LenPlain.size() != 2)
        {
            return Error::BadAuth;
        }
        const auto Length = static_cast<std::size_t>(LenPlain[0]) << 8 | LenPlain[1];
        if (Length < MinimumBodyLength)
        {
            return Error::BadMessage;
        }
        if (Header.size() < BodyOffset + Length + AeadTagLength)
        {
            return Error::NeedMore;
        }

        const auto HdrKey = Kdf(CmdKey, KdfHeaderKey, AuthId, Nonce8);
        const auto HdrIv = Kdf(CmdKey, KdfHeaderIv, AuthId, Nonce8);
        const auto Body = detail::AesGcmOpen(detail::OpenInput{
            std::span<const std::uint8_t>(HdrKey.data(), 16), std::span<const std::uint8_t>(HdrIv.data(), 12),
            Header.subspan(BodyOffset, Length + AeadTagLength), AuthId});
        if (Body.empty())
        {
            return Error::BadAuth;
        }
        Output = Body;
        return Error::None;
    }

} // namespace Prism::Vmess
