/**
 * @file Tls13.hpp
 * @brief Reality TLS 1.3 密钥调度与记录层加解密。
 * @details 负责 TLS 1.3 transcript、traffic secret、Finished、AES-128-GCM
 *          record 以及 inner content type 和 padding 的 wire 语义。
 * @note 该头只拥有 TLS 1.3 记录层工具；Reality SessionId 认证位于
 *       SessionId.hpp，X25519/AuthKey 位于 KeyMaterial.hpp。
 */

#pragma once

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <expected>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Utility/Crypto/Hkdf.hpp>
#include <Prism/Foundation/Utility/Crypto/SecretScope.hpp>

namespace Prism::Reality::Detail
{

    /// TLS 1.3 单条记录可承载的最大明文内容。
    inline constexpr std::size_t MaxTlsContentLength = 16U * 1024U;

    /// Reality 记录层拥有的 TLS 1.3 AES-128-GCM 流量密钥。
    struct Tls13Keys final
    {
        std::array<std::uint8_t, 32> MasterSecret{};
        std::array<std::uint8_t, 16> ClientHandshakeKey{};
        std::array<std::uint8_t, 12> ClientHandshakeIv{};
        std::array<std::uint8_t, 16> ServerHandshakeKey{};
        std::array<std::uint8_t, 12> ServerHandshakeIv{};
        std::array<std::uint8_t, 32> ClientFinishedKey{};
        std::array<std::uint8_t, 32> ServerFinishedKey{};
        std::array<std::uint8_t, 16> ClientApplicationKey{};
        std::array<std::uint8_t, 12> ClientApplicationIv{};
        std::array<std::uint8_t, 16> ServerApplicationKey{};
        std::array<std::uint8_t, 12> ServerApplicationIv{};
    };

    /// 解密后的 TLS 1.3 record 内容与 inner content type。
    struct Tls13Plaintext final
    {
        std::uint8_t ContentType{0};
        std::vector<std::uint8_t> Data;
    };

    /// 解密后的 TLS 1.3 record 内容借用调用者缓冲区。
    struct Tls13PlaintextView final
    {
        std::uint8_t ContentType{0};
        std::span<const std::uint8_t> Data;
    };

    /// TLS 1.3 密钥调度输入；所有 span 仅借用至同步返回。
    struct Tls13KeyScheduleInput final
    {
        std::span<const std::uint8_t> SharedSecret;
        std::span<const std::uint8_t> ClientHello;
        std::span<const std::uint8_t> ServerHello;
    };

    /// TLS 1.3 记录密封输入；密钥、IV 和载荷由调用者拥有。
    struct Tls13RecordSealInput final
    {
        std::span<const std::uint8_t> Key;
        std::span<const std::uint8_t, 12> Iv;
        std::uint64_t Sequence{0};
        std::uint8_t ContentType{0};
        std::span<const std::uint8_t> Data;
    };

    /// TLS 1.3 记录打开输入；记录仅借用至同步返回。
    struct Tls13RecordOpenInput final
    {
        std::span<const std::uint8_t> Record;
        std::span<const std::uint8_t> Key;
        std::span<const std::uint8_t, 12> Iv;
        std::uint64_t Sequence{0};
    };

    namespace TlsDetail
    {

        [[nodiscard]] inline auto Tls13Nonce(std::span<const std::uint8_t, 12> Iv,
                                             const std::uint64_t Sequence)
            -> std::array<std::uint8_t, 12>
        {
            std::array<std::uint8_t, 12> Nonce{};
            std::copy(Iv.begin(), Iv.end(), Nonce.begin());
            for (std::size_t Index = 0; Index < sizeof(Sequence); ++Index)
            {
                Nonce[Nonce.size() - 1 - Index] ^=
                    static_cast<std::uint8_t>(Sequence >> (Index * 8));
            }
            return Nonce;
        }

        struct Aes128GcmSealInput final
        {
            std::span<const std::uint8_t> Key;
            std::span<const std::uint8_t, 12> Nonce;
            std::span<const std::uint8_t> AdditionalData;
            std::span<const std::uint8_t> Plaintext;
        };



        [[nodiscard]] inline auto Aes128GcmSealInto(const Aes128GcmSealInput Input,
            const std::span<std::uint8_t> Ciphertext) -> bool
        {
            if (Input.Key.size() != 16 ||
                Input.Plaintext.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()) ||
                Ciphertext.size() != Input.Plaintext.size() + 16U)
            {
                return true;
            }
            // thread_local 复用 EVP 上下文：TLS 1.3 每条 record 的 nonce 唯一且每次调用
            // 都重新 init key+iv，重复 init 不携带跨 record 状态；缓存消除逐帧 ctx new/free。
            thread_local EVP_CIPHER_CTX* CachedSealContext = nullptr;
            if (!CachedSealContext)
            {
                CachedSealContext = EVP_CIPHER_CTX_new();
                if (!CachedSealContext)
                {
                    return true;
                }
            }
            auto *Context = CachedSealContext;
            int Length = 0;
            int Written = 0;
            bool Ok = EVP_EncryptInit_ex(Context, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1;
            if (Ok)
            {
                Ok = EVP_CIPHER_CTX_ctrl(Context, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1;
            }
            if (Ok)
            {
                Ok = EVP_EncryptInit_ex(Context, nullptr, nullptr, Input.Key.data(), Input.Nonce.data()) == 1;
            }
            if (Ok && !Input.AdditionalData.empty())
            {
                Ok = EVP_EncryptUpdate(Context, nullptr, &Length, Input.AdditionalData.data(),
                                       static_cast<int>(Input.AdditionalData.size())) == 1;
            }
            if (Ok && !Input.Plaintext.empty())
            {
                Ok = EVP_EncryptUpdate(Context, Ciphertext.data(), &Written, Input.Plaintext.data(),
                                       static_cast<int>(Input.Plaintext.size())) == 1;
            }
            if (Ok)
            {
                Ok = EVP_EncryptFinal_ex(Context, Ciphertext.data() + Written, &Length) == 1;
                Written += Length;
            }
            if (Ok && Written == static_cast<int>(Input.Plaintext.size()))
            {
                Ok = EVP_CIPHER_CTX_ctrl(Context, EVP_CTRL_GCM_GET_TAG, 16,
                                         Ciphertext.data() + Input.Plaintext.size()) == 1;
            }
            return !Ok;
        }

        [[nodiscard]] inline auto Aes128GcmSeal(const Aes128GcmSealInput Input,
            std::vector<std::uint8_t>& Ciphertext) -> bool
        {
            if (Input.Key.size() != 16 ||
                Input.Plaintext.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
            {
                return true;
            }
            Ciphertext.assign(Input.Plaintext.size() + 16U, 0U);
            if (!Aes128GcmSealInto(Input, Ciphertext))
            {
                return false;
            }
            Ciphertext.clear();
            return true;
        }

        struct Aes128GcmOpenInput final
        {
            std::span<const std::uint8_t> Key;
            std::span<const std::uint8_t, 12> Nonce;
            std::span<const std::uint8_t> AdditionalData;
            std::span<const std::uint8_t> Ciphertext;
        };

        [[nodiscard]] inline auto Aes128GcmOpenInto(const Aes128GcmOpenInput Input,
            const std::span<std::uint8_t> Plaintext) -> bool
        {
            if (Input.Key.size() != 16 || Input.Ciphertext.size() < 16 ||
                Input.Ciphertext.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()) ||
                Plaintext.size() != Input.Ciphertext.size() - 16U)
            {
                return true;
            }
            const auto PlaintextSize = Input.Ciphertext.size() - 16;
            // 与 seal 同理：thread_local 复用解密上下文，每次调用重新 init key+iv。
            thread_local EVP_CIPHER_CTX* CachedOpenContext = nullptr;
            if (!CachedOpenContext)
            {
                CachedOpenContext = EVP_CIPHER_CTX_new();
                if (!CachedOpenContext)
                {
                    return true;
                }
            }
            auto *Context = CachedOpenContext;
            int Length = 0;
            int Written = 0;
            bool Ok = EVP_DecryptInit_ex(Context, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1;
            if (Ok)
            {
                Ok = EVP_CIPHER_CTX_ctrl(Context, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1;
            }
            if (Ok)
            {
                Ok = EVP_DecryptInit_ex(Context, nullptr, nullptr, Input.Key.data(), Input.Nonce.data()) == 1;
            }
            if (Ok && !Input.AdditionalData.empty())
            {
                Ok = EVP_DecryptUpdate(Context, nullptr, &Length, Input.AdditionalData.data(),
                                       static_cast<int>(Input.AdditionalData.size())) == 1;
            }
            if (Ok && PlaintextSize != 0)
            {
                Ok = EVP_DecryptUpdate(Context, Plaintext.data(), &Written, Input.Ciphertext.data(),
                                       static_cast<int>(PlaintextSize)) == 1;
            }
            if (Ok)
            {
                Ok = EVP_CIPHER_CTX_ctrl(
                         Context, EVP_CTRL_GCM_SET_TAG, 16,
                         const_cast<std::uint8_t *>(Input.Ciphertext.data() + PlaintextSize)) == 1;
            }
            if (Ok)
            {
                Ok = EVP_DecryptFinal_ex(Context, Plaintext.data() + Written, &Length) == 1;
                Written += Length;
            }
            if (!Ok || Written != static_cast<int>(PlaintextSize))
            {
                return true;
            }
            return false;
        }

        [[nodiscard]] inline auto Aes128GcmOpen(const Aes128GcmOpenInput Input,
            std::vector<std::uint8_t>& Plaintext) -> bool
        {
            if (Input.Key.size() != 16 || Input.Ciphertext.size() < 16 ||
                Input.Ciphertext.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
            {
                return true;
            }
            Plaintext.assign(Input.Ciphertext.size() - 16U, 0U);
            if (!Aes128GcmOpenInto(Input, Plaintext))
            {
                return false;
            }
            Plaintext.clear();
            return true;
        }

        /**
         * @brief 派生一组 TLS 流量密钥；所有输入和输出仅借用至同步返回。
         * @return 首个完整密码学失败；无取消、半关闭、连接关闭或 executor 行为。
         */
        [[nodiscard]] inline auto ExpandTrafficKeys(
            std::span<const std::uint8_t> Secret,
            const std::array<std::span<std::uint8_t>, 3> &Outputs) -> Fault::Failure
        {
            constexpr std::array<std::string_view, 3> Labels{"key", "iv", "finished"};
            for (std::size_t Index = 0; Index < Outputs.size(); ++Index)
            {
                const auto Failure = Crypto::ExpandLabel({Secret, Labels[Index], {}}, Outputs[Index]);
                if (Failure.Failed())
                {
                    return Failure;
                }
            }
            return {};
        }

    } // namespace TlsDetail

    /**
     * @brief 派生 TLS 1.3 握手密钥；输入同步借用，成功值拥有密钥。
     * @return 参数或原生失败直接返回；无取消、半关闭、连接关闭或 executor 行为。
     */
    [[nodiscard]] inline auto DeriveTls13Keys(const Tls13KeyScheduleInput Input)
        -> std::expected<Tls13Keys, Fault::Failure>
    {
        if (Input.SharedSecret.size() != 32)
        {
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument, {}});
        }
        Tls13Keys Result;
        const Crypto::SecretScope ResultCleanup{
            {reinterpret_cast<std::uint8_t *>(&Result), sizeof(Result)}};
        const std::array<std::uint8_t, 32> Zeros{};
        const auto EmptyHash = Crypto::Sha256(std::span<const std::uint8_t>{});
        if (!EmptyHash)
        {
            return std::unexpected(EmptyHash.error());
        }
        auto EarlySecret = Crypto::HkdfExtract({}, Zeros);
        if (!EarlySecret)
        {
            return std::unexpected(EarlySecret.error());
        }
        const Crypto::SecretScope EarlyCleanup{*EarlySecret};
        std::array<std::uint8_t, 32> DerivedSecret{};
        const Crypto::SecretScope DerivedCleanup{DerivedSecret};
        auto Failure = Crypto::ExpandLabel({*EarlySecret, "derived", *EmptyHash}, DerivedSecret);
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        auto HandshakeSecret = Crypto::HkdfExtract(DerivedSecret, Input.SharedSecret);
        if (!HandshakeSecret)
        {
            return std::unexpected(HandshakeSecret.error());
        }
        const Crypto::SecretScope HandshakeCleanup{*HandshakeSecret};
        const std::array<std::span<const std::uint8_t>, 2> Parts{Input.ClientHello, Input.ServerHello};
        const auto TranscriptHash = Crypto::Sha256(Crypto::HashInput{Parts});
        if (!TranscriptHash)
        {
            return std::unexpected(TranscriptHash.error());
        }
        std::array<std::uint8_t, 32> TrafficSecret{};
        const Crypto::SecretScope TrafficCleanup{TrafficSecret};
        Failure = Crypto::ExpandLabel({*HandshakeSecret, "c hs traffic", *TranscriptHash}, TrafficSecret);
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        Failure = TlsDetail::ExpandTrafficKeys(TrafficSecret,
            {Result.ClientHandshakeKey, Result.ClientHandshakeIv, Result.ClientFinishedKey});
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        Failure = Crypto::ExpandLabel({*HandshakeSecret, "s hs traffic", *TranscriptHash}, TrafficSecret);
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        Failure = TlsDetail::ExpandTrafficKeys(TrafficSecret,
            {Result.ServerHandshakeKey, Result.ServerHandshakeIv, Result.ServerFinishedKey});
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        Failure = Crypto::ExpandLabel({*HandshakeSecret, "derived", *EmptyHash}, DerivedSecret);
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        auto MasterSecret = Crypto::HkdfExtract(DerivedSecret, Zeros);
        if (!MasterSecret)
        {
            return std::unexpected(MasterSecret.error());
        }
        const Crypto::SecretScope MasterCleanup{*MasterSecret};
        Result.MasterSecret = *MasterSecret;
        return Result;
    }

    /** @brief 分段借用握手消息并计算摘要；同步返回拥有型摘要或完整失败，无连接生命周期行为。 */
    template <std::size_t Count>
    [[nodiscard]] inline auto HashTranscript(
        const std::array<std::span<const std::uint8_t>, Count> &Parts)
        -> std::expected<std::array<std::uint8_t, 32>, Fault::Failure>
    {
        return Crypto::Sha256(Crypto::HashInput{Parts});
    }

    /** @brief 同步借用密钥及摘要并计算 Finished；返回拥有型值或完整失败，无连接生命周期行为。 */
    [[nodiscard]] inline auto ComputeFinished(
        std::span<const std::uint8_t> FinishedKey,
        std::span<const std::uint8_t> TranscriptHash)
        -> std::expected<std::array<std::uint8_t, 32>, Fault::Failure>
    {
        return Crypto::HmacSha256(FinishedKey, TranscriptHash);
    }

    /**
     * @brief 同步借用主密钥、摘要和密钥组，全部派生成功后更新应用密钥。
     * @return 完整失败且原密钥组不变；无取消、半关闭、连接关闭或 executor 行为。
     */
    [[nodiscard]] inline auto DeriveApplicationKeys(
        std::span<const std::uint8_t> MasterSecret,
        std::span<const std::uint8_t> TranscriptHash,
        Tls13Keys &Keys) -> std::expected<void, Fault::Failure>
    {
        if (MasterSecret.size() != 32 || TranscriptHash.size() != 32)
        {
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument, {}});
        }
        auto Next = Keys;
        const Crypto::SecretScope KeysCleanup{
            {reinterpret_cast<std::uint8_t *>(&Next), sizeof(Next)}};
        std::array<std::uint8_t, 32> Secret{};
        const Crypto::SecretScope SecretCleanup{Secret};
        constexpr std::array<std::string_view, 2> TrafficLabels{"c ap traffic", "s ap traffic"};
        const std::array<std::span<std::uint8_t>, 4> Outputs{
            Next.ClientApplicationKey, Next.ClientApplicationIv,
            Next.ServerApplicationKey, Next.ServerApplicationIv};
        for (std::size_t Index = 0; Index < TrafficLabels.size(); ++Index)
        {
            auto Failure = Crypto::ExpandLabel({MasterSecret, TrafficLabels[Index], TranscriptHash}, Secret);
            if (Failure.Failed())
            {
                return std::unexpected(Failure);
            }
            Failure = Crypto::ExpandLabel({Secret, "key", {}}, Outputs[Index * 2]);
            if (Failure.Failed())
            {
                return std::unexpected(Failure);
            }
            Failure = Crypto::ExpandLabel({Secret, "iv", {}}, Outputs[Index * 2 + 1]);
            if (Failure.Failed())
            {
                return std::unexpected(Failure);
            }
        }
        Keys = Next;
        return {};
    }
    /**
     * @brief 使用 AES-128-GCM 和 inner content type 加密 TLS 1.3 record。
     * @details Input、Record 和 Plaintext 仅借用至同步返回；两个输出缓冲区由调用者复用。
     */
    [[nodiscard]] inline auto EncryptTlsRecordInto(const Tls13RecordSealInput Input,
        const std::span<std::uint8_t> Record, const std::span<std::uint8_t> Plaintext)
        -> std::pair<Error, std::size_t>
    {
        if (Input.Data.size() > MaxTlsContentLength)
        {
            return {Error::BadLength, 0U};
        }
        const auto PlaintextLength = Input.Data.size() + 1U;
        const auto CiphertextLength = PlaintextLength + 16U;
        const auto RecordLength = 5U + CiphertextLength;
        if (Plaintext.size() < PlaintextLength || Record.size() < RecordLength)
        {
            return {Error::BadLength, 0U};
        }
        std::copy(Input.Data.begin(), Input.Data.end(), Plaintext.begin());
        Plaintext[Input.Data.size()] = Input.ContentType;
        const auto Nonce = TlsDetail::Tls13Nonce(Input.Iv, Input.Sequence);
        std::array<std::uint8_t, 5> Header{0x17, 0x03, 0x03, 0, 0};
        Header[3] = static_cast<std::uint8_t>(CiphertextLength >> 8);
        Header[4] = static_cast<std::uint8_t>(CiphertextLength);
        if (TlsDetail::Aes128GcmSealInto(TlsDetail::Aes128GcmSealInput{Input.Key,
                                             std::span<const std::uint8_t, 12>(Nonce), Header,
                                             Plaintext.first(PlaintextLength)},
                Record.subspan(5U, CiphertextLength)))
        {
            return {Error::CryptoError, 0U};
        }
        std::copy(Header.begin(), Header.end(), Record.begin());
        return {Error::None, RecordLength};
    }

    /**
     * @brief 使用调用者拥有的临时缓冲区加密 TLS 1.3 record。
     * @details 成功值拥有完整 wire record；失败值不暴露部分记录。
     */
    [[nodiscard]] inline auto EncryptTlsRecord(const Tls13RecordSealInput Input)
        -> std::pair<Error, std::vector<std::uint8_t>>
    {
        if (Input.Data.size() > MaxTlsContentLength)
        {
            return {Error::BadLength, {}};
        }
        std::vector<std::uint8_t> Plaintext(Input.Data.size() + 1U);
        std::vector<std::uint8_t> Record(Input.Data.size() + 22U);
        auto [Failure, Size] = EncryptTlsRecordInto(Input, Record, Plaintext);
        if (Failure != Error::None)
        {
            return {Failure, {}};
        }
        Record.resize(Size);
        return {Error::None, std::move(Record)};
    }

    /**
     * @brief 解密 TLS 1.3 record，并移除 padding 和 inner content type。
     * @details Input 与 Plaintext 仅借用至同步返回；返回值视图在下次复用
     *          Plaintext 前有效。
     */
    [[nodiscard]] inline auto DecryptTlsRecordInto(const Tls13RecordOpenInput Input,
        const std::span<std::uint8_t> Plaintext) -> std::pair<Error, Tls13PlaintextView>
    {
        Tls13PlaintextView Result;
        if (Input.Record.size() < 5 + 16 || Input.Record[0] != 0x17 ||
            Input.Record[1] != 0x03 || Input.Record[2] != 0x03)
        {
            return {Error::BadMessage, Result};
        }
        const auto Length = static_cast<std::size_t>(Input.Record[3]) << 8 | Input.Record[4];
        if (Length != Input.Record.size() - 5 || Length < 16)
        {
            return {Error::BadLength, Result};
        }
        const auto PlaintextLength = Length - 16U;
        if (Plaintext.size() < PlaintextLength)
        {
            return {Error::BadLength, Result};
        }
        const auto Nonce = TlsDetail::Tls13Nonce(Input.Iv, Input.Sequence);
        if (TlsDetail::Aes128GcmOpenInto(TlsDetail::Aes128GcmOpenInput{Input.Key,
                                             std::span<const std::uint8_t, 12>(Nonce), Input.Record.first(5),
                                             Input.Record.subspan(5)},
                Plaintext.first(PlaintextLength)) ||
            PlaintextLength == 0U)
        {
            return {Error::CryptoError, Result};
        }
        const auto Decrypted = Plaintext.first(PlaintextLength);
        std::size_t TypeIndex = Decrypted.size();
        while (TypeIndex > 0 && Decrypted[TypeIndex - 1] == 0)
        {
            --TypeIndex;
        }
        if (TypeIndex == 0 ||
            (Decrypted[TypeIndex - 1] != 0x14 && Decrypted[TypeIndex - 1] != 0x15 &&
                Decrypted[TypeIndex - 1] != 0x16 && Decrypted[TypeIndex - 1] != 0x17))
        {
            return {Error::BadMessage, Result};
        }
        Result.ContentType = Decrypted[TypeIndex - 1];
        Result.Data = Decrypted.first(TypeIndex - 1U);
        return {Error::None, Result};
    }

    /**
     * @brief 解密 TLS 1.3 record 并返回拥有型明文。
     * @details 该兼容入口保留给握手和非稳态调用；稳态使用缓冲区复用版本。
     */
    [[nodiscard]] inline auto DecryptTlsRecord(const Tls13RecordOpenInput Input)
        -> std::pair<Error, Tls13Plaintext>
    {
        Tls13Plaintext Result;
        if (Input.Record.size() < 5 + 16)
        {
            return {Error::BadMessage, Result};
        }
        const auto Length = static_cast<std::size_t>(Input.Record[3]) << 8 | Input.Record[4];
        if (Length < 16)
        {
            return {Error::BadLength, Result};
        }
        std::vector<std::uint8_t> Plaintext(Length - 16U);
        auto [Failure, View] = DecryptTlsRecordInto(Input, Plaintext);
        if (Failure != Error::None)
        {
            return {Failure, Result};
        }
        Result.ContentType = View.ContentType;
        Result.Data.assign(View.Data.begin(), View.Data.end());
        return {Error::None, std::move(Result)};
    }

} // namespace Prism::Reality::Detail
