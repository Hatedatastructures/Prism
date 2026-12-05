/**
 * @file Tls13.hpp
 * @brief Reality TLS 1.3 密钥调度与记录层加解密。
 * @details 包含握手摘要、密钥派生与记录编解码。
 * @note 该头只拥有 TLS 1.3 记录层工具；Reality SessionId 认证位于
 *       SessionId.hpp，X25519/AuthKey 位于 KeyMat.hpp。
 */

#pragma once

#include <Prism/Protocols/Reality/Detail/TlsRecord.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <expected>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Utility/Crypto/Hkdf.hpp>
#include <Prism/Foundation/Utility/Crypto/SecretWipe.hpp>

namespace Prism::Reality::Detail
{

    /** @brief Reality 记录层使用的 TLS 1.3 密钥材料。 */
    struct Tls13Keys final
    {
        /** @brief 派生应用流量密钥的主密钥。 */
        std::array<std::uint8_t, 32> MasterSecret{};
        /** @brief 客户端握手流量密钥。 */
        std::array<std::uint8_t, 16> ClientHandshakeKey{};
        /** @brief 客户端握手流量 IV。 */
        std::array<std::uint8_t, 12> ClientHandshakeIv{};
        /** @brief 服务端握手流量密钥。 */
        std::array<std::uint8_t, 16> ServerHandshakeKey{};
        /** @brief 服务端握手流量 IV。 */
        std::array<std::uint8_t, 12> ServerHandshakeIv{};
        /** @brief 客户端 Finished 验证密钥。 */
        std::array<std::uint8_t, 32> ClientFinishedKey{};
        /** @brief 服务端 Finished 验证密钥。 */
        std::array<std::uint8_t, 32> ServerFinishedKey{};
        /** @brief 客户端应用流量密钥。 */
        std::array<std::uint8_t, 16> ClientApplicationKey{};
        /** @brief 客户端应用流量 IV。 */
        std::array<std::uint8_t, 12> ClientApplicationIv{};
        /** @brief 服务端应用流量密钥。 */
        std::array<std::uint8_t, 16> ServerApplicationKey{};
        /** @brief 服务端应用流量 IV。 */
        std::array<std::uint8_t, 12> ServerApplicationIv{};
    };

    /** @brief 借用 TLS 1.3 密钥调度所需的共享密钥和握手消息。 */
    struct Tls13KeyScheduleInput final
    {
        /** @brief 密钥交换得到的共享密钥。 */
        std::span<const std::uint8_t> SharedSecret;
        /** @brief 客户端握手消息。 */
        std::span<const std::uint8_t> ClientHello;
        /** @brief 服务端握手消息。 */
        std::span<const std::uint8_t> ServerHello;
    };

    namespace TlsDetail
    {

        /**
         * @brief 由静态 IV 和记录序号生成 TLS 1.3 nonce。
         * @param Iv 借用的十二字节静态 IV。
         * @param Sequence 本方向当前记录的序号。
         * @return 将序号异或到 IV 尾部所得的新 nonce。
         */
        [[nodiscard]] inline auto Tls13Nonce(std::span<const std::uint8_t, 12> Iv,
                                             const std::uint64_t Sequence)
            -> std::array<std::uint8_t, 12>
        {
            std::array<std::uint8_t, 12> Nonce{};
            std::copy(Iv.begin(), Iv.end(), Nonce.begin());
            for (std::size_t Index = 0; Index < sizeof(Sequence); ++Index)
            {
                Nonce[Nonce.size() - 1 - Index] ^= static_cast<std::uint8_t>(Sequence >> (Index * 8));
            }
            return Nonce;
        }

        /** @brief 保存 AES-128-GCM 加密所需的借用输入。 */
        struct Aes128GcmSealInput final
        {
            /** @brief 借用的十六字节流量密钥。 */
            std::span<const std::uint8_t> Key;
            /** @brief 借用的十二字节 record nonce。 */
            std::span<const std::uint8_t, 12> Nonce;
            /** @brief 借用的 TLS record 头附加认证数据。 */
            std::span<const std::uint8_t> AdditionalData;
            /** @brief 借用的待认证加密明文。 */
            std::span<const std::uint8_t> Plaintext;
        };

        /**
         * @brief 将 AES-128-GCM 密文和标签写入调用方缓冲。
         * @param Input 借用的密钥、nonce、附加数据与明文。
         * @param[out] Ciphertext 接收明文等长密文和十六字节标签。
         * @return 加密成功时返回 false，参数无效或密码学失败时返回 true。
         */
        [[nodiscard]] inline auto Aes128GcmSealInto(const Aes128GcmSealInput Input,
                                                    const std::span<std::uint8_t> Ciphertext)
            -> bool
        {
            if (Input.Key.size() != 16 ||
                Input.Plaintext.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()) ||
                Ciphertext.size() != Input.Plaintext.size() + 16U)
            {
                return true;
            }
            // thread_local 复用 EVP 上下文：TLS 1.3 每条 record 的 nonce 唯一且每次调用
            // 都重新 init key+iv，重复 init 不携带跨 record 状态；线程退出时释放缓存。
            thread_local std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
                CachedSealContext(nullptr, &EVP_CIPHER_CTX_free);
            if (!CachedSealContext)
            {
                CachedSealContext.reset(EVP_CIPHER_CTX_new());
                if (!CachedSealContext)
                {
                    return true;
                }
            }
            auto* Context = CachedSealContext.get();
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

        /** @brief 保存 AES-128-GCM 解密所需的借用输入。 */
        struct Aes128GcmOpenInput final
        {
            /** @brief 借用的十六字节流量密钥。 */
            std::span<const std::uint8_t> Key;
            /** @brief 借用的十二字节 record nonce。 */
            std::span<const std::uint8_t, 12> Nonce;
            /** @brief 借用的 TLS record 头附加认证数据。 */
            std::span<const std::uint8_t> AdditionalData;
            /** @brief 密文后附十六字节认证标签的借用输入。 */
            std::span<const std::uint8_t> Ciphertext;
        };

        /**
         * @brief 认证并解密 AES-128-GCM 密文。
         * @param Input 借用的密钥、nonce、附加数据与带标签密文。
         * @param[out] Plaintext 接收去除标签后的明文，长度须精确匹配。
         * @return 认证解密成功时返回 false，参数无效或认证失败时返回 true。
         * @details 失败时输出内容不得使用。
         */
        [[nodiscard]] inline auto Aes128GcmOpenInto(const Aes128GcmOpenInput Input,
                                                    const std::span<std::uint8_t> Plaintext)
            -> bool
        {
            if (Input.Key.size() != 16 || Input.Ciphertext.size() < 16 ||
                Input.Ciphertext.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()) ||
                Plaintext.size() != Input.Ciphertext.size() - 16U)
            {
                return true;
            }
            const auto PlaintextSize = Input.Ciphertext.size() - 16;
            // 与 seal 同理：thread_local 复用解密上下文，每次调用重新 init key+iv。
            thread_local std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
                CachedOpenContext(nullptr, &EVP_CIPHER_CTX_free);
            if (!CachedOpenContext)
            {
                CachedOpenContext.reset(EVP_CIPHER_CTX_new());
                if (!CachedOpenContext)
                {
                    return true;
                }
            }
            auto* Context = CachedOpenContext.get();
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
                         const_cast<std::uint8_t*>(Input.Ciphertext.data() + PlaintextSize)) == 1;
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

        /**
         * @brief 派生一组 TLS 流量密钥；所有输入和输出仅借用至同步返回。
         * @param Secret 借用的流量密钥原始材料。
         * @param[out] Outputs 依次接收 key、iv 和 finished 输出。
         * @return 首个完整密码学失败；无取消、半关闭、连接关闭或 executor 行为。
         */
        [[nodiscard]] inline auto ExpandTrafficKeys(std::span<const std::uint8_t> Secret,
                                                    const std::array<std::span<std::uint8_t>, 3>& Outputs)
            -> Fault::Failure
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
     * @brief 派生 TLS 1.3 握手密钥。
     * @param Input 借用的共享密钥和握手消息，调用期间须保持有效。
     * @return 成功返回拥有型密钥；输入无效或密码学操作失败时返回错误。
     */
    [[nodiscard]] inline auto DeriveTls13Keys(const Tls13KeyScheduleInput Input)
        -> std::expected<Tls13Keys, Fault::Failure>
    {
        if (Input.SharedSecret.size() != 32)
        {
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument, {}});
        }
        Tls13Keys Result;
        const Crypto::SecretWipe ResultCleanup{{reinterpret_cast<std::uint8_t*>(&Result), sizeof(Result)}};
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
        const Crypto::SecretWipe EarlyCleanup{*EarlySecret};
        std::array<std::uint8_t, 32> DerivedSecret{};
        const Crypto::SecretWipe DerivedCleanup{DerivedSecret};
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
        const Crypto::SecretWipe HandshakeCleanup{*HandshakeSecret};
        const std::array<std::span<const std::uint8_t>, 2> Parts{Input.ClientHello, Input.ServerHello};
        const auto TranscriptHash = Crypto::Sha256(Crypto::HashInput{Parts});
        if (!TranscriptHash)
        {
            return std::unexpected(TranscriptHash.error());
        }
        std::array<std::uint8_t, 32> TrafficSecret{};
        const Crypto::SecretWipe TrafficCleanup{TrafficSecret};
        Failure = Crypto::ExpandLabel({*HandshakeSecret, "c hs traffic", *TranscriptHash}, TrafficSecret);
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        Failure = TlsDetail::ExpandTrafficKeys(
            TrafficSecret, {Result.ClientHandshakeKey, Result.ClientHandshakeIv, Result.ClientFinishedKey});
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        Failure = Crypto::ExpandLabel({*HandshakeSecret, "s hs traffic", *TranscriptHash}, TrafficSecret);
        if (Failure.Failed())
        {
            return std::unexpected(Failure);
        }
        Failure = TlsDetail::ExpandTrafficKeys(
            TrafficSecret, {Result.ServerHandshakeKey, Result.ServerHandshakeIv, Result.ServerFinishedKey});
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
        const Crypto::SecretWipe MasterCleanup{*MasterSecret};
        Result.MasterSecret = *MasterSecret;
        return Result;
    }

    /**
     * @brief 分段计算握手消息摘要。
     * @tparam Count 消息分段数。
     * @param Parts 借用的消息分段，调用期间须保持有效。
     * @return 成功返回摘要，失败返回密码学错误。
     */
    template <std::size_t Count>
    [[nodiscard]] inline auto HashTranscript(const std::array<std::span<const std::uint8_t>, Count>& Parts)
        -> std::expected<std::array<std::uint8_t, 32>, Fault::Failure>
    {
        return Crypto::Sha256(Crypto::HashInput{Parts});
    }

    /**
     * @brief 使用握手摘要计算 Finished 验证数据。
     * @param FinishedKey Finished 密钥。
     * @param TranscriptHash 握手摘要。
     * @return 成功返回验证数据，失败返回密码学错误。
     */
    [[nodiscard]] inline auto ComputeFinished(std::span<const std::uint8_t> FinishedKey,
                                              std::span<const std::uint8_t> TranscriptHash)
        -> std::expected<std::array<std::uint8_t, 32>, Fault::Failure>
    {
        return Crypto::HmacSha256(FinishedKey, TranscriptHash);
    }

    /**
     * @brief 派生客户端和服务端应用密钥。
     * @param MasterSecret TLS 主密钥。
     * @param TranscriptHash 握手摘要。
     * @param[in,out] Keys 密钥组；仅在全部派生成功后更新应用密钥。
     * @return 成功返回空结果，输入无效或派生失败时返回错误。
     */
    [[nodiscard]] inline auto DeriveApplicationKeys(std::span<const std::uint8_t> MasterSecret,
                                                    std::span<const std::uint8_t> TranscriptHash,
                                                    Tls13Keys& Keys)
        -> std::expected<void, Fault::Failure>
    {
        if (MasterSecret.size() != 32 || TranscriptHash.size() != 32)
        {
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument, {}});
        }
        auto Next = Keys;
        const Crypto::SecretWipe KeysCleanup{{reinterpret_cast<std::uint8_t*>(&Next), sizeof(Next)}};
        std::array<std::uint8_t, 32> Secret{};
        const Crypto::SecretWipe SecretCleanup{Secret};
        constexpr std::array<std::string_view, 2> TrafficLabels{"c ap traffic", "s ap traffic"};
        const std::array<std::span<std::uint8_t>, 4> Outputs{
            Next.ClientApplicationKey, Next.ClientApplicationIv, Next.ServerApplicationKey,
            Next.ServerApplicationIv};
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
     * @param Input 借用的密钥、序列号和明文。
     * @param[out] Record 接收 record 的缓冲，失败时可能已部分写入。
     * @param[out] Plaintext 密封时使用的明文暂存缓冲。
     * @return 成功返回 None 和 record 字节数；失败返回错误和零。
     */
    [[nodiscard]] inline auto EncryptTlsRecordInto(const Tls13RecordSealInput Input,
                                                   const std::span<std::uint8_t> Record,
                                                   const std::span<std::uint8_t> Plaintext)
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
        if (TlsDetail::Aes128GcmSealInto(
                TlsDetail::Aes128GcmSealInput{Input.Key, std::span<const std::uint8_t, 12>(Nonce), Header,
                                              Plaintext.first(PlaintextLength)},
                Record.subspan(5U, CiphertextLength)))
        {
            return {Error::CryptoError, 0U};
        }
        std::copy(Header.begin(), Header.end(), Record.begin());
        return {Error::None, RecordLength};
    }

    /**
     * @brief 加密 TLS 1.3 record 并返回拥有型缓冲。
     * @param Input 借用的密钥、序列号和明文。
     * @return 成功返回 None 和完整 record；失败返回错误和空缓冲。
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
     * @param Input 借用的密钥、序列号和 record。
     * @param[out] Plaintext 明文暂存缓冲；失败时可能已写入未经认证的数据。
     * @return 成功返回 None 和借用 Plaintext 的视图；失败返回错误和空视图。
     * @details 缓冲修改或销毁时视图失效。
     */
    [[nodiscard]] inline auto DecryptTlsRecordInto(const Tls13RecordOpenInput Input,
                                                   const std::span<std::uint8_t> Plaintext)
        -> std::pair<Error, Tls13PlaintextView>
    {
        Tls13PlaintextView Result;
        if (Input.Record.size() < 5 + 16 || Input.Record[0] != 0x17 || Input.Record[1] != 0x03 ||
            Input.Record[2] != 0x03)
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
        if (TlsDetail::Aes128GcmOpenInto(
                TlsDetail::Aes128GcmOpenInput{Input.Key, std::span<const std::uint8_t, 12>(Nonce),
                                              Input.Record.first(5), Input.Record.subspan(5)},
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
     * @param Input 借用的密钥、序列号和 record。
     * @return 成功返回 None 和明文；失败返回错误和空明文。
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
