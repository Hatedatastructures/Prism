/**
 * @file Handshake.hpp
 * @brief Reality TLS 1.3 服务端握手响应构造。
 * @details 生成伪证书、握手验证及加密记录。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Reality/CarrTypes.hpp>
#include <Prism/Protocols/Reality/Detail/KeyMat.hpp>
#include <Prism/Protocols/Reality/Detail/CarrHs.hpp>
#include <Prism/Protocols/Reality/Detail/CarrRecord.hpp>
#include <Prism/Protocols/Reality/Detail/SessionId.hpp>
#include <Prism/Protocols/Reality/Detail/Tls13.hpp>

#include <boost/asio/awaitable.hpp>

#include <openssl/asn1.h>
#include <openssl/curve25519.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/x509.h>

#include <algorithm>
#include <expected>
#include <exception>
#include <new>
#include <array>
#include <optional>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Reality::Detail::Response
{

    using Bytes = std::vector<std::uint8_t>;

    /** @brief 保存生成证书所用的 Ed25519 密钥对。 */
    struct Ed25519Keypair final
    {
        /** @brief Ed25519 公钥。 */
        std::array<std::uint8_t, 32> PublicKey{};
        /** @brief Ed25519 私钥。 */
        std::array<std::uint8_t, 64> PrivateKey{};
    };

    /** @brief 保存服务端握手消息和加密后的 record。 */
    struct HandshakeResult final
    {
        /** @brief 加密前的服务端握手消息。 */
        Bytes Plaintext;
        /** @brief 包含握手消息的加密 record。 */
        Bytes Record;
    };

    /** @brief 借用构造服务端握手所需的密钥和握手消息。 */
    struct HandshakeRequest final
    {
        /** @brief 用于生成证书认证信息的密钥。 */
        std::span<const std::uint8_t> AuthKey;
        /** @brief TLS 握手密钥。 */
        const Tls13Keys& Keys;
        /** @brief 客户端握手消息。 */
        std::span<const std::uint8_t> ClientHello;
        /** @brief 服务端握手消息。 */
        std::span<const std::uint8_t> ServerHello;
    };

    namespace ResponseDetail
    {

        /**
         * @brief 以大端序追加 16 位值的低 16 位。
         * @param Output 接收编码字节的输出向量。
         * @param Value 待编码的数值。
         */
        inline auto AppendU16(Bytes& Output, const std::size_t Value)
            -> void
        {
            Output.push_back(static_cast<std::uint8_t>(Value >> 8));
            Output.push_back(static_cast<std::uint8_t>(Value));
        }

        /**
         * @brief 以大端序追加 24 位值的低 24 位。
         * @param Output 接收编码字节的输出向量。
         * @param Value 待编码的数值。
         */
        inline auto AppendU24(Bytes& Output, const std::size_t Value)
            -> void
        {
            Output.push_back(static_cast<std::uint8_t>(Value >> 16));
            Output.push_back(static_cast<std::uint8_t>(Value >> 8));
            Output.push_back(static_cast<std::uint8_t>(Value));
        }

        /**
         * @brief 按 TLS 握手格式封装类型和三字节长度。
         * @param Type 握手消息类型。
         * @param Body 不复制的消息体内容。
         * @return 包含握手头和消息体的新字节向量。
         */
        [[nodiscard]] inline auto MakeHandshakeMessage(const std::uint8_t Type,
                                                       const std::span<const std::uint8_t> Body)
            -> Bytes
        {
            Bytes Message;
            Message.reserve(4 + Body.size());
            Message.push_back(Type);
            AppendU24(Message, Body.size());
            Message.insert(Message.end(), Body.begin(), Body.end());
            return Message;
        }

        /**
         * @brief 计算认证密钥对公钥的 HMAC-SHA512。
         * @param Key HMAC 密钥。
         * @param Data 待认证的数据。
         * @param Output 接收 64 字节摘要的输出缓存。
         * @return 计算成功返回 false，调用失败或摘要长度不符时返回 true。
         */
        [[nodiscard]] inline auto HmacSha512(const std::span<const std::uint8_t> Key,
                                             const std::span<const std::uint8_t> Data,
                                             std::array<std::uint8_t, 64>& Output)
            -> bool
        {
            unsigned int Length = 0;
            const auto* Result = HMAC(EVP_sha512(), Key.data(), static_cast<int>(Key.size()), Data.data(),
                                      Data.size(), Output.data(), &Length);
            return Result == nullptr || Length != Output.size();
        }

        /**
         * @brief 由认证密钥生成伪证书和 Ed25519 密钥对。
         * @param AuthKey 32 字节证书认证密钥。
         * @return 成功返回 DER 证书和密钥对；失败返回空证书及相应密钥材料。
         */
        [[nodiscard]] inline auto GenerateCertificate(const std::span<const std::uint8_t> AuthKey)
            -> std::pair<Bytes, Ed25519Keypair>
        {
            Bytes CertificateDer;
            Ed25519Keypair Keypair;
            const Crypto::SecretWipe PrivateCleanup{Keypair.PrivateKey};
            if (AuthKey.size() != 32)
            {
                return {CertificateDer, Keypair};
            }

            ED25519_keypair(Keypair.PublicKey.data(), Keypair.PrivateKey.data());
            if (std::all_of(Keypair.PublicKey.begin(), Keypair.PublicKey.end(),
                            [](const auto Byte) { return Byte == 0; }))
            {
                return {CertificateDer, Keypair};
            }

            using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
            using CertificatePtr = std::unique_ptr<X509, decltype(&X509_free)>;
            using NamePtr = std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>;
            PkeyPtr Pkey(EVP_PKEY_from_raw_public_key(EVP_pkey_ed25519(), Keypair.PublicKey.data(),
                                                      Keypair.PublicKey.size()),
                         EVP_PKEY_free);
            CertificatePtr Certificate(X509_new(), X509_free);
            NamePtr Name(X509_NAME_new(), X509_NAME_free);
            if (!Pkey || !Certificate || !Name || X509_set_version(Certificate.get(), 2) != 1 ||
                ASN1_INTEGER_set(X509_get_serialNumber(Certificate.get()), 1) != 1 ||
                X509_gmtime_adj(X509_get_notBefore(Certificate.get()), 0) == nullptr ||
                X509_gmtime_adj(X509_get_notAfter(Certificate.get()), 3600) == nullptr ||
                X509_NAME_add_entry_by_txt(Name.get(), "CN", MBSTRING_ASC,
                                           reinterpret_cast<const unsigned char*>("Reality"), -1, -1,
                                           0) != 1 ||
                X509_set_subject_name(Certificate.get(), Name.get()) != 1 ||
                X509_set_issuer_name(Certificate.get(), Name.get()) != 1 ||
                X509_set_pubkey(Certificate.get(), Pkey.get()) != 1)
            {
                return {CertificateDer, Keypair};
            }

            const auto* Algorithm = OBJ_nid2obj(NID_ED25519);
            auto* TbsAlgorithm = const_cast<X509_ALGOR*>(X509_get0_tbs_sigalg(Certificate.get()));
            X509_ALGOR_set0(TbsAlgorithm, const_cast<ASN1_OBJECT*>(Algorithm), V_ASN1_UNDEF, nullptr);
            const X509_ALGOR* OuterAlgorithmConst = nullptr;
            X509_get0_signature(nullptr, &OuterAlgorithmConst, Certificate.get());
            auto* OuterAlgorithm = const_cast<X509_ALGOR*>(OuterAlgorithmConst);
            X509_ALGOR_set0(OuterAlgorithm, const_cast<ASN1_OBJECT*>(Algorithm), V_ASN1_UNDEF, nullptr);

            std::array<std::uint8_t, 64> Signature{};
            if (HmacSha512(AuthKey, Keypair.PublicKey, Signature) ||
                X509_set1_signature_value(Certificate.get(), Signature.data(), Signature.size()) != 1)
            {
                return {CertificateDer, Keypair};
            }

            const auto Size = i2d_X509(Certificate.get(), nullptr);
            if (Size <= 0)
            {
                return {CertificateDer, Keypair};
            }
            CertificateDer.resize(static_cast<std::size_t>(Size));
            auto* Output = CertificateDer.data();
            if (i2d_X509(Certificate.get(), &Output) != Size)
            {
                CertificateDer.clear();
            }
            return {std::move(CertificateDer), std::move(Keypair)};
        }

        /**
         * @brief 封装 TLS 1.3 Certificate 消息体。
         * @param CertificateDer 要列入消息的 DER 证书。
         * @return 含证书列表和零长度扩展字段的消息体。
         */
        [[nodiscard]] inline auto BuildCertificateBody(const std::span<const std::uint8_t> CertificateDer)
            -> Bytes
        {
            Bytes CertificateList;
            AppendU24(CertificateList, CertificateDer.size());
            CertificateList.insert(CertificateList.end(), CertificateDer.begin(), CertificateDer.end());
            AppendU16(CertificateList, 0);

            Bytes Body{0};
            AppendU24(Body, CertificateList.size());
            Body.insert(Body.end(), CertificateList.begin(), CertificateList.end());
            return Body;
        }

        /**
         * @brief 生成服务端 CertificateVerify 签名体。
         * @param Keypair 用于签名的 Ed25519 密钥对。
         * @param TranscriptHash 待签名上下文使用的 transcript hash。
         * @return 含签名算法、签名长度和签名的消息体。
         */
        [[nodiscard]] inline auto
        BuildCertificateVerifyBody(const Ed25519Keypair& Keypair,
                                   const std::span<const std::uint8_t> TranscriptHash)
            -> Bytes
        {
            static constexpr std::string_view Context = "TLS 1.3, server CertificateVerify";
            Bytes Message;
            Message.reserve(64 + Context.size() + 1 + TranscriptHash.size());
            Message.insert(Message.end(), 64, 0x20);
            Message.insert(Message.end(), Context.begin(), Context.end());
            Message.push_back(0);
            Message.insert(Message.end(), TranscriptHash.begin(), TranscriptHash.end());

            std::array<std::uint8_t, 64> Signature{};
            ED25519_sign(Signature.data(), Message.data(), Message.size(), Keypair.PrivateKey.data());

            Bytes Body;
            AppendU16(Body, 0x0807);
            AppendU16(Body, Signature.size());
            Body.insert(Body.end(), Signature.begin(), Signature.end());
            return Body;
        }

    } // namespace ResponseDetail

    /**
     * @brief 同步借用认证密钥、握手密钥和 transcript，返回拥有的服务端 flight。
     * @param Request 借用的密钥和握手消息，调用期间须保持有效。
     * @return 成功返回握手消息和 record；密码学失败返回对应错误。
     */
    [[nodiscard]] inline auto BuildServerHandshake(const HandshakeRequest& Request)
        -> std::expected<HandshakeResult, Fault::Failure>
    {
        HandshakeResult Result;
        auto [CertificateDer, Keypair] = ResponseDetail::GenerateCertificate(Request.AuthKey);
        const Crypto::SecretWipe KeyCleanup{Keypair.PrivateKey};
        if (CertificateDer.empty())
        {
            return std::unexpected(Fault::Failure{Fault::Code::CryptoError, {}});
        }

        const Bytes EncryptedExtensions = {0x08, 0x00, 0x00, 0x02, 0x00, 0x00};
        const auto EncryptedExtensionsMessage = ResponseDetail::MakeHandshakeMessage(
            0x08, std::span<const std::uint8_t>(EncryptedExtensions).subspan(4));
        const auto CertificateMessage =
            ResponseDetail::MakeHandshakeMessage(0x0B, ResponseDetail::BuildCertificateBody(CertificateDer));
        Result.Plaintext.insert(Result.Plaintext.end(), EncryptedExtensionsMessage.begin(),
                                EncryptedExtensionsMessage.end());
        Result.Plaintext.insert(Result.Plaintext.end(), CertificateMessage.begin(), CertificateMessage.end());

        const auto CertificateVerifyTranscript = std::array<std::span<const std::uint8_t>, 3>{
            Request.ClientHello, Request.ServerHello, Result.Plaintext};
        const auto CertificateVerifyHash = HashTranscript(CertificateVerifyTranscript);
        if (!CertificateVerifyHash)
        {
            return std::unexpected(CertificateVerifyHash.error());
        }
        const auto CertificateVerifyMessage = ResponseDetail::MakeHandshakeMessage(
            0x0F, ResponseDetail::BuildCertificateVerifyBody(Keypair, *CertificateVerifyHash));
        Result.Plaintext.insert(Result.Plaintext.end(), CertificateVerifyMessage.begin(),
                                CertificateVerifyMessage.end());

        const auto FinishedTranscript = std::array<std::span<const std::uint8_t>, 3>{
            Request.ClientHello, Request.ServerHello, Result.Plaintext};
        const auto FinishedHash = HashTranscript(FinishedTranscript);
        if (!FinishedHash)
        {
            return std::unexpected(FinishedHash.error());
        }
        auto VerifyData = ComputeFinished(Request.Keys.ServerFinishedKey, *FinishedHash);
        if (!VerifyData)
        {
            return std::unexpected(VerifyData.error());
        }
        const Crypto::SecretWipe VerifyCleanup{*VerifyData};
        const auto FinishedMessage = ResponseDetail::MakeHandshakeMessage(0x14, *VerifyData);
        Result.Plaintext.insert(Result.Plaintext.end(), FinishedMessage.begin(), FinishedMessage.end());

        const auto [EncryptError, Record] = EncryptTlsRecord(Tls13RecordSealInput{
            Request.Keys.ServerHandshakeKey,
            std::span<const std::uint8_t, 12>(Request.Keys.ServerHandshakeIv), 0, 0x16, Result.Plaintext});
        if (EncryptError != Prism::Error::None)
        {
            Result = {};
            return std::unexpected(Fault::Failure{Fault::Code::CryptoError, {}});
        }
        Result.Record = Record;
        return Result;
    }

} // namespace Prism::Reality::Detail::Response

namespace Prism::Reality::Detail
{
    namespace Net = boost::asio;

    /** @brief 保存服务端握手、密钥与读取时发现的终态。 */
    struct ServerHandshake final
    {
        /** @brief 不含 record 头的 ServerHello。 */
        Bytes ServerHelloMessage;
        /** @brief 包含 ServerHello 的 record。 */
        Bytes ServerHelloRecord;
        /** @brief 派生的 TLS 密钥。 */
        Tls13Keys Keys;
        /** @brief 服务端加密握手及其明文。 */
        Response::HandshakeResult Handshake;
        /** @brief 验证客户端 Finished 时保留的读取终态。 */
        std::optional<Prism::Fault::Failure> PendingTerminal;
    };

    /**
         * @brief 生成 ServerHello、TLS 握手密钥和加密服务端 flight。
         * @param Request 借用的客户端握手请求。
         * @param Authenticated 已认证的客户端材料。
         * @return 成功返回握手材料，随机数、密钥交换或派生失败返回对应错误。
         */
    [[nodiscard]] inline auto BuildServerHandshake(const PreparedRequest& Request,
                                                   const AuthenticatedClient& Authenticated)
        -> std::expected<ServerHandshake, Prism::Fault::Failure>
    {
        std::array<std::uint8_t, KeyLen> EphemeralPrivate{};
        const Crypto::SecretWipe EphemeralCleanup{EphemeralPrivate};
        if (RAND_bytes(EphemeralPrivate.data(), static_cast<int>(EphemeralPrivate.size())) != 1)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::TlsHsfail});
        }
        std::array<std::uint8_t, KeyLen> EphemeralPublic{};
        X25519_public_from_private(EphemeralPublic.data(), EphemeralPrivate.data());
        auto [ServerHelloMessage, ServerHelloRecord] =
            BuildServerHello(Authenticated.SessionId, EphemeralPublic);

        std::array<std::uint8_t, KeyLen> TlsShared{};
        const Crypto::SecretWipe SharedCleanup{TlsShared};
        if (X25519Shared(EphemeralPrivate, Request.X25519Key, TlsShared))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Kexfail});
        }
        auto KeyResult =
            DeriveTls13Keys(Tls13KeyScheduleInput{TlsShared, Request.RawMessage, ServerHelloMessage});
        if (!KeyResult)
        {
            return std::unexpected(KeyResult.error());
        }

        auto& Keys = *KeyResult;
        const Crypto::SecretWipe KeysCleanup{{reinterpret_cast<std::uint8_t*>(&Keys), sizeof(Keys)}};
        auto HandshakeResult = Response::BuildServerHandshake(
            Response::HandshakeRequest{Authenticated.AuthKey, Keys, Request.RawMessage, ServerHelloMessage});
        if (!HandshakeResult)
        {
            return std::unexpected(HandshakeResult.error());
        }

        auto& Handshake = *HandshakeResult;
        ServerHandshake Result;
        Result.ServerHelloMessage = std::move(ServerHelloMessage);
        Result.ServerHelloRecord = std::move(ServerHelloRecord);
        Result.Keys = std::move(Keys);
        Result.Handshake = std::move(Handshake);
        return Result;
    }

    /**
         * @brief 写出 ServerHello、CCS 和加密握手消息。
         * @param Inbound 借用的底层承载，须保持有效至协程结束。
         * @param Handshake 服务端握手材料，须保持有效至协程结束。
         * @return 等待写入结束，成功返回空错误，失败返回写入错误。
         */
    [[nodiscard]] inline auto WriteServerFlight(Prism::SharedIoCarrier& Inbound,
                                                const ServerHandshake& Handshake)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        const std::array<std::uint8_t, 6> ChangeCipherSpec{0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
        Bytes Flight;
        Flight.reserve(Handshake.ServerHelloRecord.size() + ChangeCipherSpec.size() +
                       Handshake.Handshake.Record.size());
        Flight.insert(Flight.end(), Handshake.ServerHelloRecord.begin(), Handshake.ServerHelloRecord.end());
        Flight.insert(Flight.end(), ChangeCipherSpec.begin(), ChangeCipherSpec.end());
        Flight.insert(Flight.end(), Handshake.Handshake.Record.begin(), Handshake.Handshake.Record.end());
        const auto Written = co_await WriteAll(Inbound, std::as_bytes(std::span<const std::uint8_t>(Flight)));
        co_return Written.Failure;
    }

    /**
         * @brief 消费 CCS 和 Finished，校验握手后派生应用密钥。
         * @param Inbound 借用的底层承载，须保持有效至协程结束。
         * @param RawMessage 客户端握手消息，须保持有效且不变至协程结束。
         * @param[in,out] Handshake 握手材料和输出密钥，须保持有效至协程结束。
         * @return 等待验证结束，成功返回空错误，失败返回读取、认证或派生错误。
         */
    [[nodiscard]] inline auto VerifyClientFinished(Prism::SharedIoCarrier& Inbound,
                                                   std::span<const std::uint8_t> RawMessage,
                                                   ServerHandshake& Handshake)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        Bytes ClientFinishedRecord;
        std::optional<Prism::Fault::Failure> PendingTerminal;
        do
        {
            const auto Read = co_await ReadRecordInto(Inbound, PendingTerminal, ClientFinishedRecord);
            if (Read.Failure.Failed())
            {
                co_return Read.Failure;
            }
        }
        while (!ClientFinishedRecord.empty() && ClientFinishedRecord[0] == 0x14);

        auto [FinishedDecryptError, ClientFinished] = DecryptTlsRecord(
            Tls13RecordOpenInput{ClientFinishedRecord, Handshake.Keys.ClientHandshakeKey,
                                 std::span<const std::uint8_t, 12>(Handshake.Keys.ClientHandshakeIv), 0});
        const auto TranscriptParts = std::array<std::span<const std::uint8_t>, 3>{
            RawMessage, Handshake.ServerHelloMessage, Handshake.Handshake.Plaintext};
        const auto TranscriptHash = HashTranscript(TranscriptParts);
        if (!TranscriptHash)
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::Kdferr};
        }
        auto ExpectedFinished = ComputeFinished(Handshake.Keys.ClientFinishedKey, *TranscriptHash);
        if (!ExpectedFinished)
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::Kdferr};
        }
        const Crypto::SecretWipe FinishedCleanup{*ExpectedFinished};
        if (FinishedDecryptError != Prism::Error::None || ClientFinished.ContentType != 0x16 ||
            ClientFinished.Data.size() != 4 + ExpectedFinished->size() || ClientFinished.Data[0] != 0x14 ||
            ClientFinished.Data[1] != 0x00 || ClientFinished.Data[2] != 0x00 ||
            ClientFinished.Data[3] != 0x20 ||
            !std::equal(ExpectedFinished->begin(), ExpectedFinished->end(), ClientFinished.Data.begin() + 4))
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::Unauth};
        }
        if (!DeriveApplicationKeys(Handshake.Keys.MasterSecret, *TranscriptHash, Handshake.Keys))
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::Kdferr};
        }
        Handshake.PendingTerminal = std::move(PendingTerminal);
        co_return Prism::Fault::Failure{};
    }

} // namespace Prism::Reality::Detail
