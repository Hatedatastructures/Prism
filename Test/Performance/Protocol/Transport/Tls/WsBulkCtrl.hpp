/**
 * @file WsBulkCtrl.hpp
 * @brief WebSocket bulk 基准的受控输入。
 */
#pragma once

#include <boost/asio/ssl/context.hpp>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdlib>
#include <stdexcept>

namespace Prism::Tests::WsBulkPerfControl
{
    /**
     * @brief 从环境变量读取受白名单约束的帧大小。
     * @return 命中白名单的字节数；缺失或不匹配时返回 64 KiB。
     */
    inline auto ReadFrameBytes()
        -> std::size_t
    {
        const auto* Value = std::getenv("PRISM_WS_PERF_FRAME_BYTES");
        if (!Value || !*Value)
            return 64U * 1024U;
        char* End = nullptr;
        const auto Parsed = std::strtoull(Value, &End, 10);
        if (!End || *End != '\0')
            return 64U * 1024U;
        constexpr std::array<std::size_t, 5> Allowed{64U, 1024U, 4096U, 16384U, 65536U};
        if (std::find(Allowed.begin(), Allowed.end(), Parsed) == Allowed.end())
        {
            return 64U * 1024U;
        }
        return static_cast<std::size_t>(Parsed);
    }

    /**
     * @brief 从环境变量读取并限制 MiB 计数。
     * @param Name 环境变量名。
     * @param Default 变量缺失、解析失败或结果为零时使用的值。
     * @param Maximum 非零解析结果的上限。
     * @return 默认值或不超过 Maximum 的解析结果，单位为 MiB。
     */
    inline auto ReadMebibytes(const char* Name, const std::size_t Default, const std::size_t Maximum)
        -> std::size_t
    {
        const auto* Value = std::getenv(Name);
        if (!Value || !*Value)
            return Default;
        char* End = nullptr;
        const auto Parsed = std::strtoull(Value, &End, 10);
        if (!End || *End != '\0' || Parsed == 0U)
            return Default;
        return static_cast<std::size_t>((std::min)(Parsed, Maximum));
    }

    inline const std::size_t FrameBytes = ReadFrameBytes();
    inline const std::size_t WarmupBytes =
        ReadMebibytes("PRISM_WS_PERF_WARMUP_MIB", 128U, 1024U) * 1024U * 1024U;
    inline const std::size_t MeasuredBytes =
        ReadMebibytes("PRISM_WS_PERF_MEASURED_MIB", 2048U, 4096U) * 1024U * 1024U;

    /**
     * @brief 为回环 WebSocket TLS 基准动态生成并安装自签证书与受信根。
     * @param[in,out] Server 接收证书与私钥的服务端 TLS 上下文。
     * @param[in,out] Client 接收信任证书并开启校验的客户端 TLS 上下文。
     */
    inline auto InstallLoopbackSelfSigned(boost::asio::ssl::context& Server, boost::asio::ssl::context& Client)
        -> void
    {
        auto* KeyContext = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        EVP_PKEY* Key = nullptr;
        if (!KeyContext || EVP_PKEY_keygen_init(KeyContext) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(KeyContext, 2048) <= 0 || EVP_PKEY_keygen(KeyContext, &Key) <= 0)
        {
            EVP_PKEY_CTX_free(KeyContext);
            EVP_PKEY_free(Key);
            throw std::runtime_error("could not generate WebSocket benchmark TLS key");
        }
        EVP_PKEY_CTX_free(KeyContext);

        auto* Certificate = X509_new();
        auto* Name = X509_NAME_new();
        auto* Store = SSL_CTX_get_cert_store(Client.native_handle());
        const bool Ready = Certificate && Name && Store && X509_set_version(Certificate, 2) > 0 &&
            ASN1_INTEGER_set(X509_get_serialNumber(Certificate), 1) > 0 &&
            X509_gmtime_adj(X509_get_notBefore(Certificate), -3600) != nullptr &&
            X509_gmtime_adj(X509_get_notAfter(Certificate), 86400) != nullptr &&
            X509_NAME_add_entry_by_txt(Name, "CN", MBSTRING_ASC,
                reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0) > 0 &&
            X509_set_subject_name(Certificate, Name) > 0 && X509_set_issuer_name(Certificate, Name) > 0 &&
            X509_set_pubkey(Certificate, Key) > 0 && X509_sign(Certificate, Key, EVP_sha256()) > 0 &&
            SSL_CTX_use_certificate(Server.native_handle(), Certificate) == 1 &&
            SSL_CTX_use_PrivateKey(Server.native_handle(), Key) == 1 &&
            X509_STORE_add_cert(Store, Certificate) == 1;
        X509_NAME_free(Name);
        X509_free(Certificate);
        EVP_PKEY_free(Key);
        if (!Ready)
        {
            throw std::runtime_error("could not install WebSocket benchmark TLS certificate");
        }
        Client.set_verify_mode(boost::asio::ssl::verify_peer);
    }
} // namespace Prism::Tests::WsBulkPerfControl
