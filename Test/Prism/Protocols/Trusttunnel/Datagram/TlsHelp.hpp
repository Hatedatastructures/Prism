/** @file TlsHelp.hpp @brief TrustTunnel 测试 TLS 证书与 H2 ALPN。 */
#pragma once

#include <boost/asio/ssl/context.hpp>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cstring>

namespace
{
    /**
     * @brief 为测试 TLS 上下文生成并安装自签证书。
     * @param[in,out] Context 接收证书和私钥的 TLS 上下文。
     * @return 全部操作成功返回 true，否则返回 false。
     */
    [[nodiscard]] auto LoadSelfSigned(boost::asio::ssl::context& Context)
        -> bool
    {
        auto* KeyContext = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        EVP_PKEY* Key = nullptr;
        if (!KeyContext || EVP_PKEY_keygen_init(KeyContext) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(KeyContext, 2048) <= 0 || EVP_PKEY_keygen(KeyContext, &Key) <= 0)
        {
            EVP_PKEY_CTX_free(KeyContext);
            return false;
        }
        EVP_PKEY_CTX_free(KeyContext);
        auto* Certificate = X509_new();
        auto* Name = X509_NAME_new();
        const bool Ready = Certificate && Name && X509_set_version(Certificate, 2) > 0 &&
            ASN1_INTEGER_set(X509_get_serialNumber(Certificate), 1) > 0 &&
            X509_gmtime_adj(X509_get_notBefore(Certificate), 0) != nullptr &&
            X509_gmtime_adj(X509_get_notAfter(Certificate), 3600) != nullptr &&
            X509_NAME_add_entry_by_txt(Name, "CN", MBSTRING_ASC,
                                       reinterpret_cast<const unsigned char*>("trusttunnel-test"), -1, -1,
                                       0) > 0 &&
            X509_set_subject_name(Certificate, Name) > 0 && X509_set_issuer_name(Certificate, Name) > 0 &&
            X509_set_pubkey(Certificate, Key) > 0 && X509_sign(Certificate, Key, EVP_sha256()) > 0 &&
            SSL_CTX_use_certificate(Context.native_handle(), Certificate) == 1 &&
            SSL_CTX_use_PrivateKey(Context.native_handle(), Key) == 1;
        X509_NAME_free(Name);
        X509_free(Certificate);
        EVP_PKEY_free(Key);
        return Ready;
    }

    /**
     * @brief 从客户端 ALPN 列表选择 HTTP/2。
     * @param 1 未使用的 SSL 回调上下文。
     * @param[out] Output 找到 h2 时写入指向 Input 协议项的借用指针。
     * @param[out] OutputLength 找到 h2 时写入协议名长度。
     * @param Input 客户端按 wire 格式排列的 ALPN 列表。
     * @param InputLength Input 的字节长度。
     * @param 6 未使用的回调参数。
     * @return 包含 h2 时返回 SSL_TLSEXT_ERR_OK，否则返回 SSL_TLSEXT_ERR_NOACK。
     */
    auto SelectH2(SSL*, const unsigned char** Output, unsigned char* OutputLength, const unsigned char* Input,
                  unsigned int InputLength, void*)
        -> int
    {
        static constexpr unsigned char H2[] = {2, 'h', '2'};
        for (unsigned int Offset = 0; Offset + H2[0] < InputLength; Offset += Input[Offset] + 1)
        {
            if (Input[Offset] == H2[0] && std::memcmp(Input + Offset + 1, H2 + 1, H2[0]) == 0)
            {
                *Output = Input + Offset + 1;
                *OutputLength = H2[0];
                return SSL_TLSEXT_ERR_OK;
            }
        }
        return SSL_TLSEXT_ERR_NOACK;
    }

} // namespace
