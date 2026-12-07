/** @file TlsKeys.hpp @brief Native TLS 测试的证书和密钥释放器。 */
#pragma once

#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>
#include <Prism/Protocols/Transport/Tls/EchKey.hpp>
#include <Prism/Protocols/Transport/Tls/EchPrepare.hpp>
#include <Prism/Protocols/Transport/Tls/Handshake.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <utility>
#include <vector>

namespace
{
    /** @brief Boost.Asio 网络命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief Boost.Asio SSL 命名空间别名。 */
    namespace Ssl = Net::ssl;

    /** @brief 释放 OpenSSL 密钥上下文的独占指针删除器。 */
    struct PkeyContextDeleter
    {
        /**
         * @brief 释放指定的 OpenSSL 密钥上下文。
         * @param Value 要释放的上下文指针；可为空。
         */
        auto operator()(EVP_PKEY_CTX* Value) const noexcept
            -> void
        {
            EVP_PKEY_CTX_free(Value);
        }
    };

    /** @brief 释放 OpenSSL 密钥对象的独占指针删除器。 */
    struct PkeyDeleter
    {
        /**
         * @brief 释放指定的 OpenSSL 密钥对象。
         * @param Value 要释放的密钥指针；可为空。
         */
        auto operator()(EVP_PKEY* Value) const noexcept
            -> void
        {
            EVP_PKEY_free(Value);
        }
    };

    /** @brief 释放 X.509 证书的独占指针删除器。 */
    struct X509Deleter
    {
        /**
         * @brief 释放指定的 X.509 证书。
         * @param Value 要释放的证书指针；可为空。
         */
        auto operator()(X509* Value) const noexcept
            -> void
        {
            X509_free(Value);
        }
    };

    /** @brief 释放 X.509 名称的独占指针删除器。 */
    struct X509NameDeleter
    {
        /**
         * @brief 释放指定的 X.509 名称。
         * @param Value 要释放的名称指针；可为空。
         */
        auto operator()(X509_NAME* Value) const noexcept
            -> void
        {
            X509_NAME_free(Value);
        }
    };
} // namespace
