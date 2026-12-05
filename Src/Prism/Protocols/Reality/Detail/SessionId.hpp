/**
 * @file SessionId.hpp
 * @brief Reality SessionId 认证密封、解析与 ShortId 编解码。
 * @details Nonce 使用 ClientRandom 后 12 字节。
 * @note AAD 使用清零 SessionId 区的 ClientHello。
 * @note 明文固定为 16 字节，密文固定为 32 字节（16 字节密文加 16 字节 tag）。
 */

#pragma once

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <expected>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Reality/CarrTypes.hpp>
#include <Prism/Protocols/Reality/Detail/KeyMat.hpp>

namespace Prism::Reality::Detail
{

    namespace AuthenticationDetail
    {

        /**
         * @brief 解析一个十六进制字符。
         * @param Character 待解析字符。
         * @return 有效字符返回 0 到 15，否则返回 -1。
         */
        [[nodiscard]] inline auto HexNibble(const char Character) noexcept
            -> int
        {
            if (Character >= '0' && Character <= '9')
            {
                return Character - '0';
            }
            if (Character >= 'a' && Character <= 'f')
            {
                return Character - 'a' + 10;
            }
            if (Character >= 'A' && Character <= 'F')
            {
                return Character - 'A' + 10;
            }
            return -1;
        }

    } // namespace AuthenticationDetail

    /** @brief 借用 SessionId 密封所需的密钥、随机数、明文和 ClientHello。 */
    struct SessionIdSealInput
    {
        /** @brief 32 字节认证密钥。 */
        std::span<const std::uint8_t> AuthKey;
        /** @brief 32 字节 TLS ClientRandom。 */
        std::span<const std::uint8_t> ClientRandom;
        /** @brief 16 字节明文。 */
        std::span<const std::uint8_t> plain;
        /** @brief 原始 ClientHello 消息，用于构造 AAD。 */
        std::span<const std::uint8_t> hello;
    };

    /** @brief 借用 SessionId 解密所需的密钥、随机数、密文和 ClientHello。 */
    struct SessionIdOpenInput
    {
        /** @brief 32 字节认证密钥。 */
        std::span<const std::uint8_t> AuthKey;
        /** @brief 32 字节 TLS ClientRandom。 */
        std::span<const std::uint8_t> ClientRandom;
        /** @brief 16 字节密文及其 16 字节认证标签。 */
        std::span<const std::uint8_t> cipher;
        /** @brief 原始 ClientHello 消息，用于构造 AAD。 */
        std::span<const std::uint8_t> hello;
    };

    /**
     * @brief Seal SessionId（客户端侧，对齐 mihomo reality.go）。
     * @param Input 借用的密封输入，调用期间保持有效。
     * @param[out] Output 输出 32 字节密文和标签；失败时清零。
     * @return 密封成功返回 false，输入无效或加密失败返回 true。
     */
    [[nodiscard]] inline auto SealSessionId(const SessionIdSealInput& Input,
                                            std::array<std::uint8_t, SessionIdAuthLen>& Output)
        -> bool
    {
        Output.fill(0);
        constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
        if (Input.AuthKey.size() != KeyLen || Input.plain.size() != 16 || Input.ClientRandom.size() != 32 ||
            Input.hello.size() < 39 + 32 || Input.hello.size() > MaxInt)
        {
            return true;
        }
        // AAD：hello 且 SessionId 区（偏移 39 起 32 字节）清零。
        std::vector<std::uint8_t> AAD(Input.hello.begin(), Input.hello.end());
        std::memset(AAD.data() + 39, 0, 32);

        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx)
        {
            return true;
        }
        int Len = 0;
        bool Ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, Input.AuthKey.data(),
                                     Input.ClientRandom.data() + 20) == 1;
        if (Ok && !AAD.empty())
        {
            Ok = EVP_EncryptUpdate(ctx, nullptr, &Len, AAD.data(), static_cast<int>(AAD.size())) == 1;
        }
        if (Ok)
        {
            Ok = EVP_EncryptUpdate(ctx, Output.data(), &Len, Input.plain.data(),
                                   static_cast<int>(Input.plain.size())) == 1;
        }
        int OutLen = 0;
        if (Ok)
        {
            OutLen = Len;
        }
        if (Ok)
        {
            Ok = EVP_EncryptFinal_ex(ctx, Output.data() + OutLen, &Len) == 1;
            OutLen += Len;
        }
        if (Ok && OutLen == 16)
        {
            Ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, Output.data() + OutLen) == 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        if (!Ok || OutLen != 16)
        {
            Output.fill(0);
            return true;
        }
        return false;
    }

    /**
     * @brief Open SessionId（服务端侧）。
     * @param Input 借用的解密输入，调用期间保持有效。
     * @param[out] Output 输出 16 字节明文；失败时清零。
     * @return 解密成功返回 false，输入无效或认证解密失败返回 true。
     */
    [[nodiscard]] inline auto OpenSessionId(const SessionIdOpenInput& Input,
                                            std::array<std::uint8_t, 16>& Output)
        -> bool
    {
        Output.fill(0);
        constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
        if (Input.AuthKey.size() != KeyLen || Input.cipher.size() != SessionIdAuthLen ||
            Input.ClientRandom.size() != 32 || Input.hello.size() < 39 + 32 || Input.hello.size() > MaxInt)
        {
            return true;
        }
        std::vector<std::uint8_t> AAD(Input.hello.begin(), Input.hello.end());
        std::memset(AAD.data() + 39, 0, 32);

        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx)
        {
            return true;
        }
        int Len = 0;
        bool Ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, Input.AuthKey.data(),
                                     Input.ClientRandom.data() + 20) == 1;
        if (Ok && !AAD.empty())
        {
            Ok = EVP_DecryptUpdate(ctx, nullptr, &Len, AAD.data(), static_cast<int>(AAD.size())) == 1;
        }
        if (Ok)
        {
            Ok = EVP_DecryptUpdate(ctx, Output.data(), &Len, Input.cipher.data(), 16) == 1;
        }
        int OutLen = 0;
        if (Ok)
        {
            OutLen = Len;
        }
        if (Ok)
        {
            Ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                     const_cast<std::uint8_t*>(Input.cipher.data()) + 16) == 1;
        }
        if (Ok)
        {
            Ok = EVP_DecryptFinal_ex(ctx, Output.data() + OutLen, &Len) == 1;
            OutLen += Len;
        }
        EVP_CIPHER_CTX_free(ctx);
        if (!Ok || OutLen != 16)
        {
            Output.fill(0);
            return true;
        }
        return false;
    }

    /**
     * @brief 解析十六进制 ShortId（最多 8 字节）。
     * @param Hex 偶数长度十六进制字符串。
     * @param Output 接收 ShortId；成功时不足 8 字节在末尾补零，失败时可能部分写入。
     * @return 解析成功返回 false，长度或字符无效时返回 true。
     */
    [[nodiscard]] inline auto ParseShortId(std::string_view Hex,
                                           std::array<std::uint8_t, MaxShortIdLen>& Output)
        -> bool
    {
        Output.fill(0);
        if (Hex.size() > 16 || Hex.size() % 2 != 0)
        {
            return true;
        }
        std::size_t Pos = 0;
        for (std::size_t I = 0; I < Hex.size(); I += 2)
        {
            const int Hi = AuthenticationDetail::HexNibble(Hex[I]);
            const int Lo = AuthenticationDetail::HexNibble(Hex[I + 1]);
            if (Hi < 0 || Lo < 0)
            {
                return true;
            }
            Output[Pos++] = static_cast<std::uint8_t>((Hi << 4) | Lo);
        }
        return false;
    }

    /** @brief 保存认证通过的客户端握手材料。 */
    struct AuthenticatedClient final
    {
        /** @brief 派生得到的认证密钥。 */
        std::array<std::uint8_t, KeyLen> AuthKey{};
        /** @brief 后续服务端握手回显的客户端 SessionId。 */
        std::array<std::uint8_t, SessionIdAuthLen> SessionId{};
    };

    /**
     * @brief 校验 SessionId 和 ShortId，构造服务端握手的认证材料。
     * @param Request 包含客户端握手数据和服务端配置的请求。
     * @return 认证成功返回材料；格式、名称、密钥交换或认证失败时返回对应错误。
     */
    [[nodiscard]] inline auto AuthenticateClient(const PreparedRequest& Request)
        -> std::expected<AuthenticatedClient, Prism::Fault::Failure>
    {
        if (Request.Random.size() != 32 || Request.SessionId.size() != SessionIdAuthLen ||
            Request.X25519Key.size() != KeyLen || Request.RawMessage.empty() ||
            Request.Config.ShortIds.empty())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        if (!Request.Config.ServerNames.empty() &&
            std::find(Request.Config.ServerNames.begin(), Request.Config.ServerNames.end(),
                      Request.ServerName) == Request.Config.ServerNames.end())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Badsni});
        }

        std::array<std::uint8_t, KeyLen> AuthShared{};
        AuthenticatedClient Result;
        if (X25519Shared(Request.Config.PrivateKey, Request.X25519Key, AuthShared))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Kexfail});
        }
        if (DeriveAuthKey(AuthShared, Request.Random, Result.AuthKey))
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Kdferr});
        }

        std::array<std::uint8_t, 16> SessionPlain{};
        if (OpenSessionId(
                SessionIdOpenInput{Result.AuthKey, Request.Random, Request.SessionId, Request.RawMessage},
                SessionPlain) ||
            SessionPlain[0] != 0x01)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Unauth});
        }

        std::array<std::uint8_t, MaxShortIdLen> ShortId{};
        std::copy_n(SessionPlain.data() + 8, ShortId.size(), ShortId.data());
        if (std::find(Request.Config.ShortIds.begin(), Request.Config.ShortIds.end(), ShortId) ==
            Request.Config.ShortIds.end())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Unauth});
        }

        std::copy(Request.SessionId.begin(), Request.SessionId.end(), Result.SessionId.begin());
        return Result;
    }

} // namespace Prism::Reality::Detail
