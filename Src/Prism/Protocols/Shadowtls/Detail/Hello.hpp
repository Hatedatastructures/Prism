/**
 * @file Hello.hpp
 * @brief ShadowTLS Hello 记录解析与 SessionId 认证。
 */

#pragma once

#include <openssl/crypto.h>
#include <openssl/hmac.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Shadowtls/Types.hpp>

namespace Prism::Shadowtls::Detail
{

    /** @brief SessionId 认证标记生成所需的借用输入和输出。 */
    struct SessionIdInput
    {
        /** @brief 计算标记所用的密码。 */
        std::string_view password;
        /** @brief 不含 TLS record 头的 ClientHello 握手数据。 */
        std::span<const std::uint8_t> ClientHello;
        /** @brief 参与计算并接收末尾认证标记的 32 字节 SessionId。 */
        std::span<std::uint8_t, TlsSessionIdSz> SessionId;
    };

    /**
     * @brief 完整 TLS ClientHello 记录的只读视图。
     * @note 视图借用输入缓冲，输入被修改或销毁后不得继续使用。
     */
    struct ClientHelloRecord
    {
        /** @brief 含握手头的 ClientHello。 */
        std::span<const std::uint8_t> Hello{};
        /** @brief 认证 SessionId。 */
        std::span<const std::uint8_t> SessionId{};
        /** @brief SessionId 相对于完整记录的字节偏移。 */
        std::size_t SessionIdOffset{0};
    };

    /**
     * @brief 完整 TLS ServerHello 记录的只读视图。
     * @note 视图借用输入缓冲，输入被修改或销毁后不得继续使用。
     */
    struct ServerHelloRecord
    {
        /** @brief 含握手头的 ServerHello。 */
        std::span<const std::uint8_t> Hello{};
        /** @brief 服务端随机数。 */
        std::span<const std::uint8_t> Random{};
        /** @brief 服务端回送的 SessionId。 */
        std::span<const std::uint8_t> SessionId{};
        /** @brief 是否发现表示 TLS 1.3 的 supported_versions 扩展。 */
        bool Tls13{false};
    };

    /**
     * @brief 解析完整 TLS ClientHello 记录。
     * @param Record 含 TLS record 头的输入；解析结果借用此缓冲。
     * @param Parsed 接收 ClientHello 视图。
     * @return 成功返回 None；数据不足返回 NeedMore，其余格式错误返回相应错误。
     * @note ShadowTLS v3 要求首个 record 只包含一个 ClientHello，且 SessionId 固定 32 字节。
     */
    [[nodiscard]] inline auto ParseClientHelloRecord(std::span<const std::uint8_t> Record,
                                                     ClientHelloRecord& Parsed)
        -> Error
    {
        Parsed = {};
        if (Record.size() < TlsHdrsize)
        {
            return Error::NeedMore;
        }
        const auto Length = (static_cast<std::size_t>(Record[3]) << 8) | Record[4];
        if (Length > MaxTlsPlaintext)
        {
            return Error::BadLength;
        }
        const auto Total = TlsHdrsize + Length;
        if (Record.size() < Total)
        {
            return Error::NeedMore;
        }
        if (Record.size() != Total)
        {
            return Error::BadLength;
        }
        if (Record[0] != 0x16 || Record[1] != TlsRecordVersionMajor ||
            (Record[2] < 0x01 || Record[2] > TlsRecordVersionMinor))
        {
            return Error::BadMagic;
        }

        const auto Body = Record.subspan(TlsHdrsize);
        if (Body.size() < 4)
        {
            return Error::NeedMore;
        }
        if (Body[0] != HsTypeClienthello)
        {
            return Error::BadMagic;
        }
        const auto HelloLength =
            (static_cast<std::size_t>(Body[1]) << 16) | (static_cast<std::size_t>(Body[2]) << 8) | Body[3];
        if (HelloLength > Body.size() - 4)
        {
            return Error::NeedMore;
        }
        if (HelloLength + 4 != Body.size())
        {
            return Error::BadMessage;
        }
        const auto HelloBody = Body.subspan(4, HelloLength);
        if (HelloBody.size() < SessionIdStart - 4)
        {
            return Error::NeedMore;
        }
        const auto SessionLength = Body[SessionIdStart - 1];
        if (SessionLength > TlsSessionIdSz)
        {
            return Error::BadLength;
        }
        if (SessionLength != TlsSessionIdSz)
        {
            return Error::BadMessage;
        }
        if (Body.size() < SessionIdStart + SessionLength)
        {
            return Error::NeedMore;
        }
        Parsed.Hello = Body;
        Parsed.SessionId = Body.subspan(SessionIdStart, SessionLength);
        Parsed.SessionIdOffset = TlsHdrsize + SessionIdStart;
        return Error::None;
    }

    /**
     * @brief 解析完整 TLS ServerHello 记录。
     * @param Record 含 TLS record 头的输入；解析结果借用此缓冲。
     * @param Parsed 接收 ServerHello 视图；仅在解析成功后使用结果。
     * @return 成功返回 None；数据不足返回 NeedMore，其余格式错误返回相应错误。
     * @note 不执行证书或 Finished 校验。
     */
    [[nodiscard]] inline auto ParseServerHelloRecord(std::span<const std::uint8_t> Record,
                                                     ServerHelloRecord& Parsed)
        -> Error
    {
        Parsed = {};
        if (Record.size() < TlsHdrsize)
        {
            return Error::NeedMore;
        }
        const auto Length = (static_cast<std::size_t>(Record[3]) << 8) | Record[4];
        if (Length > MaxTlsPlaintext)
        {
            return Error::BadLength;
        }
        const auto Total = TlsHdrsize + Length;
        if (Record.size() < Total)
        {
            return Error::NeedMore;
        }
        if (Record.size() != Total)
        {
            return Error::BadLength;
        }
        if (Record[0] != 0x16 || Record[1] != TlsRecordVersionMajor ||
            (Record[2] < 0x01 || Record[2] > TlsRecordVersionMinor))
        {
            return Error::BadMagic;
        }

        const auto Body = Record.subspan(TlsHdrsize);
        if (Body.size() < 4)
        {
            return Error::NeedMore;
        }
        if (Body[0] != 2)
        {
            return Error::BadMagic;
        }
        const auto HelloLength =
            (static_cast<std::size_t>(Body[1]) << 16) | (static_cast<std::size_t>(Body[2]) << 8) | Body[3];
        if (HelloLength > Body.size() - 4)
        {
            return Error::NeedMore;
        }
        if (HelloLength + 4 != Body.size())
        {
            return Error::BadMessage;
        }
        const auto Hello = Body.subspan(4, HelloLength);
        constexpr std::size_t PrefixLength = 2 + TlsRndSize + 1;
        if (Hello.size() < PrefixLength)
        {
            return Error::NeedMore;
        }
        const auto SessionLength = static_cast<std::size_t>(Hello[PrefixLength - 1]);
        const auto CipherOffset = PrefixLength + SessionLength;
        if (SessionLength > TlsSessionIdSz)
        {
            return Error::BadLength;
        }
        if (SessionLength > Hello.size() - PrefixLength)
        {
            return Error::NeedMore;
        }
        if (CipherOffset + 2 + 1 + 2 > Hello.size())
        {
            return Error::NeedMore;
        }
        const auto ExtensionsLengthOffset = CipherOffset + 2 + 1;
        const auto ExtensionsLength = (static_cast<std::size_t>(Hello[ExtensionsLengthOffset]) << 8) |
            Hello[ExtensionsLengthOffset + 1];
        const auto ExtensionsOffset = ExtensionsLengthOffset + 2;
        if (ExtensionsLength > Hello.size() - ExtensionsOffset)
        {
            return Error::NeedMore;
        }
        if (ExtensionsOffset + ExtensionsLength != Hello.size())
        {
            return Error::BadMessage;
        }

        auto Extensions = Hello.subspan(ExtensionsOffset, ExtensionsLength);
        while (!Extensions.empty())
        {
            if (Extensions.size() < 4)
            {
                return Error::BadMessage;
            }
            const auto Type = (static_cast<std::size_t>(Extensions[0]) << 8) | Extensions[1];
            const auto ExtensionLength = (static_cast<std::size_t>(Extensions[2]) << 8) | Extensions[3];
            Extensions = Extensions.subspan(4);
            if (ExtensionLength > Extensions.size())
            {
                return Error::NeedMore;
            }
            if (Type == 43 && ExtensionLength == 2 && Extensions[0] == 0x03 && Extensions[1] == 0x04)
            {
                Parsed.Tls13 = true;
            }
            Extensions = Extensions.subspan(ExtensionLength);
        }

        Parsed.Hello = Body;
        Parsed.Random = Hello.subspan(2, TlsRndSize);
        Parsed.SessionId = Hello.subspan(2 + TlsRndSize + 1, SessionLength);
        return Error::None;
    }

    /**
     * @brief 计算并写入 SessionId 尾部的认证标记。
     * @param Input 借用的密码、握手数据和可写 SessionId。
     * @return 成功返回 None；输入长度无效返回 BadLength，HMAC 计算失败返回 IoError。
     * @note 调用方提供前 28 字节，并在计算前将末 4 字节置零以配合校验。
     */
    [[nodiscard]] inline auto GenerateSessionId(const SessionIdInput& Input)
        -> Error
    {
        const auto& Password = Input.password;
        const auto& ClientHello = Input.ClientHello;
        auto& SessionId = Input.SessionId;
        if (ClientHello.size() < SessionIdStart + TlsSessionIdSz)
        {
            return Error::BadLength;
        }
        constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
        if (Password.size() > MaxInt)
        {
            return Error::BadLength;
        }

        // HMAC-SHA1(password, ClientHello[:sidStart] + sessionID + ClientHello[sidEnd:])[:4]
        HMAC_CTX* Context = HMAC_CTX_new();
        if (!Context)
        {
            return Error::IoError;
        }
        bool Ok = HMAC_Init_ex(Context, Password.data(), static_cast<int>(Password.size()), EVP_sha1(),
                               nullptr) == 1;
        Ok = Ok && HMAC_Update(Context, ClientHello.data(), SessionIdStart) == 1;
        Ok = Ok && HMAC_Update(Context, SessionId.data(), TlsSessionIdSz) == 1;
        Ok = Ok &&
            HMAC_Update(Context, ClientHello.data() + SessionIdStart + TlsSessionIdSz,
                        ClientHello.size() - SessionIdStart - TlsSessionIdSz) == 1;
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> md{};
        std::uint32_t MdLen = 0;
        Ok = Ok && HMAC_Final(Context, md.data(), &MdLen) == 1;
        HMAC_CTX_free(Context);
        if (!Ok || MdLen < HmacSize)
        {
            return Error::IoError;
        }

        std::memcpy(SessionId.data() + TlsSessionIdSz - HmacSize, md.data(), HmacSize);
        return Error::None;
    }

    /**
     * @brief 校验 ClientHello 的 SessionId 认证标记。
     * @param Password 计算标记所用的密码。
     * @param ClientHello 含 TLS record 头的消息。
     * @return 基本字段和标记校验通过时为 true，否则为 false。
     * @note 此函数不替代完整的记录结构解析。
     */
    [[nodiscard]] inline auto VerifyClientHello(std::string_view Password,
                                                std::span<const std::byte> ClientHello)
        -> bool
    {
        constexpr std::size_t MinLen = TlsHdrsize + 1 + 3 + 2 + TlsRndSize + 1 + TlsSessionIdSz;
        if (ClientHello.size() < MinLen)
        {
            return false;
        }
        const auto* Raw = reinterpret_cast<const std::uint8_t*>(ClientHello.data());
        if (Raw[0] != 0x16 || Raw[TlsHdrsize] != HsTypeClienthello)
        {
            return false;
        }
        const std::size_t SidLenIdx = TlsHdrsize + 1 + 3 + 2 + TlsRndSize;
        if (Raw[SidLenIdx] != TlsSessionIdSz)
        {
            return false;
        }

        // 构造 HMAC 数据：hello[5:] 且 SessionId 末尾 4 字节置零
        const std::size_t DataSize = ClientHello.size() - TlsHdrsize;
        std::vector<std::uint8_t> HmacData(DataSize);
        std::memcpy(HmacData.data(), Raw + TlsHdrsize, DataSize);
        const std::size_t HmacOffsetInData = SessionIdStart + TlsSessionIdSz - HmacSize;
        std::memset(HmacData.data() + HmacOffsetInData, 0, HmacSize);

        // 期望 HMAC
        constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
        if (Password.size() > MaxInt)
        {
            return false;
        }
        HMAC_CTX* Context = HMAC_CTX_new();
        if (!Context)
        {
            return false;
        }
        bool Ok = HMAC_Init_ex(Context, Password.data(), static_cast<int>(Password.size()), EVP_sha1(),
                               nullptr) == 1;
        Ok = Ok && HMAC_Update(Context, HmacData.data(), HmacData.size()) == 1;
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> md{};
        std::uint32_t MdLen = 0;
        Ok = Ok && HMAC_Final(Context, md.data(), &MdLen) == 1;
        HMAC_CTX_free(Context);
        if (!Ok || MdLen < HmacSize)
        {
            return false;
        }

        // 客户端 tag
        const std::size_t ClientHmacOffset = SidLenIdx + 1 + TlsSessionIdSz - HmacSize;
        return CRYPTO_memcmp(md.data(), Raw + ClientHmacOffset, HmacSize) == 0;
    }

} // namespace Prism::Shadowtls::Detail
