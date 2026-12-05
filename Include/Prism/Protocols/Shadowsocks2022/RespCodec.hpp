/**
 * @file RespCodec.hpp
 * @brief Shadowsocks 2022 响应/数据报编解码
 * @details 组装和解析无状态 UDP 数据报。
 * @note 包含 SeparateHeader、目标地址及 AEAD 载荷的处理。
 * @note 密钥派生、分块数据面和请求握手分别位于 KeyDerive.hpp、
 *       ChunkCodec.hpp、ReqWire.hpp 与 ReqState.hpp。
 */

#pragma once

#include <openssl/rand.h>
#include <openssl/aes.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <vector>
#include <utility>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Utility/Crypto/AeadCtx.hpp>
#include <Prism/Protocols/Shadowsocks2022/KeyDerive.hpp>
#include <Prism/Protocols/Shadowsocks2022/Parser.hpp>
#include <Prism/Protocols/Shadowsocks2022/ReqWire.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>

namespace Prism::Shadowsocks2022
{

    /// UDP 数据报填充类型（客户端/服务端）
    inline constexpr std::uint8_t UdpType = HeaderTypeClient;
    /// UDP 数据报 AEAD 使用 AES-128-GCM，密钥固定 16 字节
    inline constexpr std::size_t AeadKeyLen = 16;
    /// SeparateHeader 总长度
    inline constexpr std::size_t SeparateHdrLen = SessionIdLen + PacketIdLen;
    /// 时间戳长度
    inline constexpr std::size_t UdpTsLen = 8;
    /// 单个 UDP 数据报载荷上限
    inline constexpr std::size_t MaxUdpPayload = 65535;
    /// 最小 UDP 地址大小：域名类型、1 字节长度、1 字节域名和 2 字节端口。
    inline constexpr std::size_t MinUdpAddressSize = 1U + 1U + 1U + 2U;
    /// 最大 UDP 地址大小：域名类型、1 字节长度、255 字节域名和 2 字节端口。
    inline constexpr std::size_t MaxUdpAddressSize = 1U + 1U + 0xFFU + 2U;
    /// 单包 padding 长度字段可表示的最大填充。
    inline constexpr std::size_t MaxUdpPaddingSize = (std::numeric_limits<std::uint16_t>::max)();
    /// SIP022 原始 UDP packet 的完整长度上限，包含 server 字段与最大 padding。
    inline constexpr std::size_t MaxUdpPacketSize = SeparateHdrLen + AeadTagLen + 1U + UdpTsLen +
        SessionIdLen + 2U + MaxUdpPaddingSize + MaxUdpAddressSize + MaxUdpPayload;
    /// SIP022 最短合法 UDP packet 的完整长度下限。
    inline constexpr std::size_t MinUdpPacketSize =
        SeparateHdrLen + AeadTagLen + 1U + UdpTsLen + 2U + MinUdpAddressSize;

    namespace detail
    {

        /**
         * @brief UDP 数据报 AEAD 加密输入
         */
        struct UdpSealInput
        {
            /** @brief 调用期间借用的 AEAD 密钥。 */
            std::span<const std::uint8_t> key;
            /** @brief 调用期间借用的 AEAD nonce。 */
            std::span<const std::uint8_t> Nonce;
            /** @brief 调用期间借用的待加密明文。 */
            std::span<const std::uint8_t> plain;
            /** @brief 调用期间借用的附加认证数据。 */
            std::span<const std::uint8_t> aad;
        };

        /**
         * @brief UDP 数据报 AEAD 解密输入
         */
        struct UdpOpenInput
        {
            /** @brief 调用期间借用的 AEAD 密钥。 */
            std::span<const std::uint8_t> key;
            /** @brief 调用期间借用的 AEAD nonce。 */
            std::span<const std::uint8_t> Nonce;
            /** @brief 调用期间借用的密文及认证标签。 */
            std::span<const std::uint8_t> cipher;
            /** @brief 调用期间借用的附加认证数据。 */
            std::span<const std::uint8_t> aad;
        };

        /**
         * @brief 对 UDP SeparateHeader 执行无填充 AES-128-ECB
         * @param Key 预共享密钥
         * @param Input 16 字节明文或密文
         * @param Encrypt true = 加密，false = 解密
         * @return 转换后的 16 字节；参数或 OpenSSL 失败返回空值
         */
        [[nodiscard]] auto CryptSeparate(std::span<const std::uint8_t> Key,
                                         std::span<const std::uint8_t, SeparateHdrLen> Input, bool Encrypt)
            -> std::optional<std::array<std::uint8_t, SeparateHdrLen>>;

        /**
         * @brief SeparateHeader AES-128 key schedule 缓存。
         * @details 轮密钥按凭据构造后只读复用。
         * @note ECB 密钥只依赖预共享密钥，复用可避免逐包分配 EVP_CIPHER_CTX 和生成轮密钥。
         * @note AES_KEY 加解密无状态，缓存不被修改时可供多线程只读使用。
         */
        struct SeparateAesKey final
        {
            /** @brief 由预共享密钥生成的 AES 轮密钥。 */
            AES_KEY Rounds{};
            /** @brief 轮密钥是否已成功初始化。 */
            bool Valid{false};
        };

        /**
         * @brief 构造 SeparateHeader AES key 缓存
         * @param Key 16 字节预共享密钥
         * @param Encrypt true = 加密轮密钥，false = 解密轮密钥
         * @return 缓存；参数非法返回 Valid=false
         */
        [[nodiscard]] auto MakeSeparateAesKey(std::span<const std::uint8_t> Key, bool Encrypt)
            -> SeparateAesKey;

        /**
         * @brief 以缓存轮密钥执行无填充 AES-128-ECB 单块变换
         * @param Cached 已构造的轮密钥缓存；方向须与 Encrypt 一致。
         * @param Input 16 字节明文或密文
         * @param Encrypt true = 加密，false = 解密
         * @return 转换后的 16 字节；缓存无效时返回空值。
         * @note 本函数不检查轮密钥方向是否匹配。
         */
        [[nodiscard]] auto CryptSeparateCached(const SeparateAesKey& Cached,
                                               std::span<const std::uint8_t, SeparateHdrLen> Input,
                                               bool Encrypt)
            -> std::optional<std::array<std::uint8_t, SeparateHdrLen>>;

        /**
         * @brief UDP 数据报单次 AES-128-GCM 加密
         * @param Input 加密输入
         * @return 密文 + 16B tag；失败返回空
         */
        [[nodiscard]] auto UdpSeal(const UdpSealInput& Input)
            -> std::vector<std::uint8_t>;

        /**
         * @brief UDP 数据报单次 AES-128-GCM 解密
         * @param Input 解密输入
         * @return 明文；nullopt = 校验失败或参数非法，空 vector = 合法空载荷
         */
        [[nodiscard]] auto UdpOpen(const UdpOpenInput& Input)
            -> std::optional<std::vector<std::uint8_t>>;

    } // namespace detail

    /**
     * @brief UDP 数据报构造输入
     */
    struct UdpBuildInput
    {
        /** @brief 借用的 16 字节预共享密钥。 */
        std::span<const std::uint8_t> SessionKey;
        /** @brief 本包编号。 */
        std::uint64_t PacketId{0};
        /** @brief 借用的目标地址；构造时不可为空。 */
        const Address* Target{nullptr};
        /** @brief 借用的载荷字节。 */
        std::span<const std::uint8_t> Payload;
        /** @brief 借用的会话标识；为空时随机生成。 */
        std::span<const std::uint8_t> SessionId{};
        /** @brief 时间戳，单位为秒；为零时使用当前系统时间。 */
        std::uint64_t Timestamp{0};
        /** @brief 服务端响应中借用的对端会话标识。 */
        std::span<const std::uint8_t> RemoteSessionId{};
        /** @brief 客户端或服务端包头类型。 */
        std::uint8_t HeaderType{HeaderTypeClient};
    };

    /**
     * @brief UDP 数据报解析输入
     */
    struct UdpParseInput
    {
        /** @brief 同步借用的预共享密钥。 */
        std::span<const std::uint8_t> SessionKey;
        /** @brief 同步借用的完整 UDP 报文字节。 */
        std::span<const std::uint8_t> Packet;
        /** @brief 接收解析地址的输出指针；不可为空。 */
        Address* Target{nullptr};
        /** @brief 接收解析载荷的输出指针；不可为空。 */
        std::vector<std::uint8_t>* Payload{nullptr};
        /** @brief 可选的分离头会话标识输出。 */
        std::array<std::uint8_t, SessionIdLen>* SessionId{nullptr};
        /** @brief 可选的分离头包标识输出。 */
        std::uint64_t* PacketId{nullptr};
        /** @brief 可选的报文时间戳输出，单位为秒。 */
        std::uint64_t* Timestamp{nullptr};
        /** @brief 可选的客户端或服务端包头类型输出。 */
        std::uint8_t* HeaderType{nullptr};
        /** @brief 可选的服务端报文所携带的对端会话标识输出。 */
        std::array<std::uint8_t, SessionIdLen>* RemoteSessionId{nullptr};
        /** @brief 校验时间基准，单位为秒；零表示当前系统时间。 */
        std::uint64_t Now{0};
        /** @brief 时间戳容忍窗口，单位为秒。 */
        std::uint64_t TimeWindow{MaxTimestampSkewSeconds};
        /**
         * @brief 可选的按会话复用 AEAD 上下文。
         * @details 调用方须串行使用该上下文。
         * @note 非空时复用上下文，不逐包派生；密钥须匹配 SessionKey 和分离头对应的会话。
         * @note 为空时逐包派生密钥并构造上下文。
         */
        Prism::Crypto::AeadCtx* SessionAead{nullptr};
        /** @brief 与 SessionAead 对应的原密钥；仅在 SessionAead 为空时输出。 */
        std::vector<std::uint8_t>* DerivedSubkey{nullptr};
        /**
         * @brief 可选的按凭据复用分离头 AES 轮密钥缓存。
         * @details 为空或无效时逐包构造解密上下文。
         * @note 缓存只读复用且加解密无状态。
         */
        const detail::SeparateAesKey* HeaderKey{nullptr};
    };

    /**
     * @brief 构造 UDP 数据报（写入复用缓冲）
     * @tparam Alloc 输出缓冲的分配器类型。
     * @param Input 同步借用的构造输入。
     * @param Output 接收数据报；失败时为空。
     * @return 构造成功返回 true；参数、随机数或加密失败时返回 false。
     */
    template <typename Alloc>
    [[nodiscard]] inline auto BuildUdpPacket(const UdpBuildInput& Input,
                                             std::vector<std::uint8_t, Alloc>& Output)
        -> bool
    {
        Output.clear();
        if (!Input.Target || Input.SessionKey.size() != AeadKeyLen || Input.Payload.size() > MaxUdpPayload ||
            (Input.HeaderType != HeaderTypeClient && Input.HeaderType != HeaderTypeServer))
        {
            return false;
        }

        std::array<std::uint8_t, SessionIdLen> SessionId{};
        if (Input.SessionId.empty())
        {
            if (RAND_bytes(SessionId.data(), static_cast<int>(SessionId.size())) != 1)
            {
                return false;
            }
        }
        else if (Input.SessionId.size() != SessionIdLen)
        {
            return false;
        }
        else
        {
            std::memcpy(SessionId.data(), Input.SessionId.data(), SessionIdLen);
        }
        if (Input.HeaderType == HeaderTypeServer && Input.RemoteSessionId.size() != SessionIdLen)
        {
            return false;
        }

        std::array<std::uint8_t, SeparateHdrLen> SeparatePlain{};
        std::memcpy(SeparatePlain.data(), SessionId.data(), SessionIdLen);
        for (std::size_t I = 0; I < PacketIdLen; ++I)
        {
            SeparatePlain[SessionIdLen + I] =
                static_cast<std::uint8_t>((Input.PacketId >> (56 - I * 8)) & 0xFF);
        }
        const auto Separate = detail::CryptSeparate(
            Input.SessionKey, std::span<const std::uint8_t, SeparateHdrLen>(SeparatePlain), true);
        if (!Separate)
        {
            return false;
        }

        const auto Subkey = Prism::Shadowsocks2022::SessionKey(
            Input.SessionKey, std::span<const std::uint8_t>(SessionId), AeadKeyLen);
        std::vector<std::uint8_t> Plain;
        Plain.reserve(1 + UdpTsLen + 32 + 2 + Input.Payload.size());
        Plain.push_back(Input.HeaderType);
        std::uint64_t Timestamp;
        if (Input.Timestamp != 0)
        {
            Timestamp = Input.Timestamp;
        }
        else
        {
            Timestamp = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                                       std::chrono::system_clock::now().time_since_epoch())
                                                       .count());
        }
        for (std::size_t I = 0; I < UdpTsLen; ++I)
        {
            Plain.push_back(static_cast<std::uint8_t>((Timestamp >> (56 - I * 8)) & 0xFF));
        }
        // SIP022 / sing-shadowsocks 权威顺序：
        //   Client 帧：[type][epoch][paddingLen 2B][padding][addrport][payload]
        //   Server 帧：[type][epoch][remoteSessionId 8B][paddingLen 2B][padding]
        //              [addrport][payload]
        if (Input.HeaderType == HeaderTypeServer)
        {
            Plain.insert(Plain.end(), Input.RemoteSessionId.begin(), Input.RemoteSessionId.end());
        }
        Plain.push_back(0);
        Plain.push_back(0);
        if (!EncodeAddress(*Input.Target, Plain))
        {
            return false;
        }
        Plain.insert(Plain.end(), Input.Payload.begin(), Input.Payload.end());

        std::array<std::uint8_t, 12> Nonce{};
        std::memcpy(Nonce.data(), SeparatePlain.data() + SessionIdLen / 2, SessionIdLen / 2);
        std::memcpy(Nonce.data() + SessionIdLen / 2, SeparatePlain.data() + SessionIdLen, PacketIdLen);

        const auto BodyEnc = detail::UdpSeal(detail::UdpSealInput{Subkey, Nonce, Plain, {}});
        if (BodyEnc.empty())
        {
            return false;
        }
        Output.reserve(Separate->size() + BodyEnc.size());
        Output.insert(Output.end(), Separate->begin(), Separate->end());
        Output.insert(Output.end(), BodyEnc.begin(), BodyEnc.end());
        return true;
    }

    /**
     * @brief 构造 UDP 数据报（逐包 AEAD 无状态加密）
     * @param Input 同步借用的构造输入。
     * @return 完整数据报字节；构造失败时返回空缓冲。
     */
    [[nodiscard]] auto BuildUdpPacket(const UdpBuildInput& Input)
        -> std::vector<std::uint8_t>;

    namespace detail
    {

        /** @brief 保存 UDP 响应解析所需的会话标识、随机数和中间状态。 */
        struct UdpParseState final
        {
            /** @brief 分离头解码得到的会话标识。 */
            std::array<std::uint8_t, SessionIdLen> SessionId{};
            /** @brief 从分离头构造的报文 AEAD nonce。 */
            std::array<std::uint8_t, 12> Nonce{};
            /** @brief 解密后的报文体字节。 */
            std::vector<std::uint8_t> Body;
            /** @brief 从分离头解析的报文标识。 */
            std::uint64_t PacketId{0};
            /** @brief 从报文体解析的时间戳，单位为秒。 */
            std::uint64_t Timestamp{0};
            /** @brief 报文体中下一待解析字节的偏移。 */
            std::size_t Offset{0};
            /** @brief 已解析的客户端或服务端包头类型。 */
            std::uint8_t Type{0};
        };

        /**
         * @brief 同一凭据的 UDP 分离头解码输入。
         * @tparam KeyExtent 密钥视图的静态长度。
         * @details 密钥、缓存和包只同步借用至返回。
         * @note 缓存须与密钥同源且为解密轮密钥；分离头输出未经 AEAD 验证。
         */
        template <std::size_t KeyExtent = std::dynamic_extent>
        struct SeparateHeaderDecodeInput final
        {
            /** @brief 借用的分离头密钥。 */
            std::span<const std::uint8_t, KeyExtent> SessionKey;
            /** @brief 借用的分离头解密轮密钥，可为空。 */
            const SeparateAesKey* CachedKey;
            /** @brief 借用的数据报字节。 */
            std::span<const std::uint8_t> Packet;
        };

        /**
         * @brief 解码 UDP 数据报的分离头。
         * @param SessionKey 同步借用的分离头密钥。
         * @param Packet 同步借用的数据报。
         * @param[in,out] State 成功时写入会话标识、报文标识和 nonce。
         * @return 成功返回 None，密钥或数据报长度无效返回 BadLength，解密失败返回 BadAuth。
         * @note 分离头结果未经 AEAD 认证，不能据此认定身份。
         */
        [[nodiscard]] auto DecodeSeparateHeader(std::span<const std::uint8_t> SessionKey,
                                                std::span<const std::uint8_t> Packet, UdpParseState& State)
            -> Error;

        /**
         * @brief 以预构造 AES 轮密钥缓存解密分离头。
         * @param Input 同步借用的密钥、缓存和数据报。
         * @param[in,out] State 接收分离头解码结果的状态。
         * @return 成功返回 None，长度或解密失败时返回对应错误。
         * @note 有效缓存可跳过逐包 EVP 分配；缓存为空或无效时使用普通解码路径。
         * @note 分离头结果未经 AEAD 认证，不能据此认定身份。
         */
        [[nodiscard]] auto DecodeSeparateHeaderCached(const SeparateHeaderDecodeInput<>& Input,
                                                      UdpParseState& State)
            -> Error;

        /**
         * @brief 使用同一凭据刚解出的分离头完成认证和解析。
         * @param Input 同步借用的密钥、报文和输出位置。
         * @param[in,out] State 已解析的分离头和待更新的中间状态。
         * @return 成功返回 None，失败返回长度、认证或格式错误。
         * @note 分离头状态未经认证，不得提前使用。
         */
        [[nodiscard]] auto ParseDecodedUdpPacket(const UdpParseInput& Input, UdpParseState& State)
            -> Error;

        /**
         * @brief 使用分离头结果解密 UDP 报文体。
         * @param Input 同步借用的解析输入，提供会话密钥、可选 AEAD 和子密钥输出。
         * @param Packet 同步借用的完整 UDP 数据报，须至少包含分离头和认证标签。
         * @param[in,out] State 读取分离头结果并接收解密后的报文体。
         * @return 认证和解密成功返回 None，认证失败返回 BadAuth。
         */
        [[nodiscard]] auto OpenUdpBody(const UdpParseInput& Input,
                                       std::span<const std::uint8_t> Packet, UdpParseState& State)
            -> Error;

        /**
         * @brief 校验已解密报文体的类型、时间戳及填充。
         * @param Input 同步借用的时间窗口及可选远端会话标识输出。
         * @param[in,out] State 读取报文体并更新类型、时间戳和解析偏移。
         * @return 校验通过返回 None；长度或内容无效时返回对应错误。
         * @note 失败时输出和解析状态可能已部分更新。
         */
        [[nodiscard]] auto ValidateUdpBody(const UdpParseInput& Input, UdpParseState& State)
            -> Error;

        /**
         * @brief 从解密报文体解析目标地址和载荷。
         * @param Input 同步借用的非空地址和载荷输出位置。
         * @param[in,out] State 包含报文体及解析偏移的状态。
         * @return 成功返回 None，地址或长度无效时返回相应错误。
         */
        [[nodiscard]] auto ParseUdpAddressPayload(const UdpParseInput& Input, UdpParseState& State)
            -> Error;

    } // namespace detail

    /**
     * @brief 认证并解析 UDP 数据报。
     * @param Input 同步借用的输入和输出位置；Target 与 Payload 不可为空。
     * @return 成功返回 Error::None，失败返回相应协议错误。
     * @note 失败时部分输出可能已经改变。
     */
    [[nodiscard]] auto ParseUdpPacket(const UdpParseInput& Input)
        -> Error;

} // namespace Prism::Shadowsocks2022
