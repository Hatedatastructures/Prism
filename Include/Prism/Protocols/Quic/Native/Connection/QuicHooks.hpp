/**
 * @file QuicHooks.hpp
 * @brief 原生 QUIC 的 BoringSSL 与 ngtcp2 回调适配声明。
 */
#pragma once

#include <Prism/Protocols/Quic/Native/NativeConn.hpp>

#include <ngtcp2/ngtcp2.h>
#include <openssl/ssl.h>

#include <cstddef>
#include <cstdint>
#include <span>

namespace Prism::Quic::Detail
{
    /** @brief BoringSSL QUIC 密钥回调借用的密钥参数。 */
    struct QuicSecretData final
    {
        /** @brief BoringSSL 指定的加密层级。 */
        ssl_encryption_level_t Level;
        /** @brief 当前密码套件；处理函数不读取。 */
        const SSL_CIPHER* Cipher;
        /** @brief 调用期间借用的密钥字节。 */
        const std::uint8_t* Bytes;
        /** @brief 密钥字节数。 */
        std::size_t Length;
    };

    /** @brief BoringSSL 交给 ngtcp2 的握手字节。 */
    struct HandshakeBytes final
    {
        /** @brief 握手字节所属加密层级。 */
        ssl_encryption_level_t Level;
        /** @brief 调用期间借用的握手字节。 */
        const std::uint8_t* Bytes;
        /** @brief 握手字节数。 */
        std::size_t Length;
    };

    /** @brief BoringSSL QUIC 告警回调携带的通知。 */
    struct QuicAlert final
    {
        /** @brief 告警所属加密层级。 */
        ssl_encryption_level_t Level;
        /** @brief BoringSSL 告警编号。 */
        std::uint8_t Code;
    };

    /** @brief ngtcp2 加密握手数据回调携带的字节范围。 */
    struct CryptoEvent final
    {
        /** @brief 数据所属加密层级。 */
        ngtcp2_encryption_level Level;
        /** @brief 数据在加密流中的偏移。 */
        std::uint64_t Offset;
        /** @brief 调用期间借用的数据字节。 */
        const std::uint8_t* Bytes;
        /** @brief 数据字节数。 */
        std::size_t Length;
    };

    /** @brief ngtcp2 流数据回调携带的数据范围。 */
    struct StreamDataEvent final
    {
        /** @brief 本次流数据事件的标志。 */
        std::uint32_t Flags;
        /** @brief 接收数据的流标识。 */
        std::int64_t StreamId;
        /** @brief 数据在流中的偏移；处理函数不读取。 */
        std::uint64_t Offset;
        /** @brief 调用期间借用的数据字节。 */
        const std::uint8_t* Bytes;
        /** @brief 数据字节数。 */
        std::size_t Length;
    };

    /** @brief ngtcp2 流关闭回调携带的状态和错误。 */
    struct StreamCloseEvent final
    {
        /** @brief 流关闭标志。 */
        std::uint32_t Flags;
        /** @brief 关闭的流标识。 */
        std::int64_t StreamId;
        /** @brief 对端应用错误码。 */
        std::uint64_t AppErrorCode;
        /** @brief 流用户指针；处理函数不读取。 */
        void* StreamUserData;
    };

    /** @brief ngtcp2 版本协商回调携带的版本和客户端连接标识。 */
    struct VersionEvent final
    {
        /** @brief 对端选择的版本；处理函数不读取。 */
        std::uint32_t Version;
        /** @brief 客户端初始连接标识；处理函数不读取。 */
        const ngtcp2_cid* ClientDcid;
    };

    /** @brief 用于生成新 QUIC 连接标识的输出参数。 */
    struct ConnectionIdOutput final
    {
        /** @brief 接收连接标识的输出缓冲，可为空。 */
        ngtcp2_cid* Cid;
        /** @brief 接收无状态重置令牌的输出缓冲，可为空。 */
        std::uint8_t* Token;
        /** @brief 连接标识字节数。 */
        std::size_t CidLength;
    };

    /** @brief 将原生 QUIC 回调转交给一个连接实例。 */
    class QuicHooks final
    {
    public:
        /**
         * @brief 创建客户端或服务端使用的 ngtcp2 回调表。
         * @param Server 为 true 时创建服务端表，否则创建客户端表。
         * @return 包含本适配器与 ngtcp2 crypto 函数的回调表。
         */
        [[nodiscard]] static auto MakeCallbacks(bool Server)
            -> ngtcp2_callbacks;

        /**
         * @brief 从 BoringSSL 导出流量密钥并安装 QUIC 读密钥。
         * @param Ssl 触发回调的 TLS 会话。
         * @param Data 调用期间借用的密钥层级、套件和字节范围。
         * @return 密钥安装成功返回 1，连接或密钥安装失败返回 0。
         */
        static int SetReadSecret(SSL* Ssl, const QuicSecretData& Data);

        /**
         * @brief 从 BoringSSL 导出流量密钥并安装 QUIC 写密钥。
         * @param Ssl 触发回调的 TLS 会话。
         * @param Data 调用期间借用的密钥层级、套件和字节范围。
         * @return 密钥安装成功返回 1，连接或密钥安装失败返回 0。
         */
        static int SetWriteSecret(SSL* Ssl, const QuicSecretData& Data);

        /**
         * @brief 将 BoringSSL 握手字节提交给 ngtcp2。
         * @param Ssl 触发回调的 TLS 会话。
         * @param Data 调用期间借用的握手层级和字节范围。
         * @return 提交成功返回 1，连接或提交失败返回 0。
         */
        static int AddHandshakeData(SSL* Ssl, const HandshakeBytes& Data);

        /**
         * @brief 响应该 TLS 会话的发送飞行刷新请求。
         * @param Ssl 触发回调的 TLS 会话。
         * @return TLS 会话仍关联连接时返回 1，否则返回 0。
         */
        static int FlushFlight(SSL* Ssl);

        /**
         * @brief 接收 BoringSSL 的 QUIC 告警通知。
         * @param Ssl 触发回调的 TLS 会话。
         * @param Alert 告警层级和编号；处理函数不读取。
         * @return TLS 会话仍关联连接时返回 1，否则返回 0。
         */
        static int SendAlert(SSL* Ssl, QuicAlert Alert);

        /**
         * @brief 将 ngtcp2 握手完成事件转交给连接。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param UserData 借用的 NativeConn 指针，可为空。
         * @return 连接处理结果；UserData 为空时返回 0。
         */
        static int HandshakeCompleted(ngtcp2_conn* Conn, void* UserData);

        /**
         * @brief 将 ngtcp2 加密握手数据转交 BoringSSL crypto 回调。
         * @param Conn 触发回调的 ngtcp2 连接。
         * @param Data 调用期间借用的加密层级、偏移和字节范围。
         * @param UserData 借用的连接上下文。
         * @return ngtcp2 crypto 回调返回的结果码。
         */
        static int RecvCryptoData(ngtcp2_conn* Conn, const CryptoEvent& Data, void* UserData);

        /**
         * @brief 将 ngtcp2 流数据事件转交给连接。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param Data 本次流数据事件的标志、流标识和借用字节范围。
         * @param UserData 借用的 NativeConn 指针，可为空。
         * @return 连接处理结果；UserData 为空时返回 0。
         */
        static int RecvStreamData(ngtcp2_conn* Conn, const StreamDataEvent& Data, void* UserData);

        /**
         * @brief 将 ngtcp2 流打开事件转交给连接。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param StreamId 打开的流标识。
         * @param UserData 借用的 NativeConn 指针，可为空。
         * @return 连接处理结果；UserData 为空时返回 0。
         */
        static int StreamOpen(ngtcp2_conn* Conn, std::int64_t StreamId, void* UserData);

        /**
         * @brief 将 ngtcp2 流关闭事件转交给连接。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param Data 流关闭标志、流标识、应用错误码和未读取的流用户指针。
         * @param UserData 借用的 NativeConn 指针，可为空。
         * @return 始终返回 0。
         */
        static int StreamClose(ngtcp2_conn* Conn, const StreamCloseEvent& Data, void* UserData);

        /**
         * @brief 将 ngtcp2 数据报事件转交给连接。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param Data 调用期间借用的数据报字节。
         * @param UserData 借用的 NativeConn 指针，可为空。
         * @return 始终返回 0。
         */
        static int RecvDatagram(ngtcp2_conn* Conn, std::span<const std::uint8_t> Data, void* UserData);

        /**
         * @brief 接收 ngtcp2 数据报确认事件。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param DatagramId 已确认的数据报标识；实现不读取。
         * @param UserData 借用的连接上下文；实现不读取。
         * @return 始终返回 0。
         */
        static int AckDatagram(ngtcp2_conn* Conn, std::uint64_t DatagramId, void* UserData);

        /**
         * @brief 接收 ngtcp2 Retry 包事件。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param Header Retry 包头；实现不读取。
         * @param UserData 借用的连接上下文；实现不读取。
         * @return 始终返回 0。
         */
        static int RecvRetry(ngtcp2_conn* Conn, const ngtcp2_pkt_hd* Header, void* UserData);

        /**
         * @brief 接收 ngtcp2 版本协商事件。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param Data 对端版本和客户端初始连接标识；处理函数不读取。
         * @param UserData 借用的连接上下文；实现不读取。
         * @return 始终返回 0。
         */
        static int VersionNegotiation(ngtcp2_conn* Conn, const VersionEvent& Data, void* UserData);

        /**
         * @brief 为 ngtcp2 填充随机字节。
         * @param Destination 接收随机字节的缓冲，可为空。
         * @param Length 请求的字节数。
         * @param Context 可携带 NativeConn 指针的随机上下文。
         * @details 失败时清零可写缓冲并记录连接随机失败。
         */
        static auto Random(std::uint8_t* Destination, std::size_t Length,
            const ngtcp2_rand_ctx* Context)
            -> void;

        /**
         * @brief 生成新的 QUIC 连接标识和无状态重置令牌。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param Data 接收连接标识和重置令牌的输出参数。
         * @param UserData 借用的 NativeConn 指针，可为空。
         * @return 成功返回 0，参数无效或随机失败返回 NGTCP2_ERR_CALLBACK_FAILURE。
         */
        static int NewConnectionId(ngtcp2_conn* Conn, const ConnectionIdOutput& Data, void* UserData);

        /**
         * @brief 生成路径挑战数据。
         * @param Conn 触发回调的 ngtcp2 连接；实现不读取。
         * @param Data 接收固定长度挑战数据的输出缓冲，可为空。
         * @param UserData 借用的 NativeConn 指针，可为空。
         * @return 成功返回 0，参数无效或随机失败返回 NGTCP2_ERR_CALLBACK_FAILURE。
         */
        static int PathChallenge(ngtcp2_conn* Conn, std::uint8_t* Data, void* UserData);

        /**
         * @brief 记录 ngtcp2 开始验证的路径。
         * @param Path 调用期间借用的待验证路径，可为空。
         * @param FallbackPath 调用期间借用的回退路径，可为空。
         * @param Connection 受回调更新的连接。
         * @return 已记录返回 0，缺失或无法转换时返回 NGTCP2_ERR_CALLBACK_FAILURE。
         */
        static int BeginPathValidation(const ngtcp2_path* Path,
            const ngtcp2_path* FallbackPath, NativeConn& Connection);

        /**
         * @brief 处理 ngtcp2 路径验证结果。
         * @param Event 验证事件及其借用路径。
         * @param Connection 受回调更新的连接。
         * @return 已忽略或提交成功返回 0，迁移回调失败时返回 NGTCP2_ERR_CALLBACK_FAILURE。
         */
        static int PathValidation(const PathValidationEvent& Event, NativeConn& Connection);
    };

    /** @brief 供 BoringSSL QUIC 会话安装的 TLS 回调表。 */
    extern const SSL_QUIC_METHOD QuicMethod;
} // namespace Prism::Quic::Detail
