/**
 * @file IdTool.hpp
 * @brief 实验专用 Reality SessionId/record 工厂。
 * @details 只驱动 SessionId 认证工具。
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include "../Channel/IdChannel.hpp"
#include <Prism/Protocols/Transport/Reality/Crypto/KeyMaterial.hpp>
#include <Prism/Protocols/Transport/Reality.hpp>

namespace Prism::Reality::Detail::Experiments
{
    namespace Net = boost::asio;
    /** @brief 持有实验 SessionId 通道的共享指针。 */
    using SharedConn = std::shared_ptr<Prism::Reality::Detail::IdChannel<>>;
    /** @brief SessionId 握手需要的随机数、Hello 和短 ID。 */
    using HandshakeParams = Prism::Reality::Detail::HandshakeParams;

    // =========================================================================
    // 配置（客户端与服务端字段分开定义）
    // =========================================================================

    /**
     * @brief SessionId 客户端握手配置。
     */
    struct ClientConfig
    {
        /** @brief 客户端 X25519 私钥，字段名称保持配置兼容。 */
        std::array<std::uint8_t, KeyLen> private_key{};
        /** @brief 内嵌于 SessionId 的短 ID。 */
        std::array<std::uint8_t, MaxShortIdLen> ShortId{};
    };

    /**
     * @brief SessionId 服务端握手配置。
     */
    struct ServerConfig
    {
        /** @brief 服务端 X25519 私钥，字段名称保持配置兼容。 */
        std::array<std::uint8_t, KeyLen> private_key{};
        /** @brief 服务端允许的短 ID，空列表拒绝所有连接。 */
        std::vector<std::array<std::uint8_t, MaxShortIdLen>> ShortIds;
    };

    /**
     * @brief SessionId 客户端连接装配输入。
     * @details 借用字段在调用期间复制。
     */
    struct ConnectParameters
    {
        /** @brief 持有底层传输的共享所有权。 */
        SharedIoTransport Upstream;
        /** @brief 借用的客户端配置。 */
        const ClientConfig& Config;
        /** @brief 借用的服务端公钥字节。 */
        std::span<const std::uint8_t> PeerPublicKey;
        /** @brief 借用的握手参数及其中的字节视图。 */
        const HandshakeParams& Params;
    };

    /**
     * @brief SessionId 服务端连接装配输入。
     * @details 借用字段在调用期间复制。
     */
    struct AcceptParameters
    {
        /** @brief 持有底层传输的共享所有权。 */
        SharedIoTransport Upstream;
        /** @brief 借用的服务端配置。 */
        const ServerConfig& Config;
        /** @brief 借用的客户端公钥字节。 */
        std::span<const std::uint8_t> PeerPublicKey;
        /** @brief 借用的握手参数及其中的字节视图。 */
        const HandshakeParams& Params;
    };

    namespace Detail
    {
        /** @brief 持有等待异步握手期间使用的参数副本。 */
        struct OwnedHandshakeData
        {
            /** @brief ClientRandom 字节副本。 */
            std::vector<std::uint8_t> ClientRandom;
            /** @brief ClientHello 字节副本。 */
            std::vector<std::uint8_t> Hello;
            /** @brief 客户端使用的短 ID。 */
            std::array<std::uint8_t, MaxShortIdLen> ShortId{};
        };

        /** @brief 持有客户端异步连接需要的所有输入。 */
        struct OwnedConnectRequest
        {
            /** @brief 拥有的底层传输。 */
            SharedIoTransport Upstream;
            /** @brief 客户端配置副本。 */
            ClientConfig Config;
            /** @brief 服务端公钥副本。 */
            std::vector<std::uint8_t> PeerPublicKey;
            /** @brief 拥有的握手参数。 */
            OwnedHandshakeData Handshake;
        };

        /** @brief 持有服务端异步接收需要的所有输入。 */
        struct OwnedAcceptRequest
        {
            /** @brief 拥有的底层传输。 */
            SharedIoTransport Upstream;
            /** @brief 服务端配置副本。 */
            ServerConfig Config;
            /** @brief 客户端公钥副本。 */
            std::vector<std::uint8_t> PeerPublicKey;
            /** @brief 拥有的握手参数。 */
            OwnedHandshakeData Handshake;
        };

        /**
         * @brief 复制借用的字节范围。
         * @param Bytes 调用期间保持有效的字节。
         * @return 拥有相同字节的数组。
         */
        [[nodiscard]] inline auto CopyBytes(std::span<const std::uint8_t> Bytes)
            -> std::vector<std::uint8_t>
        {
            std::vector<std::uint8_t> Result;
            Result.reserve(Bytes.size());
            for (const auto Byte : Bytes)
            {
                Result.push_back(Byte);
            }
            return Result;
        }

        /**
         * @brief 复制握手参数及其中借用的字节。
         * @param Params 调用期间保持有效的握手参数。
         * @return 不再借用输入的握手数据。
         */
        [[nodiscard]] inline auto SnapshotHandshake(const HandshakeParams& Params)
            -> OwnedHandshakeData
        {
            return {CopyBytes(Params.ClientRandom), CopyBytes(Params.Hello), Params.ShortId};
        }

        /**
         * @brief 使用拥有的输入创建客户端通道并发送握手。
         * @param Params 移交给协程的连接请求。
         * @return 等待发送结束后返回错误和通道；失败时通道为空。
         * @note 已创建通道时，失败会请求关闭；关闭结果不改变握手错误。
         */
        [[nodiscard]] inline auto ConnectOwned(OwnedConnectRequest Params)
            -> Net::awaitable<std::pair<Error, SharedConn>>
        {
            if (!Params.Upstream)
            {
                co_return std::pair{Error::NotOpen, SharedConn{}};
            }
            auto Connection = std::make_shared<Prism::Reality::Detail::IdChannel<>>(
                std::move(Params.Upstream), Params.Config.private_key);
            const HandshakeParams Handshake{Params.Handshake.ClientRandom, Params.Handshake.Hello,
                                            Params.Handshake.ShortId};
            const auto ErrorCode = co_await Connection->WriteHandshake(Params.PeerPublicKey, Handshake);
            SharedConn Result;
            if (ErrorCode == Error::None)
            {
                Result = SharedConn(std::move(Connection));
            }
            else
            {
                Connection->Close();
            }
            co_return std::pair{ErrorCode, std::move(Result)};
        }

        /**
         * @brief 使用拥有的输入创建服务端通道并校验握手。
         * @param Params 移交给协程的接收请求。
         * @return 等待校验结束后返回错误、短 ID 和通道；失败时通道为空。
         * @note 已创建通道时，失败会请求关闭；关闭结果不改变认证错误。
         */
        [[nodiscard]] inline auto AcceptOwned(OwnedAcceptRequest Params)
            -> Net::awaitable<std::tuple<Error, std::array<std::uint8_t, MaxShortIdLen>, SharedConn>>
        {
            if (!Params.Upstream)
            {
                co_return std::tuple{Error::NotOpen, std::array<std::uint8_t, MaxShortIdLen>{}, SharedConn{}};
            }
            auto Connection = std::make_shared<Prism::Reality::Detail::IdChannel<>>(
                std::move(Params.Upstream), Params.Config.private_key);
            std::array<std::uint8_t, MaxShortIdLen> ShortId{};
            if (Params.Config.ShortIds.empty())
            {
                Connection->Close();
                co_return std::tuple{Error::BadAuth, ShortId, SharedConn{}};
            }

            const HandshakeParams Handshake{Params.Handshake.ClientRandom, Params.Handshake.Hello,
                                            Params.Handshake.ShortId};
            auto ErrorCode = co_await Connection->ReadHandshake(Params.PeerPublicKey, Handshake, ShortId);
            SharedConn Result;
            if (ErrorCode == Error::None &&
                std::find(Params.Config.ShortIds.begin(), Params.Config.ShortIds.end(), ShortId) !=
                    Params.Config.ShortIds.end())
            {
                Result = SharedConn(std::move(Connection));
            }
            else
            {
                if (ErrorCode == Error::None)
                {
                    ErrorCode = Error::BadAuth;
                }
                Connection->Close();
            }
            co_return std::tuple{ErrorCode, ShortId, std::move(Result)};
        }
    } // namespace Detail

    // =========================================================================
    // 工厂（自由函数，握手在内部完成）
    // =========================================================================

    /**
     * @brief 创建客户端通道并发送 SessionId 握手。
     * @param Params 连接装配输入；借用的配置和字节在本函数返回前复制。
     * @return 等待发送结束后返回错误码和通道；失败时通道为空。
     */
    [[nodiscard]] inline auto Connect(ConnectParameters Params)
        -> Net::awaitable<std::pair<Error, SharedConn>>
    {
        Detail::OwnedConnectRequest Request{std::move(Params.Upstream), Params.Config,
                                            Detail::CopyBytes(Params.PeerPublicKey),
                                            Detail::SnapshotHandshake(Params.Params)};
        return Detail::ConnectOwned(std::move(Request));
    }

    /**
     * @brief 创建服务端通道并校验 SessionId 和短 ID。
     * @param Params 连接装配输入；借用的配置和字节在本函数返回前复制。
     * @return 等待校验结束后返回错误码、短 ID 和通道；失败时通道为空。
     */
    [[nodiscard]] inline auto Accept(AcceptParameters Params)
        -> Net::awaitable<std::tuple<Error, std::array<std::uint8_t, MaxShortIdLen>, SharedConn>>
    {
        Detail::OwnedAcceptRequest Request{std::move(Params.Upstream), Params.Config,
                                           Detail::CopyBytes(Params.PeerPublicKey),
                                           Detail::SnapshotHandshake(Params.Params)};
        return Detail::AcceptOwned(std::move(Request));
    }

} // namespace Prism::Reality::Detail::Experiments
