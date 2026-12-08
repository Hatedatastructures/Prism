/**
 * @file Credit.hpp
 * @brief TrustTunnel HTTP/2 接收信用归还适配器。
 */

#pragma once

#include <Prism/Protocols/Proxy/TrustTunnel/H2Detail/Transport.hpp>

namespace Prism::Trusttunnel::Detail
{
    /** @brief 把实际消费的字节归还给同一 H2 会话并提交窗口更新。 */
    struct H2Credit final
    {
        /** @brief 接收消费账目的 HTTP/2 会话弱引用。 */
        std::weak_ptr<Prism::Http2::Session> Session;

        /** @brief 需要刷新控制帧的写泵弱引用。 */
        std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;

        /**
         * @brief 归还消费信用并按需刷新控制帧。
         * @param StreamId HTTP/2 流标识。
         * @param Bytes 要归还的字节数。
         * @return 等待信用处理结束，失败时返回会话或写泵错误。
         */
        [[nodiscard]] auto operator()(std::int32_t StreamId, std::size_t Bytes) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 归还丢弃数据的信用并按需投递控制帧。
         * @param StreamId HTTP/2 流标识。
         * @param Bytes 要归还的字节数。
         * @return 成功返回空结果，会话或写泵不可用时返回错误。
         */
        [[nodiscard]] auto Discard(std::int32_t StreamId, std::size_t Bytes) const
            -> std::expected<void, Prism::Fault::Failure>;

    private:
        /** @brief 保存 HTTP/2 接收信用归还请求。 */
        struct Request final
        {
            /** @brief 信用归还对应的 HTTP/2 会话弱引用。 */
            std::weak_ptr<Prism::Http2::Session> Session;

            /** @brief 信用归还后需要刷新控制帧的写泵弱引用。 */
            std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;

            /** @brief 要归还信用的 HTTP/2 流标识。 */
            std::int32_t StreamId;

            /** @brief 已消费或丢弃的字节数。 */
            std::size_t Bytes;
        };

        /**
         * @brief 归还请求中的信用并刷新必要的控制帧。
         * @param Value 按值持有会话、写泵、流和字节数的请求。
         * @return 等待信用处理结束；会话或写泵失效时返回 ConnectionAborted。
         */
        [[nodiscard]] static auto Return(Request Value)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };
} // namespace Prism::Trusttunnel::Detail
