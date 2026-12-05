/**
 * @file DataSubmit.hpp
 * @brief TrustTunnel H2 DATA 分块接纳与窗口背压 owner。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <Prism/Protocols/Http2/Detail/WirePump.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Trusttunnel/Http2/Server/Types.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>

namespace Prism::Trusttunnel::Detail
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;

    /** @brief 持有会话和写泵观察句柄，借用待提交数据。 */
    struct Http2ServerDataRequest final
    {
        /** @brief 提交期间保活的 HTTP/2 会话。 */
        std::shared_ptr<H2::Session> Session;
        /** @brief 可提升为共享句柄的写泵观察句柄。 */
        std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;
        /** @brief 目标流标识。 */
        std::int32_t StreamId{0};
        /** @brief 待提交的字节，须保持有效且不变至写入协程复制；无法观察复制时保持至等待返回。 */
        std::span<const std::byte> Data;
    };

    /** @brief 将服务端 DATA 提交给 HTTP/2 写泵。 */
    struct Http2ServerDataWriter final
    {
        /** @brief 提交期间保活的 HTTP/2 会话。 */
        std::shared_ptr<H2::Session> Session;
        /** @brief 可提升为共享句柄的写泵观察句柄。 */
        std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;

        /**
         * @brief 提交指定流的 DATA。
         * @param StreamId HTTP/2 流标识。
         * @param Data 待提交的字节，须保持有效且不变至协程复制；无法观察复制时保持至等待返回。
         * @return 等待写泵装配回执；成功不保证底层物理写完，失败时返回对应错误。
         */
        [[nodiscard]] auto operator()(const std::int32_t StreamId,
                                      const std::span<const std::byte> Data) const
            -> Net::awaitable<Http2ServerResult>;

        /**
         * @brief 将持有的会话与借用的数据交给写泵。
         * @param Value 包含目标流、会话和数据的请求；数据借用期限见请求类型。
         * @return 等待写泵装配回执；写泵已释放时返回 ConnectionAborted，其他失败返回写泵错误。
         */
        [[nodiscard]] static auto Run(Http2ServerDataRequest Value)
            -> Net::awaitable<Http2ServerResult>;
    };

    /** @brief 持有会话、写泵观察句柄和待结束的流标识。 */
    struct Http2ServerFinishRequest final
    {
        /** @brief 结束操作期间保活的 HTTP/2 会话。 */
        std::shared_ptr<H2::Session> Session;
        /** @brief 可提升为共享句柄的写泵观察句柄。 */
        std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;
        /** @brief 待结束的流标识。 */
        std::int32_t StreamId{0};
    };

    /** @brief 请求写泵结束指定 HTTP/2 流。 */
    struct Http2ServerFinisher final
    {
        /** @brief 结束操作期间保活的 HTTP/2 会话。 */
        std::shared_ptr<H2::Session> Session;
        /** @brief 可提升为共享句柄的写泵观察句柄。 */
        std::weak_ptr<Prism::Http2::Detail::WirePump> Wire;

        /**
         * @brief 请求结束指定流的写入。
         * @param StreamId 待结束的 HTTP/2 流标识。
         * @return 等待结束帧写到底层；写泵已释放或写入失败时返回错误。
         */
        [[nodiscard]] auto operator()(const std::int32_t StreamId) const
            -> Net::awaitable<Http2ServerResult>;

        /**
         * @brief 使用持有的会话和写泵结束指定流。
         * @param Value 包含会话、写泵观察句柄和流标识的请求。
         * @return 等待结束帧写到底层；写泵已释放或写入失败时返回错误。
         */
        [[nodiscard]] static auto Run(Http2ServerFinishRequest Value)
            -> Net::awaitable<Http2ServerResult>;
    };
} // namespace Prism::Trusttunnel::Detail
