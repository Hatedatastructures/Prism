/**
 * @file TransReq.hpp
 * @brief TrustTunnel HTTP/2 transport 的排队写入请求类型。
 */

#pragma once

#include "H2Carrier.hpp"

namespace Prism::Trusttunnel::Detail
{
    /** @brief 保存创建 HTTP/2 流写入请求的参数。 */
    struct H2Carrier::WriteRequestOptions final
    {
        /** @brief 写入请求使用的执行器。 */
        Net::any_io_executor Executor;

        /** @brief 目标 HTTP/2 流标识。 */
        std::int32_t StreamId;

        /** @brief 构造期间复制到请求的只读字节视图。 */
        std::span<const std::byte> Bytes;

        /** @brief 本次写入是否同时发送 END_STREAM。 */
        bool EndStream{false};
    };

    /** @brief 持有排队写入的数据及完成信号。 */
    struct H2Carrier::WriteRequest
    {
        /**
         * @brief 复制数据并创建单槽完成信号。
         * @param Options 按值取用的流、字节和结束标记。
         */
        explicit WriteRequest(WriteRequestOptions Options);

        /** @brief 目标 HTTP/2 流标识。 */
        std::int32_t StreamId;

        /** @brief 拥有型待写字节。 */
        std::vector<std::byte> Data;

        /** @brief 本次请求是否结束发送方向。 */
        bool EndStream{false};

        /** @brief 单槽写入结果通知；绑定前缓冲请求可为空。 */
        std::shared_ptr<WriteSignal> Done;
    };
} // namespace Prism::Trusttunnel::Detail

#include "TransAct.hpp"
