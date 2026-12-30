/**
 * @file H2Metric.hpp
 * @brief 真实 Mux root 的 HTTP/2 刷写与读取辅助。
 */
#pragma once

#include "../State/RootStats.hpp"
#include "../State/RootWork.hpp"
#include "../State/RootXfer.hpp"
#include "MatrixCtrl.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /**
     * @brief 收集并完整写入待发的 HTTP/2 字节。
     * @param State 持有至等待结束的真实 Mux 测试状态。
     * @param Session 持有至等待结束的 HTTP/2 会话。
     * @return 无待发字节或完整写入时返回 true，写入失败时返回 false。
     */
    inline auto FlushRealH2(const std::shared_ptr<RootState>& State,
        const std::shared_ptr<Prism::Http2::Session>& Session)
        -> Net::awaitable<bool>
    {
        std::vector<std::byte> Wire;
        if (!Session->Collect(Wire))
        {
            co_return true;
        }
        const auto Written = co_await State->Peer->Client->WriteExact(Wire);
        co_return Written.Failure.Succeeded() && Written.Bytes == Wire.size();
    }

    /**
     * @brief 泵送 HTTP/2 字节直至收到规定字节数。
     * @param Context 持有至等待结束的 Mux 测试上下文。
     * @param Required 对端已接收字节数须达到的下限。
     * @return 达到下限时返回 true，读取、解析或写入失败时返回 false。
     */
    inline auto PumpRealH2(const std::shared_ptr<RealH2Context>& Context, const std::size_t Required)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 4096> Buffer{};
        while (Context->Received.size() < Required)
        {
            const auto Read = co_await Context->State->Peer->Client->ReadSome(Buffer);
            if (Read.Failure.Failed() || Read.Bytes == 0U)
            {
                co_return false;
            }
            std::error_code FeedError;
            if (!Context->Session->Feed(std::span(Buffer).first(Read.Bytes), FeedError) || FeedError)
            {
                co_return false;
            }
            std::vector<std::byte> Wire;
            if (Context->Session->Collect(Wire))
            {
                const auto Written = co_await Context->State->Peer->Client->WriteExact(Wire);
                if (Written.Failure.Failed() || Written.Bytes != Wire.size())
                {
                    co_return false;
                }
            }
        }
        co_return true;
    }
} // namespace Prism::Testing::MuxRealRoot
