/**
 * @file ReadCompletion.hpp
 * @brief TrustTunnel HTTP/2 driver 的单次读取完成处理。
 */
#pragma once

#include <Prism/Contract/Io/IoResult.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http2/Session.hpp>

#include <cstddef>
#include <memory>
#include <span>

namespace Prism::Trusttunnel::Detail
{
    namespace Net = boost::asio;
    namespace H2 = Prism::Http2;

    /** @brief 同一次读取的借用缓冲窗口与 typed completion。 */
    struct Http2ReadCompletion final
    {
        std::span<const std::byte> Buffer;
        Prism::IoResult Result{};
    };

    /** @brief 一次 HTTP/2 输入步骤的继续/终态与首个失败。 */
    struct Http2ReadStep final
    {
        bool Terminal{false};
        Prism::Fault::Failure Failure{};
        bool ReadTerminal{false};
    };

    /**
     * @brief 先消费同次读取的 HTTP/2 字节，再返回关联终态。
     * @details 缓冲仅借用到调用返回；不关闭 session、wire 或传输。原生读错误优先于
     *          同次解析错误；成功消费输入后的底层终态可延后交给接收队列。
     *          读路径不做任何 wire 写：Feed 生成的控制帧由调用方经写泵的非阻塞
     *          冲刷入口上 wire，读 driver 永不因 wire 背压挂起（否则窗口更新停摆形成
     *          双向死锁）。
     */
    [[nodiscard]] inline auto ProcessHttp2ReadCompletion(
        const Http2ReadCompletion &Completion,
        const std::shared_ptr<H2::Session> &Session) -> Http2ReadStep
    {
        const auto &Read = Completion.Result;
        if (Read.Bytes > Completion.Buffer.size())
        {
            return Http2ReadStep{true, {Prism::Fault::Code::IoError}, false};
        }
        Prism::Fault::Failure ProcessingFailure;
        bool FeedFailed = false;
        if (Read.Bytes != 0U)
        {
            std::error_code FeedError;
            if (!Session->Feed(Completion.Buffer.first(Read.Bytes), FeedError) &&
                FeedError != make_error_code(Prism::Error::NeedMore))
            {
                FeedFailed = true;
                ProcessingFailure = FeedError
                    ? Prism::Fault::FromNative(FeedError)
                    : Prism::Fault::Failure{Prism::Fault::Code::ProtocolError};
            }
        }
        if (Read.Failure.Failed())
        {
            if (Read.Failure.Code == Prism::Fault::Code::Eof)
            {
                if (FeedFailed)
                {
                    return Http2ReadStep{true, ProcessingFailure, false};
                }
                if (ProcessingFailure.Failed())
                {
                    return Http2ReadStep{true, ProcessingFailure, true};
                }
                return Http2ReadStep{true, Read.Failure, true};
            }
            if (Read.Failure.Code != Prism::Fault::Code::Canceled)
            {
                return Http2ReadStep{true, Read.Failure, !FeedFailed};
            }
            if (ProcessingFailure.Failed())
            {
                return Http2ReadStep{true, ProcessingFailure, false};
            }
            return Http2ReadStep{true, Read.Failure, true};
        }
        if (ProcessingFailure.Failed())
        {
            return Http2ReadStep{true, ProcessingFailure, false};
        }
        if (Read.Bytes == 0U)
        {
            return Http2ReadStep{true, {Prism::Fault::Code::WouldBlock}, true};
        }
        return Http2ReadStep{};
    }
}
