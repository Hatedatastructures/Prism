/**
 * @file ReadStep.hpp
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
        /** @brief 读取缓冲窗口，须在处理期间保持有效。 */
        std::span<const std::byte> Buffer;
        /** @brief 同次读取的字节数和失败信息。 */
        Prism::IoResult Result{};
    };

    /** @brief 一次 HTTP/2 输入步骤的继续/终态与首个失败。 */
    struct Http2ReadStep final
    {
        /** @brief 本次处理后是否停止读取驱动。 */
        bool Terminal{false};
        /** @brief 终态对应的失败信息。 */
        Prism::Fault::Failure Failure{};
        /** @brief 是否将读取终态交给传输的接收队列。 */
        bool ReadTerminal{false};
    };

    /**
     * @brief 先处理同次读取的 HTTP/2 字节，再判断终态。
     * @param Completion 借用的读取窗口和结果，调用期间须有效。
     * @param Session 非空的 HTTP/2 会话共享句柄。
     * @return 是否终止驱动、对应错误及是否交付读取终态。
     * @details EOF 或取消与解析失败并存时保留解析失败。
     */
    [[nodiscard]] inline auto ProcessHttp2ReadCompletion(const Http2ReadCompletion& Completion,
                                                         const std::shared_ptr<H2::Session>& Session)
        -> Http2ReadStep
    {
        const auto& Read = Completion.Result;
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
                if (FeedError)
                {
                    ProcessingFailure = Prism::Fault::FromNative(FeedError);
                }
                else
                {
                    ProcessingFailure = {Prism::Fault::Code::ProtocolError};
                }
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
