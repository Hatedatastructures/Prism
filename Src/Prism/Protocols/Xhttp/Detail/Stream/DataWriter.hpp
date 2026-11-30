/**
 * @file DataWriter.hpp
 * @brief XHTTP Stream-one 两端共用的 HTTP/2 DATA 推进。
 */
#pragma once

#include <Prism/Contract/Ingress/InboundAdmission.hpp>
#include <Prism/Contract/Io/IoResult.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/Transport.hpp>
#include <Prism/Protocols/Xhttp/Detail/Wire.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail
{
    struct StreamDataWrite final
    {
        std::int32_t StreamId;
        std::span<const std::byte> Data;
    };

    /** @brief 在连接最终关闭时唤醒等待窗口的 writer，保留可能的关闭首因。 */
    [[nodiscard]] inline auto SealStreamWrites(const SharedH2Session& Session) noexcept
        -> Prism::Fault::Failure
    {
        if (!Session)
            return {};
        try
        {
            Session->CloseWrites();
            return {};
        }
        catch (...)
        {
            return Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
        }
    }

    /**
     * @brief 在原写队列的单 executor 上提交本次逻辑写，按连接及流的可用额度前进。
     * @details Owner 以值保活会话和 wire；Data 按写队列契约借用至返回。
     *          字节数只包含已完成 wire 写的前缀，能与后续失败一起交付。
     *          END_STREAM 和底层关闭由连接 owner 的原入口负责。
     */
    template <typename State>
    [[nodiscard]] auto SubmitStreamData(std::shared_ptr<State> Owner, StreamDataWrite Request)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Owner)
        {
            co_return Prism::IoResult{
                0, Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe))};
        }
        co_return co_await Owner->Wire->WriteData(Request.StreamId, Request.Data);
    }

    /** @brief 明文交付后归还接收信用，并让唯一 wire writer 发送控制帧。 */
    template <typename State>
    [[nodiscard]] auto ReturnStreamCredit(std::shared_ptr<State> Owner, std::size_t Bytes)
        -> Net::awaitable<XhttpTransport::WriteResult>
    {
        if (!Owner || !Owner->Session || !Owner->Wire || !Owner->Transport)
            co_return XhttpTransport::WriteResult{};
        if (Owner->Session->ConsumeData(Owner->Transport->StreamId_, Bytes))
            co_return co_await Owner->Wire->FlushControl();
        co_return XhttpTransport::WriteResult{};
    }
} // namespace Prism::Xhttp::Detail
