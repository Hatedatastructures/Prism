/**
 * @file DataWriter.hpp
 * @brief XHTTP Stream-one 两端共用的 HTTP/2 DATA 推进。
 */
#pragma once

#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Contract/Io/IoResult.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/StreamIo.hpp>
#include <Prism/Protocols/Xhttp/Detail/WireWriter.hpp>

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
    /** @brief 保存待提交的流标识和数据；数据须有效且不变至写入等待返回。 */
    struct StreamDataWrite final
    {
        /** @brief 待写入的 HTTP/2 流标识。 */
        std::int32_t StreamId;
        /** @brief 待提交的借用数据。 */
        std::span<const std::byte> Data;
    };

    /**
     * @brief 在连接最终关闭时唤醒等待窗口的 writer，保留可能的关闭首因。
     * @param Session 借用的会话共享句柄；为空时无需处理。
     * @return 会话为空或封止成功时返回成功状态，抛出异常时返回转换后的失败。
     */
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
            return Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception());
        }
    }

    /**
     * @brief 在原写队列的单 executor 上提交本次逻辑写，按连接及流的可用额度前进。
     * @tparam State 持有会话和写入器的状态类型。
     * @param Owner 按值保活的会话状态；为空时返回失败。
     * @param Request 数据流标识及借用至等待返回的输入。
     * @return 等待写泵装配回执，返回已装配的前缀字节数及可能的失败；成功不保证底层物理写完。
     * @note END_STREAM 和底层关闭由连接所有者负责。
     */
    template <typename State>
    [[nodiscard]] auto SubmitStreamData(std::shared_ptr<State> Owner, StreamDataWrite Request)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Owner)
        {
            co_return Prism::IoResult{0,
                                      Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe))};
        }
        co_return co_await Owner->Wire->WriteData(Request.StreamId, Request.Data);
    }

    /**
     * @brief 明文交付后归还接收信用，并在需要时刷新控制帧。
     * @tparam State 持有会话、写泵和传输的状态类型。
     * @param Owner 按值持有的会话状态；所需对象缺失时直接成功返回。
     * @param Bytes 已消费的明文字节数。
     * @return 等待所需控制帧的刷新；无须刷新时返回成功，刷新失败时返回错误。
     */
    template <typename State>
    [[nodiscard]] auto ReturnStreamCredit(std::shared_ptr<State> Owner, std::size_t Bytes)
        -> Net::awaitable<StreamIo::WriteResult>
    {
        if (!Owner || !Owner->Session || !Owner->Wire || !Owner->Transport)
            co_return StreamIo::WriteResult{};
        if (Owner->Session->ConsumeData(Owner->Transport->StreamId_, Bytes))
            co_return co_await Owner->Wire->FlushControl();
        co_return StreamIo::WriteResult{};
    }
} // namespace Prism::Xhttp::Detail
