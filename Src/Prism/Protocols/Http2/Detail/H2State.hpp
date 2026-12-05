/**
 * @file H2State.hpp
 * @brief HTTP/2 私有会话状态的持有与装配。
 * @details 事件回调由外层 Session 持有。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Protocols/Http2/Detail/FrameProc.hpp>
#include <Prism/Protocols/Http2/Detail/CodecState.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Http2/Types.hpp>

namespace Prism::Http2::Detail
{

    /**
     * @class H2State
     * @brief 持有连接、HPACK、流表和帧处理状态。
     * @details Events 须活到本对象析构。
     * @note SETTINGS 和 GOAWAY 回调用于内部处理与测试。
     */
    class H2State final : public ControlCallbacks
    {
    public:
        /**
         * @brief 装配单条 HTTP/2 会话的协议状态。
         * @param Executor 会话使用的执行器。
         * @param IsServer 是否按服务端角色处理连接。
         * @param Events 外层事件接收对象，须活到本对象析构。
         */
        H2State(
            Net::any_io_executor Executor,
            bool IsServer,
            Session &Events)
            : Connection_(std::move(Executor), IsServer),
              Streams_(Connection_, Codec_, Events),
              Frames_(ProcessorState{
                  Connection_, Codec_, Streams_, Events, *this})
        {
        }

        /**
         * @brief 接收并解析连接输入中的完整帧。
         * @param Data 调用期间借用的输入；未完成的内容保存在连接缓冲。
         * @param[out] ErrorCode 接收解析或帧处理错误；成功时清除。
         * @return 成功接收或等待更多数据时为 true，解析或处理失败时为 false。
         */
        [[nodiscard]] auto Feed(
            std::span<const std::byte> Data,
            std::error_code &ErrorCode)
            -> bool
        {
            return Connection_.Feed(Data, ErrorCode, Frames_);
        }

        /**
         * @brief 将待发送帧收集到调用方缓冲。
         * @param[in,out] Output 接收待发送字节，保留已有内容。
         * @return 存在待收集标记时为 true，否则为 false；编码失败也会设置标记。
         */
        [[nodiscard]] auto Collect(std::vector<std::byte> &Output)
            -> bool
        {
            return Connection_.Collect(Output);
        }

        /**
         * @brief 收集待发送帧，并在允许时复用空输出的容量。
         * @param[in,out] Output 接收待发送字节，保留已有内容。
         * @param MaxRetainedBytes 允许复用的空输出容量上限，单位为字节。
         * @return 存在待收集标记时为 true，否则为 false；编码失败也会设置标记。
         */
        [[nodiscard]] auto CollectReusable(
            std::vector<std::byte> &Output,
            const std::size_t MaxRetainedBytes)
            -> bool
        {
            return Connection_.CollectReusable(Output, MaxRetainedBytes);
        }

        /**
         * @brief 查询会话中待发送的帧字节数。
         * @return 尚未收集的帧字节数。
         */
        [[nodiscard]] auto PendingOutputBytes() const noexcept
            -> std::size_t
        {
            return Connection_.PendingOutputBytes();
        }

        /**
         * @brief 查询会话中待发送的非 DATA 帧字节数。
         * @return 尚未收集的控制帧字节数。
         */
        [[nodiscard]] auto PendingControlBytes() const noexcept
            -> std::size_t
        {
            return Connection_.PendingControlBytes();
        }

        /**
         * @brief 创建客户端流并提交初始头字段。
         * @param Headers 调用期间借用的初始头字段。
         * @param EndStream 是否随头字段关闭本地发送方向。
         * @return 成功返回新流 ID；失败返回原因。
         */
        [[nodiscard]] auto OpenStream(
            const HeaderList &Headers,
            bool EndStream)
            -> std::expected<std::int32_t, Prism::Fault::Failure>
        {
            return Streams_.OpenStream(Headers, EndStream);
        }

        /**
         * @brief 为现有流提交头字段。
         * @param StreamId 目标流 ID。
         * @param Headers 调用期间借用的头字段。
         * @param EndStream 是否随头字段关闭本地发送方向。
         * @return 成功表示帧已入队；失败返回原因。
         */
        [[nodiscard]] auto SubmitHeaders(
            std::int32_t StreamId,
            const HeaderList &Headers,
            bool EndStream)
            -> std::expected<void, Prism::Fault::Failure>
        {
            return Streams_.SubmitHeaders(StreamId, Headers, EndStream);
        }

        /**
         * @brief 向指定流提交一段 DATA。
         * @param StreamId 目标流 ID。
         * @param Data 调用期间借用的载荷。
         * @param EndStream 是否随最后一帧关闭本地发送方向。
         * @return Accepted 表示已入队，Blocked 表示窗口不足，Closed 表示已关闭，Invalid 表示输入无效。
         */
        [[nodiscard]] auto SubmitData(
            std::int32_t StreamId,
            std::span<const std::byte> Data,
            bool EndStream)
            -> SubmitDataStatus
        {
            return Streams_.SubmitData(StreamId, Data, EndStream);
        }

        /**
         * @brief 将两个载荷视图提交为一组 DATA 帧。
         * @param StreamId 目标流 ID。
         * @param Parts 调用期间借用的两个载荷视图。
         * @param EndStream 是否随最后一帧关闭本地发送方向。
         * @return Accepted 表示已入队，Blocked 表示窗口不足，Closed 表示已关闭，Invalid 表示输入无效。
         */
        [[nodiscard]] auto SubmitDataParts(
            std::int32_t StreamId,
            const std::array<std::span<const std::byte>, 2> &Parts,
            bool EndStream)
            -> SubmitDataStatus
        {
            return Streams_.SubmitDataParts(StreamId, Parts, EndStream);
        }

        /**
         * @brief 将 DATA 帧直接装配到调用方输出缓冲。
         * @param Frame 目标流、结束标记和调用期间借用的载荷。
         * @param[in,out] Output 追加帧头和载荷的缓冲。
         * @return Accepted 表示已装配，Blocked 表示窗口不足，Closed 表示已关闭，Invalid 表示输入无效。
         * @details 须与其他发送操作串行调用。
         */
        [[nodiscard]] auto AppendData(OutboundDataFrame Frame, std::vector<std::byte>& Output)
            -> SubmitDataStatus
        {
            return Streams_.AppendData(Frame, Output);
        }

        /**
         * @brief 等待流与连接发送窗口满足指定字节数。
         * @param StreamId 目标流 ID。
         * @param RequiredBytes 需要同时满足的字节数。
         * @return 等待可写；取消、关闭或流无效时返回错误。
         * @details 本对象须存活至等待结束；成功不预留窗口。
         */
        [[nodiscard]] auto AwaitWritable(
            std::int32_t StreamId,
            std::size_t RequiredBytes)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return Streams_.AwaitWritable(StreamId, RequiredBytes);
        }

        /** @brief 封止出站 DATA 并唤醒可写等待者。 */
        auto CloseWrites()
            -> void
        {
            Streams_.CloseWrites();
        }

        /**
         * @brief 查询流当前可发送的字节数。
         * @param StreamId 目标流 ID。
         * @return 流与连接窗口的较小非负值；流关闭或不存在时为 0。
         */
        [[nodiscard]] auto WritableBytes(const std::int32_t StreamId) const noexcept
            -> std::size_t
        {
            return Streams_.WritableBytes(StreamId);
        }

        /**
         * @brief 查询对端允许的最大帧载荷。
         * @return 最大载荷字节数。
         */
        [[nodiscard]] auto PeerMaxFrameSize() const noexcept
            -> std::uint32_t
        {
            return Streams_.PeerMaxFrameSize();
        }

        /**
         * @brief 确认接收数据已消费。
         * @param StreamId 数据所属流 ID。
         * @param Bytes 已消费或丢弃的字节数。
         * @return 排入窗口更新时为 true；false 时仍可能已累计消费。
         */
        auto ConsumeData(std::int32_t StreamId, std::size_t Bytes)
            -> bool
        {
            return Streams_.ConsumeData(StreamId, Bytes);
        }

        /**
         * @brief 设置接收信用归还策略。
         * @param Policy 自动归还或由消费方延迟确认。
         */
        auto SetCreditPolicy(ReceiveCreditPolicy Policy)
            -> void { Streams_.SetCreditPolicy(Policy); }

        /**
         * @brief 查询当前接收信用归还策略。
         * @return 当前策略。
         */
        [[nodiscard]] auto CreditPolicy() const noexcept
            -> ReceiveCreditPolicy
        {
            return Streams_.CreditPolicy();
        }

        /**
         * @brief 重置指定流并排队 RST_STREAM。
         * @param StreamId 目标流 ID。
         * @param ErrorCode HTTP/2 流错误码。
         * @return 成功表示重置帧已入队；失败返回原因。
         */
        [[nodiscard]] auto ResetStream(
            std::int32_t StreamId,
            std::uint32_t ErrorCode)
            -> std::expected<void, Prism::Fault::Failure>
        {
            return Streams_.ResetStream(StreamId, ErrorCode);
        }

        /**
         * @brief 查询会话使用的执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Connection_.Executor();
        }

        /**
         * @brief 排队本地 SETTINGS。
         * @param Entries 调用期间借用的设置项。
         * @details 按设置更新状态，必要时调整信用。
         */
        auto SendSettings(std::span<const SettingsEntry> Entries = {})
            -> void
        {
            Streams_.SendSettings(Entries);
        }

        /**
         * @brief 排队不带确认标志的 PING。
         * @param Opaque 调用期间借用并复制的八字节数据。
         */
        auto SendPing(std::span<const std::byte, 8> Opaque)
            -> void
        {
            Streams_.SendPing(Opaque);
        }

        /**
         * @brief 排队 GOAWAY 帧。
         * @param LastStreamId 写入帧的最后流标识。
         * @param ErrorCode GOAWAY 错误码。
         */
        auto SendGoaway(std::uint32_t LastStreamId, std::uint32_t ErrorCode)
            -> void
        {
            Streams_.SendGoaway(LastStreamId, ErrorCode);
        }

    private:
        /** @brief 管理连接输入输出与流控窗口。 */
        ConnState Connection_;
        /** @brief 管理 HPACK 头字段编解码状态。 */
        CodecState Codec_;
        /** @brief 管理 HTTP/2 流和发送窗口。 */
        StreamCtrl Streams_;
        /** @brief 校验并分发连接收到的帧。 */
        FrameProc Frames_;
    };

} // namespace Prism::Http2::Detail
