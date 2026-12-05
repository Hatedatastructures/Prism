/**
 * @file StreamCtrl.hpp
 * @brief HTTP/2 流状态、流控和输出操作 owner。
 */

#pragma once

#include <algorithm>
#include <array>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/cancellation_type.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <span>
#include <system_error>
#include <vector>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <Prism/Protocols/Http2/Detail/ConnState.hpp>
#include <Prism/Protocols/Http2/Session.hpp>

namespace Prism::Http2::Detail
{

    /** @brief 保存 HPACK 编解码状态的连接协作者。 */
    class CodecState;

    /** @brief 按流 ID 奇偶合并已关闭流的相邻区间，保留未使用的跳号。 */
    class ClosedStreamHistory final
    {
    public:
        /**
         * @brief 记录一个已关闭的流。
         * @param StreamId 已关闭的流 ID。
         */
        auto Record(std::uint32_t StreamId)
            -> void;

        /**
         * @brief 查询流是否已记录为关闭。
         * @param StreamId 待查询的流 ID。
         * @return 已记录返回 true，否则返回 false。
         */
        [[nodiscard]] auto Contains(std::uint32_t StreamId) const noexcept
            -> bool;

        /**
         * @brief 查询已合并区间的数量。
         * @return 奇数和偶数流的区间总数。
         */
        [[nodiscard]] auto RangeCount() const noexcept
            -> std::size_t;

    private:
        /** @brief 按奇偶分组并以半流 ID 合并的关闭区间。 */
        std::array<std::map<std::uint32_t, std::uint32_t>, 2> Ranges_;
    };

    /**
     * @class StreamCtrl
     * @brief 管理流 ID、半关闭状态、窗口和所有出站帧。
     * @details 输入帧分发由 FrameProc 负责。
     */
    class StreamCtrl final
    {
    public:
        /** @brief 单条 HTTP/2 流的关闭、流控和读取状态。 */
        struct StreamState
        {
            /** @brief 本地发送方向是否已关闭。 */
            bool LocalClosed{false};
            /** @brief 远端发送方向是否已关闭。 */
            bool RemoteClosed{false};
            /** @brief 当前流发送窗口，以字节计。 */
            std::int64_t SendWindow{DefaultInitialWindow};
            /** @brief 当前流接收窗口，以字节计。 */
            std::uint32_t ReceiveWindow{DefaultInitialWindow};
            /** @brief 尚未由消费方确认的接收字节数。 */
            std::size_t OutstandingReceive{0};
            /** @brief 已消费但尚未归还流窗口的字节数。 */
            std::size_t ConsumedReceive{0};
            /** @brief 接收缓冲；当前实现未读写。 */
            std::vector<std::byte> RxPending;
            /** @brief 等待流发送窗口变化的计时器弱引用。 */
            std::vector<std::weak_ptr<Net::steady_timer>> WritableWaiters;
        };

        /**
         * @brief 绑定连接状态、头字段编码器和会话回调。
         * @param Connection 提供窗口、执行器和服务端角色的连接状态。
         * @param Codec 编码出站头字段的 HPACK 状态。
         * @param Events 接收流关闭通知的会话回调集合。
         * @details 引用对象须比本对象存活更久。
         */
        StreamCtrl(ConnState &Connection, CodecState &Codec, Session &Events);

        /**
         * @brief 新建客户端流并提交初始头字段。
         * @param Headers 初始头字段，只借用至调用返回。
         * @param EndStream 是否随初始头字段关闭本地发送半边。
         * @return 成功返回新流 ID；失败返回原因。
         */
        [[nodiscard]] auto OpenStream(const HeaderList &Headers, bool EndStream)
            -> std::expected<std::int32_t, Prism::Fault::Failure>;

        /**
         * @brief 为现有流提交头字段。
         * @param StreamId 目标流 ID。
         * @param Headers 待编码头字段，只借用至调用返回。
         * @param EndStream 是否随最后一块头字段关闭本地发送半边。
         * @return 成功表示帧已入队；失败返回原因。
         */
        [[nodiscard]] auto SubmitHeaders(
            const std::int32_t StreamId,
            const HeaderList &Headers,
            const bool EndStream)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 提交一段 DATA。
         * @param StreamId 目标流 ID。
         * @param Data 待发送载荷，只借用至调用返回。
         * @param EndStream 是否在最后一个 DATA 帧关闭本地发送半边。
         * @return Accepted 表示已入队，Blocked 表示窗口不足，Closed 表示写端已关闭，Invalid 表示输入无效。
         */
        [[nodiscard]] auto SubmitData(
            const std::int32_t StreamId,
            std::span<const std::byte> Data,
            const bool EndStream)
            -> SubmitDataStatus;

        /**
         * @brief 将两个相邻载荷视图编码进同一组 DATA 帧。
         * @param StreamId 目标流 ID。
         * @param Parts 待发送的载荷，仅借用至调用返回。
         * @param EndStream 是否在最后一个 DATA 帧关闭本地发送半边。
         * @return 提交状态；接受后字节由输出队列持有。
         */
        [[nodiscard]] auto SubmitDataParts(const std::int32_t StreamId,
            const std::array<std::span<const std::byte>, 2>& Parts, const bool EndStream)
            -> SubmitDataStatus;

        /**
         * @brief 把 DATA 帧直接装配进调用方输出缓冲，不经 TxBuffer 排队复制。
         * @param Frame 目标流、结束标记和借用载荷；调用方须按窗口及单帧上限切分。
         * @param[in,out] Output 追加帧头和载荷；失败时窗口记账不变。
         * @return 提交状态；窗口不足可返回 Blocked，单帧超限可返回 Invalid。
         * @details 与 SubmitData 在同一执行器串行调用。
         * @note 控制帧仍进入输出队列，调用方须按装配顺序发送。
         */
        [[nodiscard]] auto AppendData(OutboundDataFrame Frame, std::vector<std::byte>& Output)
            -> SubmitDataStatus;

        /**
         * @brief 等待流和连接的发送窗口满足字节数。
         * @param StreamId 目标流 ID。
         * @param RequiredBytes 需要同时满足的发送字节数。
         * @return 等待可写成功；取消、关闭或无效流返回错误。
         * @details 成功不预留窗口。
         */
        [[nodiscard]] auto AwaitWritable(
            const std::int32_t StreamId,
            const std::size_t RequiredBytes)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询流当前可发送字节数。
         * @param StreamId 待查询的流 ID。
         * @return 连接窗口与流窗口的较小非负值；关闭或不存在时为 0。
         */
        [[nodiscard]] auto WritableBytes(std::int32_t StreamId) const noexcept
            -> std::size_t;

        /** @brief 封止全部出站 DATA 并唤醒可写等待者。 */
        auto CloseWrites()
            -> void;

        /**
         * @brief 设置接收信用归还策略。
         * @param Policy 自动归还或由消费方延迟确认。
         */
        auto SetCreditPolicy(ReceiveCreditPolicy Policy)
            -> void;

        /**
         * @brief 查询当前接收信用归还策略。
         * @return 当前生效的接收信用策略。
         */
        [[nodiscard]] auto CreditPolicy() const noexcept
            -> ReceiveCreditPolicy { return CreditPolicy_; }

        /**
         * @brief 记录延迟策略下已接收的字节。
         * @param StreamId 接收 DATA 的流 ID。
         * @param Bytes 本次接收的字节数。
         * @details 仅 Deferred 策略生效。
         */
        auto RecordReceived(std::int32_t StreamId, std::size_t Bytes)
            -> void;

        /**
         * @brief 确认已消费的接收字节。
         * @param StreamId 消费数据所属的流 ID。
         * @param Bytes 本次确认消费的字节数。
         * @return 是否排入至少一个窗口更新；false 仍可能已累计信用。
         * @details 超出待确认值按剩余值处理。
         */
        auto ConsumeData(std::int32_t StreamId, std::size_t Bytes)
            -> bool;

        /**
         * @brief 丢弃已关闭流的迟到 DATA。
         * @param Bytes 已从连接接收窗口扣除的字节数。
         * @details 只归还连接级信用。
         */
        auto ConsumeClosedStreamData(const std::size_t Bytes)
            -> void;

        /**
         * @brief 排队重置并移除一条活动流。
         * @param StreamId 目标流 ID。
         * @param ErrorCode HTTP/2 流错误码。
         * @return 成功表示 RST_STREAM 已入队；失败返回原因。
         */
        [[nodiscard]] auto ResetStream(
            const std::int32_t StreamId,
            const std::uint32_t ErrorCode)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 排队一组本地 SETTINGS。
         * @param Entries 设置项，只借用至调用返回。
         * @details 按设置更新本地状态，必要时调整接收信用。
         */
        auto SendSettings(std::span<const SettingsEntry> Entries)
            -> void;

        /**
         * @brief 排队不带确认标志的 PING。
         * @param Opaque 要复制的 8 字节不透明数据。
         */
        auto SendPing(std::span<const std::byte, 8> Opaque)
            -> void;

        /**
         * @brief 排队 GOAWAY。
         * @param LastStreamId 对端可继续处理的最大流 ID。
         * @param ErrorCode GOAWAY 错误码。
         */
        auto SendGoaway(const std::uint32_t LastStreamId, const std::uint32_t ErrorCode)
            -> void;

        /**
         * @brief 查找并借用流状态。
         * @param StreamId 待查找的流 ID。
         * @return 存在时返回借用指针，不存在时为空。
         * @note 流退休或控制器销毁时指针失效。
         */
        [[nodiscard]] auto Find(const std::int32_t StreamId) noexcept
            -> StreamState*
        {
            const auto Iterator = Streams_.find(StreamId);
            if (Iterator == Streams_.end())
            {
                return nullptr;
            }
            return &Iterator->second;
        }

        /**
         * @brief 查找并借用只读流状态。
         * @param StreamId 待查找的流 ID。
         * @return 存在时返回只读借用指针，不存在时为空。
         * @note 流退休或控制器销毁时指针失效。
         */
        [[nodiscard]] auto Find(const std::int32_t StreamId) const noexcept
            -> const StreamState*
        {
            const auto Iterator = Streams_.find(StreamId);
            if (Iterator == Streams_.end())
            {
                return nullptr;
            }
            return &Iterator->second;
        }

        /**
         * @brief 查询流是否已完成或已重置。
         * @param StreamId 待查询的流 ID。
         * @return 已登记关闭时返回 true，否则返回 false。
         * @details 迟到帧仍须处理压缩与连接流控。
         */
        [[nodiscard]] auto IsClosedStream(const std::int32_t StreamId) const noexcept
            -> bool
        {
            return StreamId > 0 && ClosedStreams_.Contains(static_cast<std::uint32_t>(StreamId));
        }

        /**
         * @brief 校验入站流 ID 是否可创建或复用。
         * @param StreamId 入站帧携带的流 ID。
         * @param[out] ErrorCode 校验失败时写入协议错误。
         * @return 可处理返回 true，协议无效返回 false。
         */
        [[nodiscard]] auto ValidateIncomingStream(
            const std::uint32_t StreamId,
            std::error_code &ErrorCode) const
            -> bool;

        /**
         * @brief 登记新入站流并初始化双向窗口。
         * @param StreamId 已通过校验的入站流 ID。
         */
        auto RegisterIncomingStream(const std::uint32_t StreamId)
            -> void;

        /**
         * @brief 校验并应用对端 SETTINGS。
         * @param Entries 对端设置项。
         * @param[out] ErrorCode 校验失败时写入协议错误。
         * @return 全部有效并应用时返回 true，否则返回 false。
         * @details 校验失败不会应用任何设置项。
         */
        [[nodiscard]] auto ApplyPeerSettings(
            const std::vector<SettingsEntry> &Entries,
            std::error_code &ErrorCode)
            -> bool;

        /**
         * @brief 应用流级 WINDOW_UPDATE。
         * @param StreamId 目标流 ID。
         * @param Increment 要增加的发送窗口字节数。
         * @param[out] ErrorCode 失败时写入协议错误。
         * @return 已应用或已关闭流返回 true，其余失败返回 false。
         */
        [[nodiscard]] auto ApplyStreamWindowUpdate(
            const std::int32_t StreamId,
            const std::uint32_t Increment,
            std::error_code &ErrorCode)
            -> bool;

        /**
         * @brief 处理已确认或需要关闭的流。
         * @param StreamId 目标流 ID。
         * @param ErrorCode HTTP/2 流关闭错误码。
         * @details 已设置回调时通知 Reset 事件。
         */
        auto OnStreamCloseIf(const std::int32_t StreamId, const std::uint32_t ErrorCode)
            -> void;

        /**
         * @brief 标记流已收到远端 END_STREAM。
         * @param StreamId 目标流 ID。
         * @param ErrorCode 流关闭关联的 HTTP/2 错误码。
         * @details 仅活动流会触发回调。
         */
        auto OnRemoteEnd(const std::int32_t StreamId, const std::uint32_t ErrorCode)
            -> void;

        /**
         * @brief 查询对端允许的最大 DATA 载荷字节数。
         * @return 对端 SETTINGS 通告的最大帧载荷。
         */
        [[nodiscard]] auto PeerMaxFrameSize() const noexcept
            -> std::uint32_t
        {
            return PeerMaxFrameSize_;
        }

    public:
        /** @brief connection WINDOW_UPDATE 后重查所有待写 stream。 */
        auto WakeConnectionWaiters()
            -> void;

    private:
        /**
         * @brief 保留延迟接收信用并移除流状态。
         * @param StreamId 要退休的流 ID。
         */
        auto RetireStream(std::int32_t StreamId)
            -> void;

        /**
         * @brief 丢弃流仍未确认的延迟接收信用。
         * @param StreamId 要丢弃的流 ID。
         */
        auto DiscardStream(std::int32_t StreamId)
            -> void;

        /**
         * @brief 判断流与连接窗口是否都满足字节数。
         * @param State 要检查的流状态。
         * @param RequiredBytes 需要同时满足的发送字节数。
         * @return 两个窗口均足够时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasSendWindow(
            const StreamState &State,
            const std::size_t RequiredBytes) const noexcept
            -> bool;

        /**
         * @brief 删除等待者列表中已失效的弱引用。
         * @param Waiters 要原地清理的等待者列表。
         */
        static auto PruneWaiters(
            std::vector<std::weak_ptr<Net::steady_timer>> &Waiters)
            -> void;

        /**
         * @brief 取消并清空可写等待者。
         * @param Waiters 要唤醒的等待者列表。
         */
        static auto WakeWaiters(
            std::vector<std::weak_ptr<Net::steady_timer>> &Waiters)
            -> void;

        /**
         * @brief 增加窗口并排队 WINDOW_UPDATE。
         * @param StreamId 更新作用域，0 表示连接。
         * @param Bytes 要归还的接收字节数。
         * @param[in,out] Window 同步增加的本地窗口。
         */
        auto RestoreReceiveWindow(const std::uint32_t StreamId, const std::size_t Bytes,
            std::uint32_t& Window)
            -> void;

        /**
         * @brief 立即归还耗尽窗口中已消费的信用。
         * @param StreamId 目标流 ID。
         * @param State 目标流状态；退休后可为空。
         * @return 是否排入至少一个窗口更新。
         */
        [[nodiscard]] auto RestoreExhaustedReceiveCredit(std::int32_t StreamId, StreamState* State)
            -> bool;

        /**
         * @brief 编码并排队一条流的头字段。
         * @param StreamId 目标流 ID。
         * @param Headers 待编码头字段，只借用至调用返回。
         * @param EndStream 是否关闭本地发送半边。
         * @return 成功表示帧已入队；失败返回原因。
         */
        [[nodiscard]] auto SubmitHeadersFrame(
            const std::int32_t StreamId,
            const HeaderList &Headers,
            const bool EndStream)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 分配下一个客户端流 ID 并登记窗口。
         * @return 成功返回新流 ID；耗尽时返回错误。
         */
        [[nodiscard]] auto NextClientStreamId()
            -> std::expected<std::int32_t, Prism::Fault::Failure>;

        /**
         * @brief 选择目标流缺失时返回的错误码。
         * @param StreamId 缺失的流 ID。
         * @return 已关闭流返回 ConnectionAborted，其余返回 InvalidArgument。
         */
        [[nodiscard]] auto MissingStreamCode(const std::int32_t StreamId) const noexcept
            -> Prism::Fault::Code;

        /** @brief 提供窗口、执行器和服务端角色的连接状态。 */
        ConnState &Connection_;
        /** @brief 编码出站头字段的 HPACK 状态。 */
        CodecState &Codec_;
        /** @brief 接收流关闭通知的会话回调集合。 */
        Session &Events_;
        /** @brief 按流 ID 保存的活动流状态。 */
        std::map<std::int32_t, StreamState> Streams_;
        /** @brief 退休流尚有未确认的延迟接收字节。 */
        std::map<std::int32_t, std::size_t> RetiredReceive_;
        /** @brief 已完成或已重置流 ID 的区间历史。 */
        ClosedStreamHistory ClosedStreams_;
        /** @brief 等待连接发送窗口的可写计时器。 */
        std::vector<std::weak_ptr<Net::steady_timer>> ConnectionWaiters_;
        /** @brief 是否已封止全部出站 DATA。 */
        bool WritesClosed_{false};
        /** @brief 是否已首次通告连接级接收窗口。 */
        bool ReceiveWindowAdvertised_{false};
        /** @brief 当前接收信用归还策略。 */
        ReceiveCreditPolicy CreditPolicy_{ReceiveCreditPolicy::Automatic};
        /** @brief 已消费但未排入窗口更新的连接字节数。 */
        std::size_t ConsumedConnection_{0};
        /** @brief 下一个可分配的客户端流 ID。 */
        std::int32_t NextClientId_{1};
        /** @brief 已接受的最大入站流 ID。 */
        std::uint32_t LastRxStream_{0};
        /** @brief 本地设置通告的初始接收流窗口。 */
        std::uint32_t LocalInitialWindow_{DefaultInitialWindow};
        /** @brief 对端设置通告的初始发送流窗口。 */
        std::uint32_t PeerInitialWindow_{DefaultInitialWindow};
        /** @brief 对端允许的最大帧载荷字节数。 */
        std::uint32_t PeerMaxFrameSize_{DefaultFramePayload};
    };

} // namespace Prism::Http2::Detail
