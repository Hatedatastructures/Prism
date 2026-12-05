/**
 * @file Session.hpp
 * @brief HTTP/2 会话公共入口。
 * @details 协议状态由 Detail::H2State 持有。
 * @note 会话不拥有底层传输，也不启动后台协程。
 */

#pragma once

#include <Prism/Protocols/Http2/Types.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <system_error>
#include <vector>

namespace Prism::Http2
{
    namespace Net = boost::asio;

    namespace Detail
    {
        class H2State;
    }

    /**
     * @class Session
     * @brief 提供 HTTP/2 连接和流操作。
     * @details 禁止复制或移动，以保持回调目标有效。
     * @note 输入视图和头字段仅借用至同步调用返回。
     * @note SubmitData 接纳的字节由会话队列持有。
     */
    class Session final
    {
    public:
        /**
         * @brief 创建 HTTP/2 会话。
         * @param Executor 会话保存的执行器；调用方在其上串行驱动同步操作。
         * @param IsServer 是否为服务端角色。
         * @param CreditPolicy DATA 接收额度的归还策略。
         * @details 会话和底层传输由调用方持有。
         * @note 同步操作没有取消点；取消 AwaitWritable 不销毁会话。
         * @note 连接 owner 停止驱动并排空传输活动后完成销毁和关闭。
         */
        explicit Session(Net::any_io_executor Executor, bool IsServer,
            ReceiveCreditPolicy CreditPolicy = ReceiveCreditPolicy::Automatic);

        /** @brief 释放会话状态；底层传输由连接 owner 关闭。 */
        ~Session();

        /**
         * @brief 禁止复制会话。
         * @param 1 不可复制的会话。
         */
        Session(const Session&) = delete;

        /**
         * @brief 禁止复制赋值会话。
         * @param 1 不可复制的会话。
         * @return 操作已禁用，不产生返回值。
         */
        auto operator=(const Session&)
            -> Session& = delete;

        /**
         * @brief 禁止移动会话。
         * @param 1 不可移动的会话。
         */
        Session(Session&&) = delete;

        /**
         * @brief 禁止移动赋值会话。
         * @param 1 不可移动的会话。
         * @return 操作已禁用，不产生返回值。
         */
        auto operator=(Session&&)
            -> Session& = delete;

        /**
         * @brief 接收并解析 HTTP/2 字节。
         * @param Data 输入字节，仅借用至调用返回。
         * @param[out] ErrorCode 接收解析错误；解析成功时清除。
         * @return 解析成功返回 true，失败返回 false。
         */
        [[nodiscard]] auto Feed(std::span<const std::byte> Data, std::error_code& ErrorCode)
            -> bool;

        /**
         * @brief 收集当前待发送帧。
         * @param[in,out] Output 调用方拥有的输出缓冲，保留原有内容。
         * @return 设置了待收集标志时返回 true，否则返回 false。
         * @note 帧编码失败也会设置标志，返回 true 不保证有帧字节。
         */
        [[nodiscard]] auto Collect(std::vector<std::byte>& Output)
            -> bool;

        /**
         * @brief 收集待发送帧，并在允许时复用空输出的容量。
         * @param[in,out] Output 接收待发送帧，调用方发送后负责清空。
         * @param MaxRetainedBytes 可交换回内部队列的最大空缓冲容量，以字节计。
         * @return 设置了待收集标志时返回 true，否则返回 false。
         * @note 帧编码失败也会设置标志，返回 true 不保证有帧字节。
         * @note 输出容量超过上限时，由调用方负责释放。
         */
        [[nodiscard]] auto CollectReusable(std::vector<std::byte>& Output, std::size_t MaxRetainedBytes)
            -> bool;

        /**
         * @brief 查询尚在会话队列中的帧字节数。
         * @return 待发送帧的总字节数。
         */
        [[nodiscard]] auto PendingOutputBytes() const noexcept
            -> std::size_t;

        /**
         * @brief 查询尚在会话队列中的非 DATA 帧字节数。
         * @return 待发送非 DATA 帧的总字节数。
         */
        [[nodiscard]] auto PendingControlBytes() const noexcept
            -> std::size_t;

        /**
         * @brief 打开新流并提交头。
         * @param Headers 头字段，仅借用至同步编码结束。
         * @param EndStream 是否同时关闭本地发送半边。
         * @return 成功返回流 ID；服务端不支持，参数、状态或容量失败返回相应原因。
         */
        [[nodiscard]] auto OpenStream(const HeaderList& Headers, bool EndStream)
            -> std::expected<std::int32_t, Prism::Fault::Failure>;

        /**
         * @brief 向已有流提交头。
         * @param StreamId 目标流 ID。
         * @param Headers 头字段，仅借用至同步编码结束。
         * @param EndStream 是否同时关闭本地发送半边。
         * @return 成功表示帧已入队，失败保留具体原因。
         */
        [[nodiscard]] auto SubmitHeaders(std::int32_t StreamId, const HeaderList& Headers, bool EndStream)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 原子提交完整 DATA。
         * @param StreamId 目标流 ID。
         * @param Data 数据只借用至调用返回；接受后字节由会话拥有。
         * @param EndStream 接受后是否关闭本地发送半边。
         * @return 提交状态；Blocked 不排帧、不扣窗口，也不保留数据。
         */
        [[nodiscard]] auto SubmitData(std::int32_t StreamId, std::span<const std::byte> Data, bool EndStream)
            -> SubmitDataStatus;

        /**
         * @brief 将两个相邻载荷视图编码进同一组 DATA 帧。
         * @param StreamId 目标流 ID。
         * @param Parts 待发送的两个载荷视图，仅借用至调用返回。
         * @param EndStream 是否在最后一个 DATA 帧关闭本地发送半边。
         * @return 提交状态；接受后字节由会话队列拥有。
         */
        [[nodiscard]] auto SubmitDataParts(std::int32_t StreamId,
            const std::array<std::span<const std::byte>, 2>& Parts, bool EndStream)
            -> SubmitDataStatus;

        /**
         * @brief 将 DATA 帧直接装配到调用方输出缓冲。
         * @param Frame 帧信息和借用载荷；载荷须在单帧上限内，仅借用至调用返回。
         * @param[in,out] Output 接收帧字节，保留已有内容。
         * @return 提交状态；接受时按 SubmitData 的窗口规则记账。
         * @note 调用方按 WritableBytes 和 PeerMaxFrameSize 截取载荷。
         * @note 控制帧仍由 Collect 收集；调用方须按装配顺序发送，保持帧顺序。
         */
        [[nodiscard]] auto AppendData(OutboundDataFrame Frame, std::vector<std::byte>& Output)
            -> SubmitDataStatus;

        /**
         * @brief 等待流与连接窗口足以接纳完整数据块。
         * @param StreamId 目标流 ID。
         * @param RequiredBytes 所需字节数，范围为 1 至 0x7fffffff。
         * @return 等待结束后，成功表示可重试且不预约窗口；取消或失败时返回原因。
         * @details 等待期间由调用方保活会话。
         */
        [[nodiscard]] auto AwaitWritable(std::int32_t StreamId, std::size_t RequiredBytes)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询当前连接和流窗口都允许发送的最大 DATA 字节数。
         * @param StreamId 目标流 ID。
         * @return 当前可用字节数；流已关闭、不存在或没有发送额度时为零。
         * @note 必须在会话 executor 上串行调用；结果只在下次会话状态变更前有效。
         */
        [[nodiscard]] auto WritableBytes(std::int32_t StreamId) const noexcept
            -> std::size_t;

        /**
         * @brief 查询对端宣告的单帧载荷上限。
         * @return 单帧载荷上限，以字节计。
         */
        [[nodiscard]] auto PeerMaxFrameSize() const noexcept
            -> std::uint32_t;

        /**
         * @brief 连接最终关闭时封止 DATA 写入并唤醒所有等待发送窗口的协程。
         * @details 只能在会话执行器上串行调用。
         * @note 不发送帧或关闭底层传输；重复调用安全。
         * @note 等待重查时返回 ConnectionAborted；取消或等待错误可能先结束操作。
         */
        auto CloseWrites()
            -> void;

        /**
         * @brief 确认已消费的字节并按需归还接收额度。
         * @param StreamId 数据所属流。
         * @param Bytes 已消费或丢弃的数据字节数。
         * @return 自动归还策略下，有效流和非零字节返回 true；其他情况返回 false。
         * @note 延迟归还策略下，触发额度归还返回 true；返回 false 时仍可能已累计消费。
         */
        auto ConsumeData(std::int32_t StreamId, std::size_t Bytes)
            -> bool;

        /**
         * @brief 查询构造时固定的 DATA 接收额度归还策略。
         * @return 当前接收额度归还策略。
         */
        [[nodiscard]] auto CreditPolicy() const noexcept
            -> ReceiveCreditPolicy;

        /**
         * @brief 重置指定流，不关闭 HTTP/2 连接。
         * @param StreamId 目标流 ID。
         * @param ErrorCode 随 RST_STREAM 发送的错误码。
         * @return 成功表示帧已入队；非法、关闭或未知流返回相应失败。
         */
        [[nodiscard]] auto ResetStream(std::int32_t StreamId, std::uint32_t ErrorCode)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 查询会话执行器。
         * @return 会话保存的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor;

        /**
         * @brief 把 SETTINGS 编码进会话发送队列。
         * @param Entries 设置项，仅在调用期间借用。
         */
        auto SendSettings(std::span<const SettingsEntry> Entries = {})
            -> void;

        /**
         * @brief 把 PING 编码进会话发送队列。
         * @param Opaque 八字节载荷，仅在调用期间借用。
         */
        auto SendPing(std::span<const std::byte, 8> Opaque)
            -> void;

        /**
         * @brief 把 GOAWAY 编码进会话发送队列。
         * @param LastStreamId GOAWAY 中的最后流 ID。
         * @param ErrorCode GOAWAY 中的错误码；当前编码只保留低 31 位。
         */
        auto SendGoaway(std::uint32_t LastStreamId, std::uint32_t ErrorCode)
            -> void;

        /** @brief 收到 HEADERS 时同步调用；字段仅在回调期间有效。 */
        std::function<void(std::int32_t StreamId, const HeaderList& Headers, bool EndStream)> OnHeaders;

        /** @brief 收到 DATA 时同步调用；数据仅在回调期间有效。 */
        std::function<void(std::int32_t StreamId, std::span<const std::byte> Data)> OnData;

        /** @brief 收到远端 END_STREAM 或 RST_STREAM 时同步调用。 */
        std::function<void(const StreamReceiveClosure& Closure)> OnStreamClose;

    private:
        /** @brief 会话状态先于上述事件回调销毁。 */
        std::unique_ptr<Detail::H2State> State_;
    };

} // namespace Prism::Http2
