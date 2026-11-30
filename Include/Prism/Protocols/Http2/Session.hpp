/**
 * @file Session.hpp
 * @brief HTTP/2 会话唯一公共 owner。
 * @details 本 facade 只公开连接与 stream 操作；帧、HPACK、接收 credit 和 native
 *          dispatch 状态由 Detail::SessionState 独占。构造时复制执行器与服务端角色，
 *          同步 Feed/Collect/提交调用必须由该执行器串行驱动；AwaitWritable 在同一执行器
 *          挂起并可取消。Session 不拥有底层传输，也不启动后台协程。连接 owner 停止驱动、
 *          收集待发数据并排空传输活动后销毁 Session 和关闭底层传输。
 */

#pragma once

#include <Prism/Protocols/Http2/Types.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <cstdint>
#include <memory>
#include <span>
#include <system_error>
#include <vector>

namespace Prism::Http2
{

    namespace Detail
    {
        class SessionState;
    }

    /**
     * @class Session
     * @brief 可直接消费的 HTTP/2 会话 facade。
     * @details 不可复制或移动，避免 Detail owner 保存的回调目标失效。输入 span 和头字段
     *          仅借用到同步调用返回；被接受的发送字节由内部 frame queue 拥有。
     */
    class Session final : public H2Session
    {
    public:
        /**
         * @brief 创建 HTTP/2 会话。
         * @param Executor 会话保存的 Asio 执行器。
         * @param IsServer 是否为服务端角色。
         * @details 调用者拥有 Session 与底层传输，并在 Executor 上串行驱动会话。同步状态
         *          操作没有取消点；AwaitWritable 的取消只结束该等待，不销毁 Session。
         *          Session 仅释放协议状态，不负责底层传输最终关闭；连接 owner 在停止
         *          Feed/Collect 并排空传输活动后完成销毁和关闭。
         */
        explicit Session(Net::any_io_executor Executor, bool IsServer,
                         ReceiveCreditPolicy CreditPolicy = ReceiveCreditPolicy::Automatic);

        ~Session() override;

        Session(const Session &) = delete;
        auto operator=(const Session &) -> Session & = delete;
        Session(Session &&) = delete;
        auto operator=(Session &&) -> Session & = delete;

        [[nodiscard]] auto Feed(
            std::span<const std::byte> Data,
            std::error_code &ErrorCode) -> bool override;

        [[nodiscard]] auto Collect(std::vector<std::byte> &Output) -> bool override;

        /**
         * @brief 在调用方给定容量上限内复用空输出 vector。
         * @param MaxRetainedBytes 可交换回内部队列的最大空 capacity。
         * @details 待发送 frame 仍按实际 high-water 收集到 Output。调用方发送完成后负责
         *          clear()，并在 capacity 超过上限时释放 Output。
         */
        [[nodiscard]] auto CollectReusable(
            std::vector<std::byte> &Output,
            std::size_t MaxRetainedBytes) -> bool;

        /** @brief 查询尚在会话队列中的帧字节数；必须在会话 executor 上调用。 */
        [[nodiscard]] auto PendingOutputBytes() const noexcept -> std::size_t;

        /** @brief 查询尚在会话队列中的非 DATA 帧字节数；必须在会话 executor 上调用。 */
        [[nodiscard]] auto PendingControlBytes() const noexcept -> std::size_t;

        [[nodiscard]] auto OpenStream(
            const HeaderList &Headers,
            bool EndStream) -> std::expected<std::int32_t, Prism::Fault::Failure> override;

        [[nodiscard]] auto SubmitHeaders(
            std::int32_t StreamId,
            const HeaderList &Headers,
            bool EndStream) -> std::expected<void, Prism::Fault::Failure> override;

        [[nodiscard]] auto SubmitData(
            std::int32_t StreamId,
            std::span<const std::byte> Data,
            bool EndStream) -> SubmitDataStatus override;

        /**
         * @brief 将两个相邻载荷视图编码进同一组 DATA 帧。
         * @details Parts 只借用到本同步调用返回；接受后字节由内部 frame queue 拥有。
         *          END_STREAM 只落在本次提交的最后一个 DATA 帧。
         */
        [[nodiscard]] auto SubmitDataParts(
            std::int32_t StreamId,
            const std::array<std::span<const std::byte>, 2> &Parts,
            bool EndStream) -> SubmitDataStatus;

        /**
         * @brief 把 DATA 帧零队列装配进调用方输出缓冲，绕开 TxBuffer 的整帧复制。
         * @details 窗口记账、帧头编码与状态语义与 SubmitData 一致，但帧字节直接追加到
         *          Output 尾部；Data 必须在单帧上限内（调用方按 WritableBytes 与对端
         *          PeerMaxFrameSize 截取）。控制帧仍走 TxBuffer/Collect，调用方负责按
         *          装配顺序把输出写往 wire 以保持与 TxBuffer 控制帧的相对顺序。
         */
        [[nodiscard]] auto AppendData(
            std::int32_t StreamId,
            std::span<const std::byte> Data,
            bool EndStream,
            std::vector<std::byte> &Output) -> SubmitDataStatus;

        [[nodiscard]] auto AwaitWritable(
            std::int32_t StreamId,
            std::size_t RequiredBytes)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /**
         * @brief 查询当前连接和流窗口都允许发送的最大 DATA 字节数。
         * @return 当前可用字节数；流已关闭、不存在或没有发送额度时为零。
         * @note 必须在会话 executor 上串行调用；结果只在下次会话状态变更前有效。
         */
        [[nodiscard]] auto WritableBytes(std::int32_t StreamId) const noexcept -> std::size_t;

        /** @brief 对端宣告的单帧载荷上限；装配 DATA 的调用方按此截取。 */
        [[nodiscard]] auto PeerMaxFrameSize() const noexcept -> std::uint32_t;

        /**
         * @brief 连接最终关闭时封止 DATA 写入并唤醒所有等待发送窗口的协程。
         * @details 必须在会话 executor 上串行调用；不发送帧、不关闭底层传输。
         *          既有和后续的 AwaitWritable 以 ConnectionAborted 结束，重复调用安全。
         */
        auto CloseWrites() -> void;

        auto ConsumeData(std::int32_t StreamId, std::size_t Bytes) -> bool override;

        /** @brief 查询构造时固定的 DATA 接收额度归还策略。 */
        [[nodiscard]] auto CreditPolicy() const noexcept -> ReceiveCreditPolicy;

        [[nodiscard]] auto ResetStream(
            std::int32_t StreamId,
            std::uint32_t ErrorCode) -> std::expected<void, Prism::Fault::Failure> override;

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override;

        /** @brief 把 SETTINGS 编码进会话自有发送队列。 */
        auto SendSettings(std::span<const SettingsEntry> Entries = {}) -> void;

        /** @brief 把 PING 编码进会话自有发送队列。 */
        auto SendPing(std::span<const std::byte, 8> Opaque) -> void;

        /** @brief 把 GOAWAY 编码进会话自有发送队列。 */
        auto SendGoaway(std::uint32_t LastStreamId, std::uint32_t ErrorCode) -> void;

    private:
        std::unique_ptr<Detail::SessionState> State_;
    };

} // namespace Prism::Http2
