/** @file DataPlaneWriter.hpp @brief 已建立字节流的有界有序写入与半关闭。 */
#pragma once

#include <Prism/Transport/IByteStream.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>

namespace Prism::Transport
{
    /**
     * @brief 在流 executor 的 strand 内预约预算、按预约序写入并等待半关闭。
     * @details 共享流由本对象保活；输入借用至 Commit 返回，包括取消和部分写。Reserve 包含输入、
     *          TLS record 余量及固定密文暂存预算；不足返回 WouldBlock。每个预约只能提交一次，
     *          丢弃未提交预约会归还预算。Finish 在本 strand 原子封止新预约，AwaitFinish 等待
     *          所有既有预约完成后发送写半关闭，不影响读方向。BeginClose 保留首因并唤醒排队者，
     *          调用方负责取消实际 I/O、等待 Drain，然后由连接 owner 最终关闭底层流。
     *          成员、预约析构和调用协程必须运行在流的同一个 strand；不建立额外的执行域。
     */
    class DataPlaneWriter final
    {
        struct State;
        struct Entry;

    public:
        struct WriteReceipt final
        {
            std::uint64_t Sequence;
            Prism::IoResult Result;
        };

        class Reservation final
        {
        public:
            Reservation(Reservation&& Other) noexcept;
            auto operator=(Reservation&& Other) noexcept -> Reservation&;
            Reservation(const Reservation&) = delete;
            auto operator=(const Reservation&) -> Reservation& = delete;
            ~Reservation();

        private:
            friend class DataPlaneWriter;
            Reservation(std::shared_ptr<State> Owner, std::shared_ptr<Entry> Value) noexcept;
            auto Reset() noexcept -> void;
            std::shared_ptr<State> Owner_;
            std::shared_ptr<Entry> Entry_;
        };

        DataPlaneWriter(std::shared_ptr<IByteStream> Stream, std::size_t Budget);
        [[nodiscard]] auto Reserve(std::size_t Bytes) -> std::expected<Reservation, Fault::Failure>;
        [[nodiscard]] auto Commit(Reservation Ticket, std::span<const std::byte> Buffer)
            -> Net::awaitable<WriteReceipt>;
        [[nodiscard]] auto Finish() -> IByteStream::ControlResult;
        [[nodiscard]] auto AwaitFinish() -> Net::awaitable<IByteStream::ControlResult>;
        auto BeginClose(Fault::Failure Failure) noexcept -> void;
        [[nodiscard]] auto Drain() -> Net::awaitable<IByteStream::ControlResult>;

    private:
        [[nodiscard]] static auto CommitState(std::shared_ptr<State> Owner, Reservation Ticket,
            std::span<const std::byte> Buffer) -> Net::awaitable<WriteReceipt>;
        [[nodiscard]] static auto AwaitFinishState(std::shared_ptr<State> Owner)
            -> Net::awaitable<IByteStream::ControlResult>;
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Owner)
            -> Net::awaitable<IByteStream::ControlResult>;
        std::shared_ptr<State> State_;
    };
}
