/**
 * @file SmuxDiag.hpp
 * @brief Smux benchmark 的 carrier 读写与入站帧观测器。
 */

#pragma once

#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Testing::MuxPerformance
{
    /** @brief 事件采样使用的单调时钟。 */
    using Clock = std::chrono::steady_clock;

    /**
     * @brief 去掉首个延迟样本并保留其余顺序。
     * @param Values 待处理的延迟样本。
     * @return 输入为空时返回空序列，否则返回除首项外的副本。
     */
    [[nodiscard]] inline auto TailValues(const std::vector<double>& Values)
        -> std::vector<double>
    {
        if (Values.empty())
        {
            return std::vector<double>{};
        }
        return std::vector<double>(Values.begin() + 1, Values.end());
    }

    /**
     * @brief 读取首个事件指针的时间。
     * @tparam EventPointer 可按箭头访问 At 的事件指针类型。
     * @param Events 按观测顺序保存的事件。
     * @return 有事件时返回首项时间，否则返回空值。
     */
    template <class EventPointer>
    [[nodiscard]] inline auto FirstEventAt(const std::vector<EventPointer>& Events)
        -> std::optional<Clock::time_point>
    {
        if (Events.empty())
        {
            return std::nullopt;
        }
        return Events.front()->At;
    }

    /**
     * @brief 读取最后一个事件指针的时间。
     * @tparam EventPointer 可按箭头访问 At 的事件指针类型。
     * @param Events 按观测顺序保存的事件。
     * @return 有事件时返回末项时间，否则返回空值。
     */
    template <class EventPointer>
    [[nodiscard]] inline auto LastEventAt(const std::vector<EventPointer>& Events)
        -> std::optional<Clock::time_point>
    {
        if (Events.empty())
        {
            return std::nullopt;
        }
        return Events.back()->At;
    }

    /** @brief 一次载体写入请求及其缓冲首部的观测值。 */
    struct WireWriteEvent final
    {
        /** @brief 发起写入请求的观测时刻。 */
        Clock::time_point At;
        /** @brief 首部足够长时读取的流标识，否则为零。 */
        std::uint32_t StreamId{0U};
        /** @brief 请求写入的字节数，不代表完成量。 */
        std::size_t Bytes{0U};
        /** @brief 首部足够长时读取的命令字节，否则为零。 */
        std::uint8_t Command{0U};
    };

    /** @brief 一次被记录的载体读取请求及完成量。 */
    struct CarrierReadEvent final
    {
        /** @brief 读取请求发起时刻。 */
        Clock::time_point RequestedAt;
        /** @brief 读取回调观测时刻。 */
        Clock::time_point CompletedAt;
        /** @brief 本次计入的读取字节数，最多为缓冲区长度。 */
        std::size_t Bytes{0U};
    };

    /** @brief 从接收字节中解析出的完整 Smux 帧。 */
    struct CarrierFrameEvent final
    {
        /** @brief 最后一段读取完成的观测时刻。 */
        Clock::time_point At;
        /** @brief 帧首部的流标识。 */
        std::uint32_t StreamId{0U};
        /** @brief 帧首部声明的载荷字节数。 */
        std::size_t PayloadBytes{0U};
        /** @brief 帧首部的命令字节。 */
        std::uint8_t Command{0U};
    };

    /**
     * @brief 转发载体读写并记录 Smux benchmark 事件。
     * @note 事件容器没有内部同步，同一容器的访问与更新须串行；追加可使元素引用和迭代器失效。
     */
    class CountingTransport final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装已有载体。
         * @param Inner 共享持有的非空底层载体。
         * @param CaptureInboundFrames 是否记录读取及解析入站帧；为 false 时读取计数保持为零。
         */
        explicit CountingTransport(Prism::SharedIoTransport Inner, const bool CaptureInboundFrames = false)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)),
              CaptureInboundFrames_(CaptureInboundFrames)
        {
        }

        /**
         * @brief 查询写入请求数。
         * @return 进入包装器的写入请求次数。
         */
        [[nodiscard]] auto WriteRequests() const noexcept
            -> std::size_t
        {
            return WriteRequests_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 查询请求写入的字节数。
         * @return 写入请求的缓冲区总字节数，不表示实际完成量。
         */
        [[nodiscard]] auto WriteBytes() const noexcept
            -> std::size_t
        {
            return WriteBytes_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 查询读取请求数。
         * @return 启用入站捕获后进入包装器的读取请求次数。
         */
        [[nodiscard]] auto ReadRequests() const noexcept
            -> std::size_t
        {
            return ReadRequests_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 查询读取完成的字节数。
         * @return 启用入站捕获后记录的读取完成字节数。
         */
        [[nodiscard]] auto ReadBytes() const noexcept
            -> std::size_t
        {
            return ReadBytes_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 查询底层载体是否打开。
         * @return 底层载体打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        /**
         * @brief 获取写入事件。
         * @return 事件容器的借用引用；对象销毁前有效。
         */
        [[nodiscard]] auto WriteEvents() const noexcept
            -> const std::vector<WireWriteEvent>&
        {
            return WriteEvents_;
        }

        /**
         * @brief 获取读取事件。
         * @return 事件容器的借用引用；对象销毁前有效。
         */
        [[nodiscard]] auto ReadEvents() const noexcept
            -> const std::vector<CarrierReadEvent>&
        {
            return ReadEvents_;
        }

        /**
         * @brief 获取已解析的帧事件。
         * @return 事件容器的借用引用；对象销毁前有效。
         */
        [[nodiscard]] auto FrameEvents() const noexcept
            -> const std::vector<CarrierFrameEvent>&
        {
            return FrameEvents_;
        }

        /**
         * @brief 查询帧解析是否遇到无效首部。
         * @return 已解析的完整帧未发现无效版本或命令时为 true，否则为 false。
         * @note true 不表示启用了捕获或缓冲中没有未完成帧。
         */
        [[nodiscard]] auto FrameParseValid() const noexcept
            -> bool
        {
            return FrameParseValid_;
        }

    protected:
        /**
         * @brief 向底层载体转发读取，启用捕获时先记录完成事件。
         * @param Buffer 借用的可写缓冲，须保持有效至 Handler 开始执行。
         * @param Handler 接收底层读取字节数及失败的完成处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!CaptureInboundFrames_)
            {
                Inner_->ReadSome(Buffer, std::move(Handler));
                return;
            }
            ReadRequests_.fetch_add(1U, std::memory_order_relaxed);
            const auto RequestedAt = Clock::now();
            auto Owner = std::static_pointer_cast<CountingTransport>(shared_from_this());
            Completion Observed(ReadCompletion(
                ReadContext{.Owner = std::move(Owner), .RequestedAt = RequestedAt, .Buffer = Buffer},
                std::move(Handler)));
            Inner_->ReadSome(Buffer, std::move(Observed));
        }

        /**
         * @brief 记录写入请求及可用首部后转发到底层载体。
         * @param Buffer 借用的只读缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收底层写入字节数及失败的完成处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            WriteRequests_.fetch_add(1U, std::memory_order_relaxed);
            WriteBytes_.fetch_add(Buffer.size(), std::memory_order_relaxed);
            WireWriteEvent Event{.At = Clock::now(), .Bytes = Buffer.size()};
            if (Buffer.size() >= Prism::Mux::Smux::FrameHdrsize)
            {
                Event.Command = std::to_integer<std::uint8_t>(Buffer[1]);
                Event.StreamId = std::to_integer<std::uint32_t>(Buffer[4]) |
                    (std::to_integer<std::uint32_t>(Buffer[5]) << 8U) |
                    (std::to_integer<std::uint32_t>(Buffer[6]) << 16U) |
                    (std::to_integer<std::uint32_t>(Buffer[7]) << 24U);
            }
            WriteEvents_.push_back(Event);
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写入端关闭请求转发到底层载体。
         * @param Handler 接收底层关闭写入结果的完成处理器。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 请求关闭底层载体。
         * @return 底层关闭请求结果，不表示排空已完成。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 请求取消底层载体操作。
         * @return 底层取消请求结果，不表示操作已退栈。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 保存读取观测上下文；借用缓冲须保持至读取完成处理返回。 */
        struct ReadContext final
        {
            /** @brief 读取回调使用的共享载体 owner。 */
            std::shared_ptr<CountingTransport> Owner;
            /** @brief 读取请求发起时刻。 */
            Clock::time_point RequestedAt;
            /** @brief 读取期间借用的缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 记录读取完成事件并转交原处理器。 */
        class ReadCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            /**
             * @brief 接管读取观测上下文和原完成处理器。
             * @param Context 按值接收的读取上下文。
             * @param Handler 按值接收的原完成处理器。
             */
            ReadCompletion(ReadContext Context, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Context_(std::move(Context))
            {
            }

            /**
             * @brief 先记录读取，再将原结果交给处理器。
             * @param Result 底层读取结果。
             */
            auto operator()(Prism::IoResult Result)
                -> void
            {
                Context_.Owner->RecordRead(Context_, Result);
                std::move(Handler_)(std::move(Result));
            }

        private:
            /** @brief 保活观测载体并借用读取缓冲的上下文。 */
            ReadContext Context_;
        };

        /**
         * @brief 累计读取字节并从已读数据解析完整帧。
         * @param Context 调用期间借用的读取上下文和缓冲。
         * @param Result 底层读取结果；计数按缓冲大小截断。
         */
        auto RecordRead(const ReadContext& Context, const Prism::IoResult Result)
            -> void
        {
            const auto CompletedAt = Clock::now();
            const auto Bytes = (std::min)(Result.Bytes, Context.Buffer.size());
            ReadBytes_.fetch_add(Bytes, std::memory_order_relaxed);
            ReadEvents_.push_back(CarrierReadEvent{.RequestedAt = Context.RequestedAt,
                .CompletedAt = CompletedAt,
                .Bytes = Bytes});
            if (Bytes == 0U)
                return;
            InboundParseBytes_.insert(InboundParseBytes_.end(), Context.Buffer.begin(),
                Context.Buffer.begin() + Bytes);
            ParseFrames(CompletedAt);
        }

        /**
         * @brief 解析缓冲中完整的 Smux 帧，保留不完整尾部。
         * @param CompletedAt 当前读取完成时刻，记入本次解析的帧事件。
         * @note 遇到无效完整首部时标记失败并清空待解析字节。
         */
        auto ParseFrames(const Clock::time_point CompletedAt)
            -> void
        {
            std::size_t Offset = 0U;
            while (InboundParseBytes_.size() - Offset >= Prism::Mux::Smux::FrameHdrsize)
            {
                const auto Header = std::span<const std::byte>(InboundParseBytes_)
                                        .subspan(Offset, Prism::Mux::Smux::FrameHdrsize);
                const auto Version = std::to_integer<std::uint8_t>(Header[0]);
                const auto Command = std::to_integer<std::uint8_t>(Header[1]);
                const auto Length = static_cast<std::size_t>(std::to_integer<std::uint16_t>(Header[2])) |
                    (static_cast<std::size_t>(std::to_integer<std::uint16_t>(Header[3])) << 8U);
                const auto StreamId = std::to_integer<std::uint32_t>(Header[4]) |
                    (std::to_integer<std::uint32_t>(Header[5]) << 8U) |
                    (std::to_integer<std::uint32_t>(Header[6]) << 16U) |
                    (std::to_integer<std::uint32_t>(Header[7]) << 24U);
                const auto FrameBytes = Prism::Mux::Smux::FrameHdrsize + Length;
                if (InboundParseBytes_.size() - Offset < FrameBytes)
                    break;
                if (Version != Prism::Mux::Smux::ProtocolVersion ||
                    Command > static_cast<std::uint8_t>(Prism::Mux::Smux::Command::Nop))
                {
                    FrameParseValid_ = false;
                    InboundParseBytes_.clear();
                    return;
                }
                FrameEvents_.push_back(CarrierFrameEvent{
                    .At = CompletedAt,
                    .StreamId = StreamId,
                    .PayloadBytes = Length,
                    .Command = Command,
                });
                Offset += FrameBytes;
            }
            if (Offset != 0U)
                InboundParseBytes_.erase(InboundParseBytes_.begin(), InboundParseBytes_.begin() + Offset);
        }

        /** @brief 共享持有的底层载体。 */
        Prism::SharedIoTransport Inner_;
        /** @brief 累计写入请求次数。 */
        std::atomic<std::size_t> WriteRequests_{0U};
        /** @brief 累计请求写入字节数。 */
        std::atomic<std::size_t> WriteBytes_{0U};
        /** @brief 捕获启用时累计的读取请求次数。 */
        std::atomic<std::size_t> ReadRequests_{0U};
        /** @brief 捕获启用时累计的读取字节数。 */
        std::atomic<std::size_t> ReadBytes_{0U};
        /** @brief 是否记录读取并解析入站帧。 */
        bool CaptureInboundFrames_{false};
        /** @brief 写入请求事件列表。 */
        std::vector<WireWriteEvent> WriteEvents_;
        /** @brief 读取完成事件列表。 */
        std::vector<CarrierReadEvent> ReadEvents_;
        /** @brief 已解析的入站帧事件列表。 */
        std::vector<CarrierFrameEvent> FrameEvents_;
        /** @brief 尚未消费的入站解析字节。 */
        std::vector<std::byte> InboundParseBytes_;
        /** @brief 是否尚未观察到无效完整帧首部。 */
        bool FrameParseValid_{true};
    };
} // namespace Prism::Testing::MuxPerformance
