/**
 * @file YamuxDiag.hpp
 * @brief Yamux benchmark 的载体读写与入站帧观测器。
 */

#pragma once

#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Mux/Yamux/Yamux.hpp>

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

    /** @brief 一次载体写入请求、完成时间及缓冲首部的观测值。 */
    struct YamuxWriteEvent final
    {
        /** @brief 写入请求的观测时刻。 */
        Clock::time_point At;
        /** @brief 写入回调观测时刻；回调未到达时为空。 */
        std::optional<Clock::time_point> CompletedAt;
        /** @brief 首部解析出的流标识。 */
        std::uint32_t StreamId{0U};
        /** @brief 首部解析出的长度或控制数值。 */
        std::uint32_t Value{0U};
        /** @brief 首部解析出的标志位。 */
        std::uint16_t Flags{0U};
        /** @brief 请求写入的字节数，不表示实际完成量。 */
        std::size_t Bytes{0U};
        /** @brief 首部解析出的帧类型。 */
        std::uint8_t Type{0U};
        /** @brief 首部长度、版本和类型是否通过本观测器检查。 */
        bool Parsed{false};
    };

    /** @brief 一次被记录的载体读取请求及完成量。 */
    struct YamuxReadEvent final
    {
        /** @brief 读取请求发起时刻。 */
        Clock::time_point RequestedAt;
        /** @brief 读取回调观测时刻。 */
        Clock::time_point CompletedAt;
        /** @brief 本次计入的读取字节数，最多为缓冲区长度。 */
        std::size_t Bytes{0U};
    };

    /** @brief 从接收字节中解析出的完整 Yamux 帧。 */
    struct YamuxFrameEvent final
    {
        /** @brief 最后一段读取完成的观测时刻。 */
        Clock::time_point At;
        /** @brief 帧首部的流标识。 */
        std::uint32_t StreamId{0U};
        /** @brief 帧首部的长度或控制数值。 */
        std::uint32_t Value{0U};
        /** @brief 帧首部的标志位。 */
        std::uint16_t Flags{0U};
        /** @brief 帧首部的帧类型。 */
        std::uint8_t Type{0U};
    };

    /**
     * @brief 转发载体读写并记录 Yamux benchmark 事件。
     * @note 事件容器没有内部同步，同一容器的访问与更新须串行；追加可使元素引用和迭代器失效。
     */
    class YamuxCountingTransport final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 包装已有载体。
         * @param Inner 共享持有的非空底层载体。
         * @param CaptureInboundFrames 是否记录读取及解析入站帧；为 false 时读取计数保持为零。
         */
        explicit YamuxCountingTransport(Prism::SharedIoTransport Inner,
            const bool CaptureInboundFrames = true)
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
            -> const std::vector<YamuxWriteEvent>&
        {
            return WriteEvents_;
        }

        /**
         * @brief 获取读取事件。
         * @return 事件容器的借用引用；对象销毁前有效。
         */
        [[nodiscard]] auto ReadEvents() const noexcept
            -> const std::vector<YamuxReadEvent>&
        {
            return ReadEvents_;
        }

        /**
         * @brief 获取已解析的帧事件。
         * @return 事件容器的借用引用；对象销毁前有效。
         */
        [[nodiscard]] auto FrameEvents() const noexcept
            -> const std::vector<YamuxFrameEvent>&
        {
            return FrameEvents_;
        }

        /**
         * @brief 查询帧解析是否遇到无效首部。
         * @return 已解析的完整帧未发现无效版本或类型时为 true，否则为 false。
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
            auto Owner = std::static_pointer_cast<YamuxCountingTransport>(shared_from_this());
            Completion Observed(ReadCompletion(
                ReadContext{.Owner = std::move(Owner), .RequestedAt = RequestedAt, .Buffer = Buffer},
                std::move(Handler)));
            Inner_->ReadSome(Buffer, std::move(Observed));
        }

        /**
         * @brief 记录写入请求和首部，再转发并观察完成时间。
         * @param Buffer 借用的只读缓冲，须保持有效且不变至 Handler 开始执行。
         * @param Handler 接收底层写入字节数及失败的完成处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            WriteRequests_.fetch_add(1U, std::memory_order_relaxed);
            WriteBytes_.fetch_add(Buffer.size(), std::memory_order_relaxed);

            YamuxWriteEvent Event{.At = Clock::now(), .Bytes = Buffer.size()};
            if (Buffer.size() >= Prism::Mux::Yamux::FrameHdrsize)
            {
                const auto Header = ParseHeader(Buffer);
                Event.StreamId = Header.StreamId;
                Event.Value = Header.Value;
                Event.Flags = Header.Flags;
                Event.Type = Header.Type;
                Event.Parsed = Header.Valid;
            }
            WriteEvents_.push_back(Event);
            const auto EventIndex = WriteEvents_.size() - 1U;

            auto Owner = std::static_pointer_cast<YamuxCountingTransport>(shared_from_this());
            Completion Observed(WriteCompletion(
                WriteContext{.Owner = std::move(Owner), .EventIndex = EventIndex}, std::move(Handler)));
            Inner_->WriteSome(Buffer, std::move(Observed));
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
        /** @brief 保存从 Yamux 帧首部解析出的字段和有效性。 */
        struct ParsedHeader final
        {
            /** @brief 帧首部的流标识。 */
            std::uint32_t StreamId{0U};
            /** @brief 帧首部的长度或控制数值。 */
            std::uint32_t Value{0U};
            /** @brief 帧首部的标志位。 */
            std::uint16_t Flags{0U};
            /** @brief 帧首部的帧类型。 */
            std::uint8_t Type{0U};
            /** @brief 版本和类型是否通过本观测器检查。 */
            bool Valid{false};
        };

        /**
         * @brief 从输入首部读取 Yamux 观测字段。
         * @param Buffer 调用期间借用的字节。
         * @return 首部不足时返回默认无效值；否则返回字段及版本、类型检查结果。
         */
        [[nodiscard]] static auto ParseHeader(const std::span<const std::byte> Buffer) noexcept
            -> ParsedHeader
        {
            if (Buffer.size() < Prism::Mux::Yamux::FrameHdrsize)
                return {};
            const auto Version = std::to_integer<std::uint8_t>(Buffer[0]);
            const auto Type = std::to_integer<std::uint8_t>(Buffer[1]);
            const auto Flags = static_cast<std::uint16_t>((std::to_integer<std::uint16_t>(Buffer[2]) << 8U) |
                std::to_integer<std::uint16_t>(Buffer[3]));
            const auto StreamId =
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Buffer[4])) << 24U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Buffer[5])) << 16U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Buffer[6])) << 8U) |
                static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Buffer[7]));
            const auto Value = (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Buffer[8])) << 24U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Buffer[9])) << 16U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Buffer[10])) << 8U) |
                static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Buffer[11]));
            constexpr std::uint8_t MaximumType =
                static_cast<std::uint8_t>(Prism::Mux::Yamux::MessageType::GoAway);
            return {
                .StreamId = StreamId,
                .Value = Value,
                .Flags = Flags,
                .Type = Type,
                .Valid = Version == Prism::Mux::Yamux::ProtocolVersion && Type <= MaximumType,
            };
        }

        /** @brief 保存读取观测上下文；借用缓冲须保持至读取完成处理返回。 */
        struct ReadContext final
        {
            /** @brief 读取回调使用的共享载体 owner。 */
            std::shared_ptr<YamuxCountingTransport> Owner;
            /** @brief 读取请求发起时刻。 */
            Clock::time_point RequestedAt;
            /** @brief 读取期间借用的缓冲。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 保存写入完成观测所需的载体和事件位置。 */
        struct WriteContext final
        {
            /** @brief 写入回调使用的共享载体 owner。 */
            std::shared_ptr<YamuxCountingTransport> Owner;
            /** @brief 对应写入事件在容器中的位置。 */
            std::size_t EventIndex{0U};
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

        /** @brief 记录写入完成事件并转交原处理器。 */
        class WriteCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            /**
             * @brief 接管写入观测上下文和原完成处理器。
             * @param Context 按值接收的写入上下文。
             * @param Handler 按值接收的原完成处理器。
             */
            WriteCompletion(WriteContext Context, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Context_(std::move(Context))
            {
            }

            /**
             * @brief 先记录写入完成时刻，再将原结果交给处理器。
             * @param Result 底层写入结果。
             */
            auto operator()(Prism::IoResult Result)
                -> void
            {
                Context_.Owner->RecordWrite(Context_);
                std::move(Handler_)(std::move(Result));
            }

        private:
            /** @brief 保活观测载体并保存事件位置的上下文。 */
            WriteContext Context_;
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
            ReadEvents_.push_back(YamuxReadEvent{
                .RequestedAt = Context.RequestedAt,
                .CompletedAt = CompletedAt,
                .Bytes = Bytes,
            });
            if (Bytes == 0U)
                return;
            InboundParseBytes_.insert(InboundParseBytes_.end(), Context.Buffer.begin(),
                Context.Buffer.begin() + Bytes);
            ParseFrames(CompletedAt);
        }

        /**
         * @brief 为仍存在的写入事件记录完成回调时刻。
         * @param Context 调用期间借用的写入事件位置。
         */
        auto RecordWrite(const WriteContext& Context)
            -> void
        {
            if (Context.EventIndex < WriteEvents_.size())
                WriteEvents_[Context.EventIndex].CompletedAt = Clock::now();
        }

        /**
         * @brief 解析缓冲中的完整 Yamux 帧，保留不完整尾部。
         * @param CompletedAt 当前读取完成时刻，记入本次解析的帧事件。
         * @note 遇到无效完整帧时标记失败并清空待解析字节。
         */
        auto ParseFrames(const Clock::time_point CompletedAt)
            -> void
        {
            std::size_t Offset = 0U;
            while (InboundParseBytes_.size() - Offset >= Prism::Mux::Yamux::FrameHdrsize)
            {
                const auto HeaderBytes = std::span<const std::byte>(InboundParseBytes_)
                                             .subspan(Offset, Prism::Mux::Yamux::FrameHdrsize);
                const auto Header = ParseHeader(HeaderBytes);
                std::uint32_t PayloadBytes = 0U;
                if (Header.Type == static_cast<std::uint8_t>(Prism::Mux::Yamux::MessageType::Data))
                {
                    PayloadBytes = Header.Value;
                }
                const auto FrameBytes = Prism::Mux::Yamux::FrameHdrsize + PayloadBytes;
                if (InboundParseBytes_.size() - Offset < FrameBytes)
                    break;
                if (!Header.Valid)
                {
                    FrameParseValid_ = false;
                    InboundParseBytes_.clear();
                    return;
                }
                FrameEvents_.push_back(YamuxFrameEvent{
                    .At = CompletedAt,
                    .StreamId = Header.StreamId,
                    .Value = Header.Value,
                    .Flags = Header.Flags,
                    .Type = Header.Type,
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
        bool CaptureInboundFrames_{true};
        /** @brief 写入请求及回调事件列表。 */
        std::vector<YamuxWriteEvent> WriteEvents_;
        /** @brief 读取完成事件列表。 */
        std::vector<YamuxReadEvent> ReadEvents_;
        /** @brief 已解析的入站帧事件列表。 */
        std::vector<YamuxFrameEvent> FrameEvents_;
        /** @brief 尚未消费的入站解析字节。 */
        std::vector<std::byte> InboundParseBytes_;
        /** @brief 是否尚未观察到无效完整帧。 */
        bool FrameParseValid_{true};
    };
} // namespace Prism::Testing::MuxPerformance
