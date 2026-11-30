/**
 * @file YamuxReceiveDiagnostics.hpp
 * @brief Yamux real-carrier read, write and frame observation.
 */

#pragma once

#include <Prism/Protocols/Mux/Yamux/Yamux.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Transmission.hpp>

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
    using Clock = std::chrono::steady_clock;

    struct YamuxWriteEvent final
    {
        Clock::time_point At;
        std::optional<Clock::time_point> CompletedAt;
        std::uint32_t StreamId{0U};
        std::uint32_t Value{0U};
        std::uint16_t Flags{0U};
        std::size_t Bytes{0U};
        std::uint8_t Type{0U};
        bool Parsed{false};
    };

    struct YamuxReadEvent final
    {
        Clock::time_point RequestedAt;
        Clock::time_point CompletedAt;
        std::size_t Bytes{0U};
    };

    struct YamuxFrameEvent final
    {
        Clock::time_point At;
        std::uint32_t StreamId{0U};
        std::uint32_t Value{0U};
        std::uint16_t Flags{0U};
        std::uint8_t Type{0U};
    };

    class YamuxCountingTransport final : public Prism::Transmission
    {
    public:
        explicit YamuxCountingTransport(Prism::SharedTransmission Inner,
            const bool CaptureInboundFrames = true)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner)),
              CaptureInboundFrames_(CaptureInboundFrames)
        {
        }

        [[nodiscard]] auto WriteRequests() const noexcept -> std::size_t
        {
            return WriteRequests_.load(std::memory_order_relaxed);
        }

        [[nodiscard]] auto WriteBytes() const noexcept -> std::size_t
        {
            return WriteBytes_.load(std::memory_order_relaxed);
        }

        [[nodiscard]] auto ReadRequests() const noexcept -> std::size_t
        {
            return ReadRequests_.load(std::memory_order_relaxed);
        }

        [[nodiscard]] auto ReadBytes() const noexcept -> std::size_t
        {
            return ReadBytes_.load(std::memory_order_relaxed);
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_->IsOpen();
        }

        [[nodiscard]] auto WriteEvents() const noexcept -> const std::vector<YamuxWriteEvent>&
        {
            return WriteEvents_;
        }

        [[nodiscard]] auto ReadEvents() const noexcept -> const std::vector<YamuxReadEvent>&
        {
            return ReadEvents_;
        }

        [[nodiscard]] auto FrameEvents() const noexcept -> const std::vector<YamuxFrameEvent>&
        {
            return FrameEvents_;
        }

        [[nodiscard]] auto FrameParseValid() const noexcept -> bool
        {
            return FrameParseValid_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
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

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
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

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        struct ParsedHeader final
        {
            std::uint32_t StreamId{0U};
            std::uint32_t Value{0U};
            std::uint16_t Flags{0U};
            std::uint8_t Type{0U};
            bool Valid{false};
        };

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

        struct ReadContext final
        {
            std::shared_ptr<YamuxCountingTransport> Owner;
            Clock::time_point RequestedAt;
            std::span<std::byte> Buffer;
        };

        struct WriteContext final
        {
            std::shared_ptr<YamuxCountingTransport> Owner;
            std::size_t EventIndex{0U};
        };

        class ReadCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            ReadCompletion(ReadContext Context, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Context_(std::move(Context))
            {
            }

            auto operator()(Prism::IoResult Result) -> void
            {
                Context_.Owner->RecordRead(Context_, Result);
                std::move(Handler_)(std::move(Result));
            }

        private:
            ReadContext Context_;
        };

        class WriteCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            WriteCompletion(WriteContext Context, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Context_(std::move(Context))
            {
            }

            auto operator()(Prism::IoResult Result) -> void
            {
                Context_.Owner->RecordWrite(Context_);
                std::move(Handler_)(std::move(Result));
            }

        private:
            WriteContext Context_;
        };

        auto RecordRead(const ReadContext& Context, const Prism::IoResult Result) -> void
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

        auto RecordWrite(const WriteContext& Context) -> void
        {
            if (Context.EventIndex < WriteEvents_.size())
                WriteEvents_[Context.EventIndex].CompletedAt = Clock::now();
        }

        auto ParseFrames(const Clock::time_point CompletedAt) -> void
        {
            std::size_t Offset = 0U;
            while (InboundParseBytes_.size() - Offset >= Prism::Mux::Yamux::FrameHdrsize)
            {
                const auto HeaderBytes = std::span<const std::byte>(InboundParseBytes_)
                                             .subspan(Offset, Prism::Mux::Yamux::FrameHdrsize);
                const auto Header = ParseHeader(HeaderBytes);
                const auto PayloadBytes =
                    Header.Type == static_cast<std::uint8_t>(Prism::Mux::Yamux::MessageType::Data)
                    ? Header.Value
                    : 0U;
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

        Prism::SharedTransmission Inner_;
        std::atomic<std::size_t> WriteRequests_{0U};
        std::atomic<std::size_t> WriteBytes_{0U};
        std::atomic<std::size_t> ReadRequests_{0U};
        std::atomic<std::size_t> ReadBytes_{0U};
        bool CaptureInboundFrames_{true};
        std::vector<YamuxWriteEvent> WriteEvents_;
        std::vector<YamuxReadEvent> ReadEvents_;
        std::vector<YamuxFrameEvent> FrameEvents_;
        std::vector<std::byte> InboundParseBytes_;
        bool FrameParseValid_{true};
    };
} // namespace Prism::Testing::MuxPerformance
