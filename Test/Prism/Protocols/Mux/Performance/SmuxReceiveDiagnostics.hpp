/**
 * @file SmuxReceiveDiagnostics.hpp
 * @brief Smux benchmark 的 carrier 读写与入站帧观测器。
 */

#pragma once

#include <Prism/Protocols/Mux/Smux/Smux.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Testing::MuxPerformance
{
    using Clock = std::chrono::steady_clock;

    struct WireWriteEvent final
    {
        Clock::time_point At;
        std::uint32_t StreamId{0U};
        std::size_t Bytes{0U};
        std::uint8_t Command{0U};
    };

    struct CarrierReadEvent final
    {
        Clock::time_point RequestedAt;
        Clock::time_point CompletedAt;
        std::size_t Bytes{0U};
    };

    struct CarrierFrameEvent final
    {
        Clock::time_point At;
        std::uint32_t StreamId{0U};
        std::size_t PayloadBytes{0U};
        std::uint8_t Command{0U};
    };

    class CountingTransport final : public Prism::Transmission
    {
    public:
        explicit CountingTransport(Prism::SharedTransmission Inner, const bool CaptureInboundFrames = false)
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

        [[nodiscard]] auto WriteEvents() const noexcept -> const std::vector<WireWriteEvent>&
        {
            return WriteEvents_;
        }

        [[nodiscard]] auto ReadEvents() const noexcept -> const std::vector<CarrierReadEvent>&
        {
            return ReadEvents_;
        }

        [[nodiscard]] auto FrameEvents() const noexcept -> const std::vector<CarrierFrameEvent>&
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
            auto Owner = std::static_pointer_cast<CountingTransport>(shared_from_this());
            Completion Observed(ReadCompletion(
                ReadContext{.Owner = std::move(Owner), .RequestedAt = RequestedAt, .Buffer = Buffer},
                std::move(Handler)));
            Inner_->ReadSome(Buffer, std::move(Observed));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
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
        struct ReadContext final
        {
            std::shared_ptr<CountingTransport> Owner;
            Clock::time_point RequestedAt;
            std::span<std::byte> Buffer;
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

        auto RecordRead(const ReadContext& Context, const Prism::IoResult Result) -> void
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

        auto ParseFrames(const Clock::time_point CompletedAt) -> void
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

        Prism::SharedTransmission Inner_;
        std::atomic<std::size_t> WriteRequests_{0U};
        std::atomic<std::size_t> WriteBytes_{0U};
        std::atomic<std::size_t> ReadRequests_{0U};
        std::atomic<std::size_t> ReadBytes_{0U};
        bool CaptureInboundFrames_{false};
        std::vector<WireWriteEvent> WriteEvents_;
        std::vector<CarrierReadEvent> ReadEvents_;
        std::vector<CarrierFrameEvent> FrameEvents_;
        std::vector<std::byte> InboundParseBytes_;
        bool FrameParseValid_{true};
    };
} // namespace Prism::Testing::MuxPerformance
