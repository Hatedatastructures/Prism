/**
 * @file BackendLifetime.cpp
 * @brief 后台提交桥接及公开生命周期接口的实现。
 */
#include <Prism/Telemetry/Diagnostic/Backend/AsyncQueue.hpp>
#include <Prism/Telemetry/Diagnostic/Backend/Bridge.hpp>
#include <Prism/Telemetry/Diagnostic/Backend/Owner.hpp>
#include <Prism/Telemetry/Diagnostic/Backend/State.hpp>
#include <Prism/Telemetry/Diagnostic/BackendLifetime.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Diagnose::Detail
{
    auto BackBridge::Submit(const SubmitRequest& Request, BackState* State) noexcept
        -> SubmitAck
    {
        if (!State || !Request.Context)
        {
            return {SubmissionStatus::Stopped, 0U};
        }
        if (static_cast<std::uint8_t>(Request.Level) > static_cast<std::uint8_t>(LogLevel::Off))
        {
            return {SubmissionStatus::Failed, 0U, {Prism::Fault::Code::InvalidArgument}};
        }
        auto Epoch = Request.Context->RenderEpoch();
        if (!Epoch)
        {
            Epoch = State->ActiveEpoch_.load(std::memory_order_acquire);
        }
        if (!Epoch || Epoch->Value().Closed.load(std::memory_order_acquire))
        {
            return {SubmissionStatus::Stopped, 0U};
        }
        if (!AsyncQueue::ShouldWrite(Epoch->Value().Settings.Logging.Level, Request.Level) &&
            Request.Kind != SubmissionKind::Audit && Request.Level != LogLevel::Critical)
        {
            return {SubmissionStatus::Filtered, 0U};
        }
        auto EpochRequest = Request;
        EpochRequest.Epoch = std::move(Epoch);
        return AsyncQueue::Submit(*State, EpochRequest);
    }

    BackLife::BackLife() : Owner_(std::make_unique<BackOwner>())
    {
    }

    BackLife::~BackLife() noexcept = default;

    auto BackLife::Install(BackendSettings Settings)
        -> std::expected<void, BackendError>
    {
        return Owner_->Install(std::move(Settings));
    }

    auto BackLife::PrepareEpoch(BackendSettings Settings)
        -> std::expected<Prism::Diagnose::RenderEpochPin, BackendError>
    {
        return Owner_->PrepareEpoch(std::move(Settings));
    }

    auto BackLife::PublishEpoch(const Prism::Diagnose::RenderEpochPin& Epoch) noexcept
        -> bool
    {
        return Owner_->PublishEpoch(Epoch);
    }

    auto BackLife::CurrentEpoch() const noexcept
        -> Prism::Diagnose::RenderEpochPin
    {
        return Owner_->CurrentEpoch();
    }

    auto BackLife::Submit(const SubmitRequest& Request) noexcept
        -> SubmitAck
    {
        return Owner_->Submit(Request);
    }

    auto BackLife::BeginShutdown() noexcept
        -> void
    {
        Owner_->BeginShutdown();
    }

    auto BackLife::Flush() noexcept
        -> void
    {
        Owner_->Flush();
    }

    auto BackLife::DrainOnControlThread(const std::chrono::milliseconds Timeout) const
        -> SubmitAck
    {
        return Owner_->DrainOnControlThread(Timeout);
    }

    auto BackLife::Shutdown() noexcept
        -> SubmitAck
    {
        return Owner_->Shutdown();
    }

    auto BackLife::IsInstalled() const noexcept
        -> bool
    {
        return Owner_->IsInstalled();
    }

    auto BackLife::Dropped(const LogLevel Level) const noexcept
        -> std::uint64_t
    {
        return Owner_->Dropped(Level);
    }

    auto BackLife::QueueHighWatermark() const noexcept
        -> std::size_t
    {
        return Owner_->QueueHighWatermark();
    }

    auto BackLife::TerminalFailures() const noexcept
        -> std::uint64_t
    {
        return Owner_->TerminalFailures();
    }

    auto BackLife::CaptureFailures() const noexcept
        -> std::uint64_t
    {
        return Owner_->CaptureFailures();
    }

    auto BackLife::RenderFailures() const noexcept
        -> std::uint64_t
    {
        return Owner_->RenderFailures();
    }

    auto BackLife::SinkFailures() const noexcept
        -> std::uint64_t
    {
        return Owner_->SinkFailures();
    }

    auto BackLife::Written() const noexcept
        -> std::uint64_t
    {
        return Owner_->Written();
    }

    auto BackLife::ResetQueueHighWatermark() noexcept
        -> void
    {
        Owner_->ResetQueueHighWatermark();
    }
} // namespace Prism::Diagnose::Detail
