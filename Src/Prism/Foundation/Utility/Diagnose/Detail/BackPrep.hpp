/** @file BackPrep.hpp @brief 诊断后端 epoch 配置与路径准备实现。 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/Detail/BackOwner.hpp>

namespace Prism::Diagnose::Detail
{
    [[nodiscard]] inline auto BackOwner::PrepareEpochForState(BackState& State, BackendSettings Settings)
        -> std::expected<Prism::Diagnose::RenderEpochPin, BackendError>
    {
        if (const auto Invalid = Validate(Settings))
        {
            return std::unexpected(*Invalid);
        }
        if (Settings.Logging.QueueCapacity != State.Settings_.Logging.QueueCapacity ||
            Settings.Logging.QueueBytes != State.Settings_.Logging.QueueBytes)
        {
            return std::unexpected(
                BackendError{BackendErrorCode::ConfigurationConflict, Settings.Logging.Directory.string(),
                             "Diagnose epoch cannot resize the installed bounded queue"});
        }
        const auto Path = PathSink::ResolvePath(Settings);
        if (!Path)
        {
            return std::unexpected(Path.error());
        }
        Prism::Diagnose::Detail::EpochGateGuard Lock(State.EpochGate_);
        if (!Lock.Acquired())
        {
            return std::unexpected(BackendError{BackendErrorCode::ResourceUnavailable, Path->string(),
                                                "Diagnose epoch registry is busy"});
        }
        if (!State.Accepting_.load(std::memory_order_acquire))
        {
            return std::unexpected(BackendError{BackendErrorCode::ResourceUnavailable, Path->string(),
                                                "Diagnose backend is closing"});
        }
        if (State.Epochs_.size() >= BackState::MaxRetainedEpochs ||
            State.NextEpochId_ == UINT64_MAX)
        {
            return std::unexpected(BackendError{BackendErrorCode::ResourceUnavailable, Path->string(),
                                                "Diagnose retained epoch budget is exhausted"});
        }
        auto Owner = State.PathOwners_.find(*Path);
        const bool NewOwner = Owner == State.PathOwners_.end();
        if (NewOwner && State.PathOwners_.size() >= BackState::MaxPathOwners)
        {
            return std::unexpected(BackendError{BackendErrorCode::ResourceUnavailable, Path->string(),
                                                "Diagnose physical path owner budget is exhausted"});
        }
        std::shared_ptr<PathSink> PathOwner;
        if (NewOwner)
        {
            const auto Created = PathSink::Create(*Path, Settings.Mode);
            if (!Created)
            {
                return std::unexpected(Created.error());
            }
            PathOwner = *Created;
        }
        else
        {
            PathOwner = Owner->second;
        }
        const auto Sinks = SinkSet::Create(PathOwner, Settings.Logging.Console);
        if (!Sinks)
        {
            return std::unexpected(Sinks.error());
        }
        if (State.NextEpochId_ == 0U)
        {
            return std::unexpected(BackendError{BackendErrorCode::ResourceUnavailable, Path->string(),
                                                "Diagnose epoch id is exhausted"});
        }
        auto Epoch = std::make_shared<RenderEpoch>(
            RenderEpochIdentity{State.NextEpochId_, State.OwnerId_}, std::move(Settings), *Sinks);
        Prism::Diagnose::RenderEpochPin Pin{new RenderEpochPin(Epoch, State.Wake_)};
        EpochRegistration Registration{Epoch, Epoch->CloseState, *Path};
        State.Epochs_.push_back(std::move(Registration));
        if (NewOwner)
        {
            State.PathOwners_.emplace(*Path, std::move(PathOwner));
        }
        ++State.NextEpochId_;
        return Pin;
    }

    [[nodiscard]] inline auto BackOwner::Validate(const BackendSettings& Settings)
        -> std::optional<BackendError>
    {
        const auto& Options = Settings.Logging;
        if (!Options.Formatting.Valid() ||
            static_cast<std::uint8_t>(Options.Level) > static_cast<std::uint8_t>(LogLevel::Off) ||
            static_cast<std::uint8_t>(Settings.Mode) >
                static_cast<std::uint8_t>(RenderMode::Structured) ||
            Options.Directory.empty() || Options.FileName.empty() || Options.FileName == "." ||
            Options.FileName == ".." || Options.FileName.find_first_of("/\\:") != std::string::npos ||
            Options.QueueCapacity == 0U ||
            Options.QueueCapacity > Options.QueueBytes / sizeof(SubmissionSnapshot) ||
            Options.RotateBytes < 4096U || Options.RotateBytes > 1024ULL * 1024ULL * 1024ULL ||
            Options.RotateFiles == 0U || Options.RotateFiles > 64U || Settings.FlushIntervalMs == 0U ||
            Settings.FlushIntervalMs > 600000U)
        {
            return BackendError{BackendErrorCode::InvalidOptions, Options.Directory.string(),
                                "invalid Diagnose backend options"};
        }
        return {};
    }

    [[nodiscard]] inline auto BackOwner::SameSettings(const BackendSettings& Left,
                                           const BackendSettings& Right) noexcept
        -> bool
    {
        const auto& A = Left.Logging;
        const auto& B = Right.Logging;
        return A.Level == B.Level && A.Directory == B.Directory && A.FileName == B.FileName &&
            A.Console == B.Console && A.QueueCapacity == B.QueueCapacity &&
            A.QueueBytes == B.QueueBytes && A.RotateBytes == B.RotateBytes &&
            A.RotateFiles == B.RotateFiles && Left.Mode == Right.Mode &&
            A.Formatting.MaximumWidth == B.Formatting.MaximumWidth &&
            A.Formatting.MaximumPrecision == B.Formatting.MaximumPrecision &&
            A.Formatting.WorkBytes == B.Formatting.WorkBytes &&
            Left.TraceSelection.IncludeCorrelation == Right.TraceSelection.IncludeCorrelation &&
            Left.TraceSelection.IncludeWorker == Right.TraceSelection.IncludeWorker &&
            Left.TraceSelection.IncludeSession == Right.TraceSelection.IncludeSession &&
            Left.TraceSelection.IncludeStream == Right.TraceSelection.IncludeStream &&
            Left.FlushIntervalMs == Right.FlushIntervalMs && Left.GenerationId == Right.GenerationId;
    }
} // namespace Prism::Diagnose::Detail
