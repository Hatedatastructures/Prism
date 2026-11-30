/** @file NativeRelay.cpp @brief 从原生出站 socket 启动连接字节泵。 */
#include "NativeRelay.hpp"

#include <Prism/Contract/Ingress/InboundAdmission.hpp>
#include <Prism/Contract/Services/FirstTransferObserver.hpp>
#include <Prism/Runtime/Session/RunContext.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/NativeStreamRetirement.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio/this_coro.hpp>

#include <exception>
#include <new>
#include <optional>
#include <span>
#include <utility>

namespace Prism::Runtime
{
    auto PrepareNativeRelay(SessionRunContext& Run)
        -> std::expected<std::unique_ptr<Prism::Transport::IByteStream>, Prism::Fault::Failure>
    {
        auto* Socket = std::get_if<Net::ip::tcp::socket>(&Run.Context.Outbound);
        if (!Socket || !Socket->is_open() || !Run.Context.Inbound() || !Run.NativeRetirement ||
            *Run.NativeRetirement || !Run.InboundRetirement)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        if (Socket->get_executor() != Run.Context.Inbound()->Executor())
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        void* Storage = ::operator new(sizeof(Prism::Transport::TcpStream), std::nothrow);
        if (!Storage)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        auto Owner = Prism::Transport::NativeStreamRetirement::Create(Socket->get_executor());
        if (!Owner)
        {
            ::operator delete(Storage);
            return std::unexpected(Owner.error());
        }
        auto Retirement = (*Owner)->StreamRetirement();
        if (!Retirement)
        {
            ::operator delete(Storage);
            (void)(*Owner)->AbandonUnbound();
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        *Run.NativeRetirement = *Owner;
        auto* Stream = ::new (Storage) Prism::Transport::TcpStream(
            Prism::Transport::TcpStreamInput{std::move(*Socket), {}, std::move(Retirement)});
        Run.Context.Outbound.emplace<Prism::SharedTransmission>();
        return std::unique_ptr<Prism::Transport::IByteStream>(Stream);
    }

    namespace
    {
        [[nodiscard]] auto MakeObservation(const SessionRunContext& Run)
            -> Prism::Foundation::TrafficObservation
        {
            return {Run.Context.Traffic,
                Prism::Foundation::TrafficEvent{.Generation = Run.Context.TaskIdentity.Generation,
                    .Worker = Run.Context.TaskIdentity.WorkerId,
                    .Session = Run.Context.TaskIdentity.SessionId,
                    .Stream = Run.Context.TaskIdentity.StreamId,
                    .Task = Run.Context.TaskIdentity.TaskId,
                    .Account = Run.Context.DataPlane.AccountId,
                    .Protocol = static_cast<std::uint64_t>(Run.Context.DataPlane.Protocol)}};
        }

        [[nodiscard]] auto StageFailure(SessionRunContext& Run, const std::string_view Stage,
            const Prism::Fault::Failure Failure) -> Prism::Network::Relay::Result
        {
            Run.Logger.WriteRecognition({Prism::Diagnose::LogLevel::Warn, Stage, Run.Recognition,
                Failure.Code, Run.Context.ProtocolNameForLog, Failure.Native});
            return Prism::Network::Relay::Result{Failure};
        }

        auto Record(Prism::Network::Relay::Result& Result, const std::size_t Direction,
            const Prism::Fault::Failure Failure) noexcept -> void
        {
            if (!Failure.Failed())
                return;
            if (!Result.DirectionFailure[Direction].Failed())
                Result.DirectionFailure[Direction] = Failure;
            if (!Result.Failure.Failed() || Result.Failure.Code == Prism::Fault::Code::Canceled)
                Result.Failure = Failure;
        }

        [[nodiscard]] auto WriteNativeSuccessReply(SessionRunContext& Run,
            Prism::Transport::IByteStream& Inbound) -> Net::awaitable<Prism::Fault::Failure>
        {
            const auto* Stream = Run.Context.DataPlane.Stream();
            if (!Stream || !Stream->NativeSuccessReply || Stream->NativeSuccessReply->empty())
                co_return Prism::Fault::Failure{};
            const auto Reply = *Stream->NativeSuccessReply;
            const auto Bytes =
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(Reply.data()), Reply.size());
            std::size_t Written = 0;
            while (Written < Bytes.size())
            {
                const auto Part = co_await Inbound.WriteSome(Bytes.subspan(Written));
                if (Part.Bytes > Bytes.size() - Written)
                    co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
                Written += Part.Bytes;
                if (Part.Failure.Failed())
                    co_return Part.Failure;
                if (Part.Bytes == 0)
                    co_return Prism::Fault::Failure{Prism::Fault::Code::WouldBlock};
            }
            co_return Prism::Fault::Failure{};
        }

        [[nodiscard]] auto RunLane(SessionRunContext& Run,
            std::unique_ptr<Prism::Transport::IByteStream>& Outbound,
            std::shared_ptr<Prism::Transport::RelaySessionRetirement>& Retirement)
            -> Net::awaitable<Prism::Network::Relay::Result>
        {
            auto Lifetime =
                std::make_shared<Prism::Transport::ConnectionLifetime>(Run.Context.Inbound()->Executor());
            auto Directions = Lifetime->AcquireDirections();
            if (!Directions)
                co_return StageFailure(Run, "native-directions", {Prism::Fault::Code::Canceled});
            auto Session =
                co_await Prism::Transport::RelaySession::Open(Run.Context.Inbound(), Lifetime->Executor());
            if (!Session)
                co_return StageFailure(Run, "native-open", {Prism::Fault::Code::NotSupported});
            auto Owner = Prism::Transport::RelaySessionRetirement::Create(Session);
            if (!Owner)
            {
                const auto Finished = Session->Finish();
                co_return StageFailure(Run, "native-retirement", Finished ? Owner.error() : Finished.error());
            }
            Retirement = std::move(*Owner);
            if (Run.InboundRetirement)
                *Run.InboundRetirement = Retirement;
            const auto Prepared = Retirement->Session()->PrepareStream(Lifetime);
            if (!Prepared)
                co_return StageFailure(Run, "native-prepare", Prepared.error());
            auto Inbound = Retirement->Session()->CommitStream();
            if (!Inbound)
                co_return StageFailure(Run, "native-commit", Inbound.error());
            const auto ReplyFailure = co_await WriteNativeSuccessReply(Run, **Inbound);
            if (ReplyFailure.Failed())
                co_return StageFailure(Run, "native-reply", ReplyFailure);
            auto Observation = MakeObservation(Run);
            const auto Lane = co_await Prism::Transport::RelayLane::Run({.First = std::move(*Inbound),
                .Second = std::move(Outbound),
                .Buffers = Run.Context.RelayBuffers.get(),
                .Lifetime = Lifetime,
                .Directions = std::move(Directions),
                .BufferSize = Run.Context.BufferSize,
                .Observation = Observation,
                .FirstTransfer = Run.Context.FirstTransfer
                    ? [Observer = Run.Context.FirstTransfer](const std::size_t Direction) noexcept
                    { Observer->OnFirstTransfer(Direction); }
                    : std::function<void(std::size_t)>{},
                .IdleTimeout = Run.Context.Timeout.count() > 0 ? Run.Context.Timeout : Run.RelayIdleTimeout});
            if (Lane.Failure.Failed())
                (void)StageFailure(Run, "native-lane", Lane.Failure);
            co_return Prism::Network::Relay::Result{Lane.Failure, Lane.Total, Lane.DirectionFailure};
        }
    } // namespace

    auto RunNativeRelay(SessionRunContext& Run, std::unique_ptr<Prism::Transport::IByteStream> Outbound)
        -> Net::awaitable<Prism::Network::Relay::Result>
    {
        Prism::Network::Relay::Result Result{};
        std::shared_ptr<Prism::Transport::RelaySessionRetirement> Retirement;
        try
        {
            Result = co_await RunLane(Run, Outbound, Retirement);
        }
        catch (...)
        {
            Record(Result, 0, Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
        Outbound.reset();
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        try
        {
            const auto Closed = Run.Context.Inbound()->Close();
            if (!Closed)
                Record(Result, 0, Closed.error());
        }
        catch (...)
        {
            Record(Result, 0, Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
        bool Retired = !Retirement;
        if (Retirement)
        {
            try
            {
                const auto Finished = co_await Retirement->Retire();
                Record(Result, 0, Finished.Failure);
                Retired = Finished.Retired;
                if (!Retired)
                    Retirement->RequestRetirement();
            }
            catch (...)
            {
                Record(Result, 0,
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
                Retirement->RequestRetirement();
            }
        }
        if (!Retired)
        {
            Record(Result, 0, {Prism::Fault::Code::Blocked});
        }
        else
        {
            try
            {
                const auto Activity = Run.Context.Inbound()->Activity();
                if (!Activity)
                    Record(Result, 0, {Prism::Fault::Code::Blocked});
                else
                {
                    const auto Drained = co_await Activity->Drain();
                    if (!Drained)
                        Record(Result, 0, Drained.error());
                }
            }
            catch (...)
            {
                Record(Result, 0,
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
        }
        MakeObservation(Run).Complete(Result.Failure);
        co_return Result;
    }
} // namespace Prism::Runtime
