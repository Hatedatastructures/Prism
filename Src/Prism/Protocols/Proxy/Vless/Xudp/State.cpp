/**
 * @file State.cpp
 * @brief VLESS XUDP 根状态生命周期与停机处置实现。
 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Proxy/Vless/Packet/Xudp.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Assoc.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/FrameRead.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/RootSession.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/State.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Writer.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Vless::Xudp
{
    State::State(Prism::SharedIoTransport Value, Prism::Protocols::DatagramBinding Binding,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        : Inbound(std::move(Value)), Services(std::move(Binding.Services)),
          Observation(std::move(Binding.Observation)),
          Executor(Prism::Executor::MakeNewStrand(Inbound->Executor())),
          FrameFinished(Executor, 1), DrainChanged(Executor), Failure(std::make_shared<RunFailureState>()),
          Loops(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor, MakeRunFailureHandler(Failure))),
          Children(
              std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor, MakeRunFailureHandler(Failure))),
          Writes(std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor, MakeRunFailureHandler(Failure))),
          Lifetime(Loops->Reclaimer()), RequiredGenerationUseState(std::move(UseState)),
          Output(std::make_shared<Writer>(Inbound, Writes, Failure)), DirectWrites(Output->DirectActivity())
    {
    }

    auto State::Stop() noexcept
        -> void
    {
        if (Stopping.exchange(true))
            return;
        const auto Self = shared_from_this();
        Net::dispatch(Executor, [Self] { Self->StopOnExecutor(); });
    }

    auto State::Cancel() noexcept
        -> void
    {
        Cancelled.store(true, std::memory_order_release);
        Stop();
    }

    auto State::RecordFailure(Prism::Fault::Failure Value) noexcept
        -> void
    {
        Failure->Record(std::move(Value));
    }

    [[nodiscard]] auto State::PhysicalRetirementReady() const noexcept
        -> bool
    {
        return TaskScopePhysicallyRetired(Children) && TaskScopePhysicallyRetired(Loops) &&
            TaskScopePhysicallyRetired(Writes) && DirectWrites->Active() == 0U &&
            !DirectWrites->IsBlocked() && Lifetime.Active() == 0U && !Lifetime.IsBlocked() &&
            Associations.empty() && !RetiringAssociations && !Borrowed &&
            CarrierRetired.load(std::memory_order_acquire);
    }

    [[nodiscard]] auto State::ReleaseResources()
        -> Net::awaitable<bool>
    {
        co_await Net::dispatch(Executor, Net::use_awaitable);
        if (ResourcesReleased.load(std::memory_order_acquire))
            co_return true;
        if (!PhysicalRetirementReady())
            co_return false;
        Output.reset();
        Inbound.reset();
        Services = {};
        Observation = {};
        Metadata = {};
        Admission = {};
        Lease.Release();
        GenerationLease = {};
        RequiredGenerationUseState.reset();
        ResourcesReleased.store(true, std::memory_order_release);
        co_return true;
    }

    auto State::StopOnExecutor() noexcept
        -> void
    {
        Stopping.store(true);
        if (Output)
            Output->Close();
        CancelAssociationsOnExecutor();
        (void)Loops->Cancel();
        (void)Children->Cancel();
        (void)Writes->Cancel();
    }

    auto State::CancelAssociationsOnExecutor() noexcept
        -> void
    {
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            Value->Cancel();
        }
        for (auto Value = RetiringAssociations; Value; Value = Value->RetiringNext)
            Value->Cancel();
    }

} // namespace Prism::Vless::Xudp
