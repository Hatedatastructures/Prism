/** @file RootSession.cpp @brief VLESS XUDP 根会话读帧循环与入口接收实现。 */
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
    FrameCompletion::FrameCompletion(std::shared_ptr<State> Root) : Root_(std::move(Root))
    {
    }

    FrameCompletion::~FrameCompletion()
    {
        (void)Root_->FrameFinished.try_send(boost::system::error_code{});
    }

    auto PreserveRunFailure(State& Root, Prism::Fault::Failure Failure)
        -> void
    {
        Root.RecordFailure(std::move(Failure));
    }

    [[nodiscard]] auto CurrentRunResult(const State& Root)
        -> RunResult
    {
        if (Root.Failure->First.Failed())
        {
            if (Root.PhysicalRetirementReady() &&
                Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Root.Failure->First))
            {
                if (Root.Cancelled.load(std::memory_order_acquire))
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                }
                return {};
            }
            return std::unexpected(Root.Failure->First);
        }
        return {};
    }

    auto RunFrames(std::shared_ptr<State> Root)
        -> Net::awaitable<void>
    {
        FrameCompletion Completion(Root);
        FrameRead Input(Root->Inbound, Root->Borrowed.get());
        constexpr std::size_t YieldBurstPackets = 32U;
        std::size_t BufferedBurst = 0U;
        while (!Root->Stopping.load())
        {
            if (Input.HasBuffered())
            {
                if (++BufferedBurst >= YieldBurstPackets)
                {
                    BufferedBurst = 0U;
                    co_await Net::post(Root->Executor, Net::use_awaitable);
                }
            }
            else
            {
                BufferedBurst = 0U;
            }
            if (Root->Stopping.load())
                break;
            auto Packet = co_await ReadBufferedFrame(Input);
            if (!Packet)
            {
                const auto Failure = Packet.error();
                if (Failure.Code != Prism::Fault::Code::Eof || Failure.Native)
                    PreserveRunFailure(*Root, Failure);
                break;
            }
            const auto Found = Root->Associations.find(Packet->SessionId);
            if (Packet->StatusValue == Status::End)
            {
                if (Found != Root->Associations.end())
                {
                    const auto Retiring = Found->second;
                    Retiring->Cancel();
                    Retiring->RetiringNext = std::move(Root->RetiringAssociations);
                    Root->RetiringAssociations = Retiring;
                    Root->Associations.erase(Found);
                }
                continue;
            }
            if (Packet->StatusValue == Status::KeepAlive)
                continue;
            if (Found == Root->Associations.end())
            {
                if (Packet->StatusValue != Status::New || !Packet->HasTarget)
                {
                    Prism::Lifecycle::TaskRequest Request{
                        .Context = Prism::Lifecycle::FromParent(Root->Metadata.TaskIdentity),
                        .StartOnSubmit = true};
                    Request.Context.StreamId = Prism::StreamId{Packet->SessionId};
                    (void)Root->Children->SpawnTracked(std::move(Request),
                        RejectAssociation(Root, Packet->SessionId));
                    continue;
                }
                if (!StartAssociation(Root, std::move(*Packet)))
                    break;
            }
            else
            {
                constexpr std::size_t MaxIncomingBytes = 2U * 1024U * 1024U;
                const auto Association = Found->second;
                const auto PayloadBytes = Packet->Payload.size();
                if (PayloadBytes > MaxIncomingBytes - Association->IncomingBytes)
                    Association->Cancel();
                else
                {
                    Association->IncomingBytes += PayloadBytes;
                    if (!Association->Incoming.try_send(boost::system::error_code{}, std::move(*Packet)))
                    {
                        Association->IncomingBytes -= PayloadBytes;
                        Association->Cancel();
                    }
                }
            }
        }
        Root->Stop();
    }

    auto DrainOwnedResources(const std::shared_ptr<State>& Root)
        -> Net::awaitable<void>
    {
        Root->CancelAssociationsOnExecutor();
        const auto Children = co_await Root->Children->Drain();
        if (!Children)
            PreserveRunFailure(*Root, Children.error());
        const auto Loops = co_await Root->Loops->Drain();
        if (!Loops)
            PreserveRunFailure(*Root, Loops.error());
        const auto Writes = co_await Root->Writes->Drain();
        if (!Writes)
            PreserveRunFailure(*Root, Writes.error());
        const auto DirectWrites = co_await Root->DirectWrites->Drain();
        if (!DirectWrites)
            PreserveRunFailure(*Root, DirectWrites.error());
        if (TaskScopePhysicallyRetired(Root->Children) && TaskScopePhysicallyRetired(Root->Loops))
        {
            const bool Associations = co_await RetireAssociationOwners(Root);
            if (!Associations)
                PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
        }
        else
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});

        if (Root->Borrowed && TaskScopePhysicallyRetired(Root->Children) &&
            TaskScopePhysicallyRetired(Root->Loops) && TaskScopePhysicallyRetired(Root->Writes) &&
            Root->DirectWrites->Active() == 0U && !Root->DirectWrites->IsBlocked())
        {
            Root->Output->BindBorrowed(nullptr);
            const auto Finished = co_await Root->Borrowed->AbortUncommitted();
            if (!Finished)
                PreserveRunFailure(*Root, Finished.error());
            if (!Root->Borrowed->HasPendingRetirement())
                Root->Borrowed.reset();
        }
        if (Root->Borrowed)
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
            co_return;
        }

        const auto InboundActivity = [&]() -> std::shared_ptr<Prism::Contract::TransportAction>
        {
            if (Root->Inbound)
            {
                return Root->Inbound->Activity();
            }
            return nullptr;
        }();
        if (!InboundActivity)
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
            co_return;
        }
        const auto Carrier = co_await InboundActivity->Drain();
        if (!Carrier)
            PreserveRunFailure(*Root, Carrier.error());
        const bool CarrierRetired = InboundActivity->IsRetired();
        Root->CarrierRetired.store(CarrierRetired, std::memory_order_release);
        if (!CarrierRetired)
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
        }
    }

    auto WaitForDrainCompletion(const std::shared_ptr<State>& Root)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await Root->DrainChanged.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (Error && Error != Net::error::operation_aborted)
        {
            PreserveRunFailure(*Root, Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
    }

    auto SignalDrainCompletion(State& Root) noexcept
        -> void
    {
        Root.DrainInProgress = false;
        try
        {
            (void)Root.DrainChanged.cancel();
        }
        catch (const boost::system::system_error& Error)
        {
            PreserveRunFailure(Root, Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
    }

    auto DrainActivityResources(const std::shared_ptr<State>& Root)
        -> Net::awaitable<RunResult>
    {
        const auto Lifetime = co_await Root->Lifetime.Drain();
        if (!Lifetime)
            PreserveRunFailure(*Root, Lifetime.error());
        if (Root->Lifetime.Active() != 0U)
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
            co_return CurrentRunResult(*Root);
        }
        if (!Root->ResourcesReleased.load(std::memory_order_acquire))
        {
            if (!Root->PhysicalRetirementReady())
                co_await DrainOwnedResources(Root);
            co_return co_await FinishPhysicalRetirement(Root);
        }
        co_return CurrentRunResult(*Root);
    }

    [[nodiscard]] auto FinishPhysicalRetirement(const std::shared_ptr<State>& Root)
        -> Net::awaitable<RunResult>
    {
        if (Root->Cancelled.load(std::memory_order_acquire) && Root->Failure->First.Succeeded())
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Canceled});
        }
        if (!Root->PhysicalRetirementReady())
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
        }
        else
        {
            const bool Released = co_await Root->ReleaseResources();
            if (!Released)
                PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
        }
        co_return CurrentRunResult(*Root);
    }

    auto DrainRunResources(const std::shared_ptr<State>& Root, Prism::Lifecycle::DrainReservation Reservation)
        -> Net::awaitable<RunResult>
    {
        co_await DrainOwnedResources(Root);
        if (Root->DrainInProgress)
        {
            Reservation.Transfer();
            Root->Lifetime.Leave();
            const auto Lifetime = co_await Root->Lifetime.Drain();
            if (!Lifetime)
                PreserveRunFailure(*Root, Lifetime.error());
            co_await WaitForDrainCompletion(Root);
            co_return CurrentRunResult(*Root);
        }
        Root->DrainInProgress = true;
        Root->DrainChanged.expires_at(std::chrono::steady_clock::time_point::max());
        Reservation.Transfer();
        Root->Lifetime.Leave();
        const auto Lifetime = co_await Root->Lifetime.Drain();
        if (!Lifetime)
            PreserveRunFailure(*Root, Lifetime.error());
        const auto Result = co_await FinishPhysicalRetirement(Root);
        SignalDrainCompletion(*Root);
        co_return Result;
    }

    RootSession::SessionActivity::SessionActivity(std::shared_ptr<State> Value) : State_(std::move(Value))
    {
    }

    auto SealState(State& Root) noexcept
        -> void
    {
        Root.Lifetime.Seal();
        Root.Loops->Seal();
        Root.Children->Seal();
        Root.Writes->Seal();
        Root.DirectWrites->Seal();
    }

    auto RootSession::SessionActivity::Seal() noexcept
        -> void
    {
        SealState(*State_);
    }

    [[nodiscard]] auto RootSession::SessionActivity::Executor() const
        -> Net::any_io_executor
    {
        return State_->Executor;
    }

    [[nodiscard]] auto RootSession::SessionActivity::IsRetired() const noexcept
        -> bool
    {
        return State_->ResourcesReleased.load(std::memory_order_acquire) &&
            State_->CarrierRetired.load(std::memory_order_acquire) && State_->Lifetime.Active() == 0U &&
            !State_->Lifetime.IsBlocked() && TaskScopePhysicallyRetired(State_->Children) &&
            TaskScopePhysicallyRetired(State_->Loops) && TaskScopePhysicallyRetired(State_->Writes);
    }

    auto DrainOnExecutor(std::shared_ptr<State> Root)
        -> Net::awaitable<RunResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        SealState(*Root);
        Root->Stop();
        if (Root->DrainInProgress)
        {
            co_await WaitForDrainCompletion(Root);
            co_return CurrentRunResult(*Root);
        }
        Root->DrainInProgress = true;
        Root->DrainChanged.expires_at(std::chrono::steady_clock::time_point::max());
        const auto Result = co_await DrainActivityResources(Root);
        SignalDrainCompletion(*Root);
        co_return Result;
    }

    auto DrainOwned(std::shared_ptr<State> Root)
        -> Net::awaitable<RunResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        SealState(*Root);
        Root->Stop();
        const auto Executor = Root->Executor;
        co_return co_await Net::co_spawn(Executor, DrainOnExecutor(std::move(Root)), Net::use_awaitable);
    }

    [[nodiscard]] auto RootSession::SessionActivity::Drain()
        -> Net::awaitable<RunResult>
    {
        return DrainOwned(State_);
    }

    RootSession::RootSession(Prism::SharedIoTransport Inbound, Prism::Protocols::DatagramBinding Binding,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        : State_(std::make_shared<State>(std::move(Inbound), std::move(Binding), std::move(UseState))),
          Activity_(std::make_shared<SessionActivity>(State_))
    {
    }

    auto FailAndDrain(std::shared_ptr<State> Root, Prism::Fault::Failure Failure)
        -> Net::awaitable<RunResult>
    {
        PreserveRunFailure(*Root, std::move(Failure));
        Root->Stop();
        const auto Drain = co_await DrainOnExecutor(Root);
        if (!Drain)
            PreserveRunFailure(*Root, Drain.error());
        co_return CurrentRunResult(*Root);
    }

    auto RunOnExecutor(std::shared_ptr<State> Root, Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<RunResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Root->Started.exchange(true))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Root->ResourcesReleased.load(std::memory_order_acquire))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        if (!Request.GenerationUseState || Request.GenerationUseState != Root->RequiredGenerationUseState)
        {
            co_return co_await FailAndDrain(Root, {Prism::Fault::Code::InvalidArgument});
        }
        auto Generation = Root->RequiredGenerationUseState->Acquire();
        if (!Generation)
            co_return co_await FailAndDrain(Root, Generation.error());
        Root->GenerationLease = std::move(*Generation);
        if (!Root->Lifetime.Enter())
        {
            co_return co_await FailAndDrain(Root, {Prism::Fault::Code::Canceled});
        }
        Prism::Lifecycle::DrainReservation Lifetime(Root->Lifetime);
        Root->Lease = std::move(Request.Lease);
        Root->Admission = Root->Lease.Streams();
        Root->Metadata = std::move(Request.Metadata);
        Root->Output->BindIdentity(Root->Metadata.TaskIdentity);

        auto Borrowed =
            co_await Prism::Transport::RelaySession::Open(Root->Inbound, Root->Inbound->Executor());
        if (Borrowed && (!Borrowed->CanPumpDirect() || Root->Stopping.load()))
        {
            const auto Finished = Borrowed->Finish();
            if (!Finished)
                PreserveRunFailure(*Root, Finished.error());
            if (Borrowed->HasPendingRetirement())
            {
                Root->Borrowed = std::move(Borrowed);
                Root->Stop();
            }
            else
                Borrowed.reset();
        }
        if (Borrowed)
        {
            Root->Borrowed = std::move(Borrowed);
            Root->Output->BindBorrowed(Root->Borrowed.get());
        }

        Prism::Lifecycle::TaskRequest Loop{.Context =
                                               Prism::Lifecycle::FromParent(Root->Metadata.TaskIdentity),
            .StartOnSubmit = true};
        const auto Weak = std::weak_ptr<State>(Root);
        Loop.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Stop();
        };
        bool FrameStarted = false;
        if (!Root->Stopping.load())
        {
            const auto Frame = Root->Loops->SpawnTracked(std::move(Loop), RunFrames(Root));
            if (!Frame)
            {
                PreserveRunFailure(*Root, Frame.error());
                Root->Stop();
            }
            else
            {
                FrameStarted = true;
            }
        }

        if (FrameStarted)
        {
            boost::system::error_code CompletionError;
            co_await Root->FrameFinished.async_receive(
                Net::redirect_error(Net::use_awaitable, CompletionError));
            if (CompletionError)
            {
                PreserveRunFailure(*Root,
                    Prism::Fault::FromNative(static_cast<std::error_code>(CompletionError)));
            }
        }
        Root->Stop();
        co_return co_await DrainRunResources(Root, std::move(Lifetime));
    }

    auto RunOwned(std::shared_ptr<State> Root, Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<RunResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Executor = Root->Executor;
        co_return co_await Net::co_spawn(Executor, RunOnExecutor(std::move(Root), std::move(Request)),
            Net::use_awaitable);
    }

    [[nodiscard]] auto RootSession::Run(Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<RunResult>
    {
        return RunOwned(State_, std::move(Request));
    }

    [[nodiscard]] auto RootSession::Activity() const
        -> std::shared_ptr<Prism::Contract::TransportAction>
    {
        return Activity_;
    }

    [[nodiscard]] auto RootSession::IsRetired() const noexcept
        -> bool
    {
        return Activity_->IsRetired();
    }

    [[nodiscard]] auto RootSession::UsesBorrowedCarrier() const noexcept
        -> bool
    {
        return State_->Borrowed != nullptr;
    }

    auto RootSession::Cancel() noexcept
        -> void
    {
        Activity_->Seal();
        State_->Cancel();
    }

    auto RootSession::Close() noexcept
        -> void
    {
        Activity_->Seal();
        State_->Stop();
    }

    RootSession::~RootSession()
    {
        Close();
    }

    [[nodiscard]] auto ReadAddress(std::span<const std::uint8_t> Data)
        -> std::optional<Address>
    {
        Address Result;
        Result.Target.Route = Prism::Network::RouteKind::Forward;
        std::size_t Offset = 0;
        auto& Host = Result.Target.Host;
        auto& Port = Result.Target.Port;
        if (Data.size() - Offset < 2U)
        {
            return std::nullopt;
        }
        Port = static_cast<std::uint16_t>(Data[Offset] << 8U | Data[Offset + 1U]);
        Offset += 2U;
        if (Offset >= Data.size())
        {
            return std::nullopt;
        }
        const auto Family = Data[Offset++];
        if (Family == FamilyIpv4)
        {
            if (Data.size() - Offset < 4U)
            {
                return std::nullopt;
            }
            Prism::Network::Ipv4Bytes Bytes;
            std::copy_n(Data.begin() + static_cast<std::ptrdiff_t>(Offset), 4U, Bytes.Bytes.begin());
            Host = Prism::Network::Host(Bytes);
            Offset += 4U;
            Result.Consumed = Offset;
            return Result;
        }
        if (Family == FamilyFqdn)
        {
            if (Offset >= Data.size())
            {
                return std::nullopt;
            }
            const auto Length = static_cast<std::size_t>(Data[Offset++]);
            if (Data.size() - Offset < Length)
            {
                return std::nullopt;
            }
            auto Domain = Prism::Network::DecodeHost(Prism::Network::HostEncoding::Domain,
                {reinterpret_cast<const char*>(Data.data() + Offset), Length});
            if (!Domain)
                return std::nullopt;
            Host = std::move(*Domain);
            Offset += Length;
            Result.Consumed = Offset;
            return Result;
        }
        if (Family == FamilyIpv6)
        {
            if (Data.size() - Offset < 16U)
            {
                return std::nullopt;
            }
            Net::ip::address_v6::bytes_type Bytes{};
            std::copy_n(Data.begin() + static_cast<std::ptrdiff_t>(Offset), 16U, Bytes.begin());
            Host = Prism::Network::Host(Prism::Network::Ipv6Bytes{Bytes});
            Offset += 16U;
            Result.Consumed = Offset;
            return Result;
        }
        return std::nullopt;
    }

    FrameRead::FrameRead(Prism::SharedIoTransport Inbound, Prism::Transport::RelaySession* Borrowed)
        : Inbound_(std::move(Inbound)), Borrowed_(Borrowed)
    {
    }

    auto FrameRead::ReadExact(std::span<std::byte> Output)
        -> Net::awaitable<Prism::IoResult>
    {
        std::size_t Done = 0;
        while (Done < Output.size())
        {
            if (Begin_ != End_)
            {
                const auto Count = (std::min)(End_ - Begin_, Output.size() - Done);
                std::copy_n(Buffer_.begin() + static_cast<std::ptrdiff_t>(Begin_), Count,
                    Output.begin() + static_cast<std::ptrdiff_t>(Done));
                Begin_ += Count;
                Done += Count;
                continue;
            }
            if (Terminal_)
                co_return Prism::IoResult{Done, *Terminal_};
            if (!Inbound_)
                co_return Prism::IoResult{Done, {Prism::Fault::Code::InvalidArgument}};
            const auto Limit = [&]() -> std::size_t
            {
                if (ReadAhead_)
                {
                    return Buffer_.size();
                }
                return (std::min)(Buffer_.size(), Output.size() - Done);
            }();
            const auto Space = std::span(Buffer_).first(Limit);
            Prism::IoResult Part;
            if (Borrowed_)
            {
                Part = co_await Borrowed_->Read(Space);
            }
            else
            {
                Part = co_await Inbound_->ReadSome(Space);
            }
            if (Part.Bytes > Space.size())
                co_return Prism::IoResult{Done, {Prism::Fault::Code::InvalidArgument, Part.Failure.Native}};
            Begin_ = 0;
            End_ = Part.Bytes;
            if (Part.Failure.Failed())
                Terminal_ = Part.Failure;
            if (Part.Bytes == 0U && !Terminal_)
                co_return Prism::IoResult{Done, {Prism::Fault::Code::WouldBlock}};
        }
        co_return Prism::IoResult{Done, {}};
    }

    [[nodiscard]] auto ReadBufferedFrame(FrameRead& Input)
        -> Net::awaitable<std::expected<Frame, Prism::Fault::Failure>>
    {
        std::array<std::uint8_t, 6> Prefix{};
        const auto PrefixBytes = std::as_writable_bytes(std::span<std::uint8_t>(Prefix));
        const auto PrefixRead = co_await Input.ReadExact(PrefixBytes);
        if (PrefixRead.Failure.Failed())
        {
            auto Failure = PrefixRead.Failure;
            if (Failure.Code == Prism::Fault::Code::Eof && PrefixRead.Bytes > 0U)
                Failure.Code = Prism::Fault::Code::BadMessage;
            co_return std::unexpected(std::move(Failure));
        }
        if (PrefixRead.Bytes != Prefix.size())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        const auto Length = static_cast<std::size_t>(Prefix[0] << 8U | Prefix[1]);
        Frame Result;
        Result.SessionId = static_cast<std::uint16_t>(Prefix[2] << 8U | Prefix[3]);
        Result.StatusValue = static_cast<Status>(Prefix[4]);
        const auto Option = Prefix[5];
        if (Result.StatusValue == Status::End)
        {
            co_return Result;
        }
        if (Result.StatusValue != Status::New && Result.StatusValue != Status::Keep &&
            Result.StatusValue != Status::KeepAlive)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        if (Length < 4U)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        if (Length > 4U)
        {
            std::vector<std::uint8_t> Body(Length - 4U);
            const auto BodyBytes = std::as_writable_bytes(std::span<std::uint8_t>(Body));
            const auto BodyRead = co_await Input.ReadExact(BodyBytes);
            if (BodyRead.Failure.Failed())
            {
                auto Failure = BodyRead.Failure;
                if (Failure.Code == Prism::Fault::Code::Eof)
                    Failure.Code = Prism::Fault::Code::BadMessage;
                co_return std::unexpected(std::move(Failure));
            }
            if (BodyRead.Bytes != Body.size() || Body.empty())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            }
            if (Body[0] != NetworkUdp)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            }
            auto Target = ReadAddress(std::span<const std::uint8_t>(Body).subspan(1));
            if (!Target)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            }
            Result.Target = std::move(Target->Target);
            Result.HasTarget = true;
        }
        if ((Option & OptionError) != 0U)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        }
        if ((Option & OptionData) == 0U)
        {
            co_return Result;
        }
        std::array<std::uint8_t, 2> PayloadLengthWire{};
        const auto LengthBytes = std::as_writable_bytes(std::span<std::uint8_t>(PayloadLengthWire));
        const auto LengthRead = co_await Input.ReadExact(LengthBytes);
        if (LengthRead.Failure.Failed())
        {
            auto Failure = LengthRead.Failure;
            if (Failure.Code == Prism::Fault::Code::Eof)
                Failure.Code = Prism::Fault::Code::BadMessage;
            co_return std::unexpected(std::move(Failure));
        }
        if (LengthRead.Bytes != PayloadLengthWire.size())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        const auto PayloadLength =
            static_cast<std::size_t>(PayloadLengthWire[0] << 8U | PayloadLengthWire[1]);
        Result.Payload.resize(PayloadLength);
        const auto PayloadBytes = std::as_writable_bytes(std::span<std::uint8_t>(Result.Payload));
        const auto PayloadRead = co_await Input.ReadExact(PayloadBytes);
        if (PayloadRead.Failure.Failed())
        {
            auto Failure = PayloadRead.Failure;
            if (Failure.Code == Prism::Fault::Code::Eof)
                Failure.Code = Prism::Fault::Code::BadMessage;
            co_return std::unexpected(std::move(Failure));
        }
        if (PayloadRead.Bytes != Result.Payload.size())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        co_return Result;
    }

    [[nodiscard]] auto ReadFrame(Prism::SharedIoTransport Inbound)
        -> Net::awaitable<std::expected<Frame, Prism::Fault::Failure>>
    {
        FrameRead Input(std::move(Inbound));
        Input.DisableReadAhead();
        co_return co_await ReadBufferedFrame(Input);
    }

    [[nodiscard]] auto EncodeReply(Reply Value)
        -> std::vector<std::byte>
    {
        if (Value.Payload.size() > MaxDatagram)
            return {};
        const auto V4 = Value.Source.address().is_v4();
        const auto Length = [V4]() -> std::uint16_t
        {
            if (V4)
            {
                return 12;
            }
            return 24;
        }();
        std::vector<std::byte> Wire;
        Wire.reserve(2U + static_cast<std::size_t>(Length) + 2U + Value.Payload.size());
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Length >> 8U)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Length)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.SessionId >> 8U)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.SessionId)});
        Wire.push_back(std::byte{2});
        Wire.push_back(std::byte{1});
        Wire.push_back(std::byte{2});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.Source.port() >> 8U)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.Source.port())});
        std::uint8_t WireAddressType{3};
        if (V4)
        {
            WireAddressType = 1;
        }
        Wire.push_back(std::byte{WireAddressType});
        const auto Add = [&Wire](auto Address)
        {
            for (const auto Byte : Address.to_bytes())
                Wire.push_back(std::byte{Byte});
        };
        if (V4)
            Add(Value.Source.address().to_v4());
        else
            Add(Value.Source.address().to_v6());
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.Payload.size() >> 8U)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.Payload.size())});
        for (const auto Byte : Value.Payload)
            Wire.push_back(std::byte{Byte});
        return Wire;
    }

    [[nodiscard]] auto EncodeEnd(std::uint16_t Id)
        -> std::vector<std::byte>
    {
        return {std::byte{0}, std::byte{4}, std::byte{static_cast<std::uint8_t>(Id >> 8)},
            std::byte{static_cast<std::uint8_t>(Id)}, std::byte{3}, std::byte{OptionError}};
    }

} // namespace Prism::Vless::Xudp
