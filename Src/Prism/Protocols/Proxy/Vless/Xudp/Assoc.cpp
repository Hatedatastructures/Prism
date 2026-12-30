/**
 * @file Assoc.cpp
 * @brief VLESS XUDP UDP 关联、收发循环与排空实现。
 */
#include <Prism/Protocols/Proxy/Vless/Packet/Xudp.hpp>
#include <optional>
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
    namespace
    {
        /** @brief 非阻塞发送暂不可用时继续等待异步发送。 */
        [[nodiscard]] auto IsWouldBlock(const boost::system::error_code Error) noexcept
            -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again;
        }

    } // namespace

    Association::Association(Net::any_io_executor Ex, std::shared_ptr<Prism::Lifecycle::TaskRegistry> Scope,
        std::shared_ptr<RunFailureState> FailureValue)
        : Socket(Ex), Incoming(Ex, 256), Ready(Ex, 1), Deadline(Ex), Tasks(std::move(Scope)),
          Failure(std::move(FailureValue))
    {
    }

    auto Association::Cancel() noexcept
        -> void
    {
        const bool First = !Closed.exchange(true, std::memory_order_acq_rel);
        const bool ShouldDeliverCancellation =
            !CancellationDelivered && !CancellationInProgress && (First || Tasks->Stats().Active != 0U);
        if (ShouldDeliverCancellation)
        {
            CancellationInProgress = true;
            CancellationDelivered =
                TryAssociationCleanup(*Failure, [this] { Cancellation.emit(Net::cancellation_type::all); });
            CancellationInProgress = false;
        }
        if (Incoming.is_open())
            (void)TryAssociationCleanup(*Failure, [this] { Incoming.close(); });
        if (Ready.is_open())
            (void)TryAssociationCleanup(*Failure, [this] { Ready.close(); });
        const bool ShouldCancelDeadline = !DeadlineCanceled && (First || Tasks->Stats().Active != 0U);
        if (ShouldCancelDeadline)
            DeadlineCanceled = TryAssociationCleanup(*Failure, [this] { (void)Deadline.cancel(); });
        if (Socket.is_open())
        {
            (void)TryAssociationCleanup(*Failure,
                [this]
                {
                    boost::system::error_code Error;
                    Socket.cancel(Error);
                    if (Error)
                        Failure->Record(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                });
            (void)TryAssociationCleanup(*Failure,
                [this]
                {
                    boost::system::error_code Error;
                    Socket.close(Error);
                    if (Error)
                        Failure->Record(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                });
        }
        if (!TryAssociationCleanup(*Failure, [this] { (void)Tasks->Cancel(); }))
            Tasks->Block();
        const bool CanDrainQueues =
            !QueuesDrained && !Incoming.is_open() && !Ready.is_open() && TaskScopePhysicallyRetired(Tasks);
        if (CanDrainQueues)
        {
            QueuesDrained = TryAssociationCleanup(*Failure,
                [this]
                {
                    while (Incoming.try_receive([](boost::system::error_code, Frame) {}))
                    {
                    }
                    while (Ready.try_receive([](boost::system::error_code) {}))
                    {
                    }
                    IncomingBytes = 0U;
                });
        }
    }

    [[nodiscard]] auto MakeTrafficObservation(const std::shared_ptr<State>& Root,
        const std::shared_ptr<Association>& Value)
        -> Prism::Foundation::TrafficObservation
    {
        return {Root->Services.Traffic,
            Prism::Foundation::TrafficEvent{.Generation = Root->Metadata.TaskIdentity.Generation,
                .Worker = Root->Metadata.TaskIdentity.WorkerId,
                .Session = Root->Metadata.TaskIdentity.SessionId,
                .Stream = Value->Identity.StreamId,
                .Task = Value->Identity.TaskId,
                .Account = Root->Observation.AccountId}};
    }

    [[nodiscard]] auto AssociationPhysicallyRetired(const std::shared_ptr<Association>& Value) noexcept
        -> bool
    {
        return Value->Closed.load(std::memory_order_acquire) && !Value->CancellationInProgress &&
            !Value->Incoming.is_open() && !Value->Ready.is_open() && Value->QueuesDrained &&
            Value->IncomingBytes == 0U && !Value->Socket.is_open() &&
            TaskScopePhysicallyRetired(Value->Tasks);
    }

    auto FinishAssociation(const std::shared_ptr<State>& Root, const std::shared_ptr<Association>& Value)
        -> void
    {
        if (Value->CompletionReported)
            return;
        Value->CompletionReported = true;
        auto Observation = Root->Observation;
        Observation.Request.TaskIdentity = Value->Identity;
        Observation.Finish({.Datagrams = Value->Datagrams, .UpBytes = Value->Up, .DownBytes = Value->Down});
        MakeTrafficObservation(Root, Value).Complete();
        Value->Lease.Release();
    }

    auto UnlinkRetiringAssociation(const std::shared_ptr<State>& Root,
        const std::shared_ptr<Association>& Value)
        -> void
    {
        auto* Link = &Root->RetiringAssociations;
        while (*Link)
        {
            if (*Link == Value)
            {
                auto Next = Value->RetiringNext;
                Value->RetiringNext.reset();
                *Link = std::move(Next);
                return;
            }
            Link = &((*Link)->RetiringNext);
        }
    }

    auto DrainAssociation(const std::shared_ptr<State>& Root, const std::shared_ptr<Association>& Value)
        -> Net::awaitable<bool>
    {
        Value->Cancel();
        const auto Drained = co_await Value->Tasks->Drain();
        if (!Drained)
            Root->RecordFailure(Drained.error());
        Value->Cancel();
        if (!AssociationPhysicallyRetired(Value))
        {
            Root->RecordFailure({Prism::Fault::Code::Blocked});
            co_return false;
        }
        co_return true;
    }

    auto RetireAssociationOwners(const std::shared_ptr<State>& Root)
        -> Net::awaitable<bool>
    {
        std::vector<std::pair<std::uint16_t, std::shared_ptr<Association>>> Pending;
        Pending.reserve(Root->Associations.size());
        for (const auto& [Id, Value] : Root->Associations)
        {
            Pending.emplace_back(Id, Value);
        }
        for (const auto& [Id, Value] : Pending)
        {
            if (!(co_await DrainAssociation(Root, Value)))
            {
                continue;
            }
            FinishAssociation(Root, Value);
            const auto Active = Root->Associations.find(Id);
            if (Active != Root->Associations.end() && Active->second == Value)
            {
                Root->Associations.erase(Active);
            }
        }
        auto* Retiring = &Root->RetiringAssociations;
        while (*Retiring)
        {
            const auto Value = *Retiring;
            if (!(co_await DrainAssociation(Root, Value)))
            {
                Retiring = &Value->RetiringNext;
                continue;
            }
            FinishAssociation(Root, Value);
            auto Next = Value->RetiringNext;
            Value->RetiringNext.reset();
            *Retiring = std::move(Next);
        }
        co_return Root->Associations.empty() && !Root->RetiringAssociations;
    }

    auto RefreshDeadline(const std::shared_ptr<State>& Root, const std::shared_ptr<Association>& Value)
        -> void
    {
        if (Root->Services.IdleTimeout.count() <= 0 || Value->Closed.load())
            return;
        auto Next = Value->Activity + Root->Services.IdleTimeout;
        if (Value->SendDeadline && *Value->SendDeadline < Next)
            Next = *Value->SendDeadline;
        if (Value->Deadline.expiry() != Next)
            Value->Deadline.expires_at(Next);
    }

    auto Touch(const std::shared_ptr<State>& Root, const std::shared_ptr<Association>& Value)
        -> void
    {
        Value->Activity = std::chrono::steady_clock::now();
        RefreshDeadline(Root, Value);
    }

    auto OpenSocket(const std::shared_ptr<State>& Root, const std::shared_ptr<Association>& Value,
        Net::ip::udp::endpoint Target)
        -> bool
    {
        boost::system::error_code Error;
        if (Value->Socket.is_open())
        {
            if (Value->SocketProtocol && *Value->SocketProtocol == Target.protocol())
            {
                return true;
            }
            ++Value->SocketEpoch;
            Value->Socket.close(Error);
            Value->SocketProtocol.reset();
            if (Error)
            {
                Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                return false;
            }
        }
        Value->Socket.open(Target.protocol(), Error);
        if (Error)
        {
            Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            return false;
        }
        Value->SocketProtocol = Target.protocol();
        Value->Socket.bind(Net::ip::udp::endpoint(Target.protocol(), 0), Error);
        if (Error)
        {
            Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            Error.clear();
            Value->Socket.close(Error);
            if (Error)
            {
                Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
            return false;
        }
        // 非阻塞模式是可选快路径；设置失败时仍保留异步发送。
        boost::system::error_code ModeError;
        Value->Socket.non_blocking(true, ModeError);
        ++Value->SocketEpoch;
        (void)Value->Ready.try_send(boost::system::error_code{});
        return true;
    }

    auto Send(std::shared_ptr<State> Root, std::shared_ptr<Association> Value, Frame Packet)
        -> Net::awaitable<Prism::Fault::Code>
    {
        if (Packet.HasTarget)
        {
            Value->Target = std::move(Packet.Target);
            Value->HasTarget = true;
        }
        if (!Value->HasTarget)
        {
            Root->RecordFailure({Prism::Fault::Code::ProtocolError});
            co_return Prism::Fault::Code::ProtocolError;
        }
        const auto Resolved = co_await Prism::Protocols::ResolveDatagram(Root->Services, Value->Target);
        if (!Resolved)
        {
            Root->RecordFailure(Resolved.error());
            co_return Resolved.error().Code;
        }
        const auto Target = *Resolved;
        if (Value->Closed.load())
            co_return Prism::Fault::Code::Canceled;
        if (!OpenSocket(Root, Value, Target))
            co_return Prism::Fault::Code::IoError;
        std::optional<Prism::Contract::PayPermit> UpPermit;
        if (Prism::Contract::RequiresPermit(Root->Observation.Budget))
        {
            auto Grant = co_await Prism::Contract::ReservePacket(Root->Observation.Budget,
                Prism::Contract::PayloadDirection::Upload, Packet.Payload.size());
            if (!Grant)
            {
                Root->RecordFailure(Grant.error());
                co_return Grant.error().Code;
            }
            if (Value->Closed.load())
            {
                co_return Prism::Fault::Code::Canceled;
            }
            UpPermit.emplace(std::move(*Grant));
        }
        Value->ExpectedSource = Target;
        boost::system::error_code IoError;
        std::size_t Sent = 0U;
        bool RequiresAsync = !Value->Socket.non_blocking();
        if (!RequiresAsync)
        {
            Sent = Value->Socket.send_to(Net::buffer(Packet.Payload), Target, 0, IoError);
            if (IsWouldBlock(IoError))
            {
                IoError.clear();
                RequiresAsync = true;
            }
        }
        if (RequiresAsync)
            Sent = co_await Value->Socket.async_send_to(Net::buffer(Packet.Payload), Target,
                Net::redirect_error(Net::use_awaitable, IoError));
        if (!IoError)
        {
            if (Sent != Packet.Payload.size())
                IoError = Net::error::message_size;
        }
        if (UpPermit)
        {
            UpPermit->Finish(Sent);
        }
        Value->Up += Sent;
        ++Value->Datagrams;
        MakeTrafficObservation(Root, Value)
            .Transfer(Sent, Prism::Foundation::TrafficObservation::Direction::Upload);
        if (IoError)
        {
            if (!Value->Closed.load() && !Root->Stopping.load())
            {
                Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(IoError)));
            }
            co_return Prism::Fault::ToCode(static_cast<std::error_code>(IoError));
        }
        Touch(Root, Value);
        co_return Prism::Fault::Code::Success;
    }

    auto Work(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        while (!Value->Closed.load() && !Root->Stopping.load())
        {
            boost::system::error_code Error;
            auto Packet =
                co_await Value->Incoming.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                if (!Value->Closed.load() && !Root->Stopping.load())
                    Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                break;
            }
            Value->IncomingBytes -= Packet.Payload.size();
            Value->SendTimedOut = false;
            if (Root->Services.IdleTimeout.count() > 0)
            {
                Value->SendDeadline = std::chrono::steady_clock::now() + Root->Services.IdleTimeout;
                RefreshDeadline(Root, Value);
            }
            auto Status = co_await Send(Root, Value, std::move(Packet));
            if (Value->SendTimedOut)
                Status = Prism::Fault::Code::Timeout;
            Value->SendDeadline.reset();
            RefreshDeadline(Root, Value);
            if (Status != Prism::Fault::Code::Success)
            {
                if (Status != Prism::Fault::Code::Canceled ||
                    (!Value->Closed.load() && !Root->Stopping.load()))
                {
                    Root->RecordFailure(Prism::Fault::Failure{Status});
                }
                break;
            }
        }
        Value->Cancel();
    }

    auto Receive(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        auto Response = std::make_unique_for_overwrite<std::uint8_t[]>(MaxDatagram);
        while (!Value->Closed.load() && !Root->Stopping.load())
        {
            if (!Value->Socket.is_open())
            {
                boost::system::error_code ReadyError;
                co_await Value->Ready.async_receive(Net::redirect_error(Net::use_awaitable, ReadyError));
                if (ReadyError || Value->Closed.load())
                {
                    if (ReadyError && !Value->Closed.load() && !Root->Stopping.load())
                        Root->RecordFailure(
                            Prism::Fault::FromNative(static_cast<std::error_code>(ReadyError)));
                    break;
                }
            }
            const auto Epoch = Value->SocketEpoch;
            Net::ip::udp::endpoint Source;
            boost::system::error_code Error;
            const auto Count = co_await Value->Socket.async_receive_from(
                Net::buffer(Response.get(), MaxDatagram), Source,
                Net::redirect_error(Net::use_awaitable, Error));
            if (Epoch != Value->SocketEpoch)
                continue;
            if (Error)
            {
                if (!Value->Closed.load() && !Root->Stopping.load())
                    Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                break;
            }
            if (!Value->ExpectedSource || Source != *Value->ExpectedSource)
            {
                continue;
            }
            Touch(Root, Value);
            const std::span<const std::uint8_t> Payload(Response.get(), Count);
            std::optional<Prism::Contract::PayPermit> DownPermit;
            if (Prism::Contract::RequiresPermit(Root->Observation.Budget))
            {
                auto Grant = co_await Prism::Contract::ReservePacket(Root->Observation.Budget,
                    Prism::Contract::PayloadDirection::Download, Count);
                if (!Grant)
                {
                    Root->RecordFailure(Grant.error());
                    break;
                }
                if (Value->Closed.load())
                {
                    break;
                }
                DownPermit.emplace(std::move(*Grant));
            }
            auto Wire = EncodeReply({Value->Id, Source, Payload});
            const auto Result = co_await Root->Output->Send({std::move(Wire), Count});
            if (Result.Failure.Failed())
            {
                Root->RecordFailure(Result.Failure);
                break;
            }
            if (Result.PayloadBytes != Count)
            {
                Root->RecordFailure({Prism::Fault::Code::InvalidArgument});
                break;
            }
            if (DownPermit)
            {
                DownPermit->Finish(Result.PayloadBytes);
            }
            Value->Down += Result.PayloadBytes;
            MakeTrafficObservation(Root, Value)
                .Transfer(Result.PayloadBytes, Prism::Foundation::TrafficObservation::Direction::Download);
            Touch(Root, Value);
        }
        Value->Cancel();
    }

    auto Idle(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        while (!Value->Closed.load())
        {
            if (Root->Services.IdleTimeout.count() > 0)
                RefreshDeadline(Root, Value);
            else
                Value->Deadline.expires_after(std::chrono::hours(24));
            boost::system::error_code Error;
            co_await Value->Deadline.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (!Error && Root->Services.IdleTimeout.count() > 0)
            {
                const auto Now = std::chrono::steady_clock::now();
                const auto IdleDeadline = Value->Activity + Root->Services.IdleTimeout;
                if (Value->SendDeadline && *Value->SendDeadline <= IdleDeadline &&
                    Now >= *Value->SendDeadline)
                {
                    Value->SendTimedOut = true;
                    Root->RecordFailure({Prism::Fault::Code::Timeout});
                }
                else if (Now < IdleDeadline)
                    continue;
                Value->Cancel();
                break;
            }
        }
    }

    auto RunWorker(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        co_await Net::co_spawn(Root->Executor, Work(Root, Value),
            Net::bind_cancellation_slot(Value->Cancellation.slot(), Net::use_awaitable));
    }

    auto RunAssociation(std::shared_ptr<State> Root, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        Prism::Lifecycle::TaskRequest Request{.Context = Prism::Lifecycle::FromParent(Value->Identity),
            .StartOnSubmit = true};
        const auto Weak = std::weak_ptr<Association>(Value);
        Request.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Cancel();
        };
        if (!Value->Tasks->SpawnTracked(Request, RunWorker(Root, Value)) ||
            !Value->Tasks->SpawnTracked(Request, Receive(Root, Value)) ||
            !Value->Tasks->SpawnTracked(std::move(Request), Idle(Root, Value)))
            Value->Cancel();
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Drained = co_await Value->Tasks->Drain();
        if (!Drained)
            Root->RecordFailure(Drained.error());
        Value->Cancel();
        if (!AssociationPhysicallyRetired(Value))
        {
            Root->RecordFailure({Prism::Fault::Code::Blocked});
            co_return;
        }
        FinishAssociation(Root, Value);
        const auto Found = Root->Associations.find(Value->Id);
        if (Found != Root->Associations.end() && Found->second == Value)
            Root->Associations.erase(Found);
        UnlinkRetiringAssociation(Root, Value);
    }

    auto RejectAssociation(std::shared_ptr<State> Root, std::uint16_t Id)
        -> Net::awaitable<void>
    {
        const auto Result = co_await Root->Output->Send({EncodeEnd(Id)});
        if (Result.Failure.Failed())
            Root->RecordFailure(Result.Failure);
    }

    auto StartAssociation(std::shared_ptr<State> Root, Frame Packet)
        -> bool
    {
        auto Identity = Root->Metadata.TaskIdentity;
        Identity.StreamId = Prism::StreamId{Packet.SessionId};
        Prism::Account::StreamLease Lease;
        Prism::Lifecycle::TaskRequest Request{.Context = Prism::Lifecycle::FromParent(Identity),
            .StartOnSubmit = true};
        if (Root->Admission)
        {
            auto Acquired = Root->Admission.Acquire();
            if (!Acquired)
                return bool(Root->Children->SpawnTracked(std::move(Request),
                    RejectAssociation(Root, Packet.SessionId)));
            Lease = std::move(*Acquired);
        }
        auto Value = std::make_shared<Association>(Root->Executor,
            Root->Children->CreateChild(MakeRunFailureHandler(Root->Failure)), Root->Failure);
        Value->Id = Packet.SessionId;
        Value->Lease = std::move(Lease);
        const auto Weak = std::weak_ptr<Association>(Value);
        Request.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Cancel();
        };
        const auto Task = Root->Children->SpawnTracked(std::move(Request), RunAssociation(Root, Value));
        if (!Task)
        {
            Value->Cancel();
            return false;
        }
        Value->Identity = Task->Identity();
        const auto PayloadBytes = Packet.Payload.size();
        Value->IncomingBytes += PayloadBytes;
        if (!Value->Incoming.try_send(boost::system::error_code{}, std::move(Packet)))
            Value->IncomingBytes -= PayloadBytes;
        Root->Associations.emplace(Value->Id, std::move(Value));
        return true;
    }
} // namespace Prism::Vless::Xudp
