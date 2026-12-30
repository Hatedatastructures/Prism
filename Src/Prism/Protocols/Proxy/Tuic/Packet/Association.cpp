/**
 * @file Association.cpp
 * @brief TUIC UDP association 收发任务与排空实现。
 */
#include <Prism/Protocols/Proxy/Tuic/Detail/PacketState.hpp>
#include <optional>

namespace Prism::Tuic
{
    auto DatagramSession::State::ReceivePackets(std::shared_ptr<State> Self)
        -> Net::awaitable<void>
    {
        try
        {
            while (!Self->Closing)
            {
                ReceivedDatagram Packet;
                const auto Result = co_await Self->Datagram->AsyncReceiveFrom(Packet);
                if (Result.Failed())
                {
                    const auto Malformed =
                        Result.Native == static_cast<std::error_code>(make_error_code(Error::BadMessage)) ||
                        Result.Native == static_cast<std::error_code>(make_error_code(Error::BadLength)) ||
                        Result.Native == static_cast<std::error_code>(make_error_code(Error::BadMagic)) ||
                        Result.Native == static_cast<std::error_code>(make_error_code(Error::NeedMore));
                    if (!Self->Closing && Malformed)
                    {
                        ++Self->Report.DroppedDatagrams;
                        Self->RecordFailure(Result);
                        continue;
                    }
                    if (!Self->Closing && !Detail::IsNormalReceiveTerminal(Result))
                        Self->RecordFailure(Result);
                    break;
                }
                ++Self->Report.DatagramCount;
                if (!Self->Closing)
                {
                    try
                    {
                        Self->Submit(std::move(Packet));
                    }
                    catch (...)
                    {
                        ++Self->Report.DroppedDatagrams;
                        throw;
                    }
                }
                else
                    ++Self->Report.DroppedDatagrams;
            }
        }
        catch (...)
        {
            if (!Self->Closing)
                Self->FatalFailure(
                    Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
        }
        Self->FinishInput();
    }

    auto DatagramSession::State::Resolve(std::shared_ptr<State> Self, std::shared_ptr<Association> Value,
        Address Target)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        auto Network = Detail::NetworkTarget(Target);
        if (!Network)
            co_return std::unexpected(Network.error());
        Net::steady_timer Timer(Self->Config.Executor);
        Timer.expires_after(ResolveTimeout);
        using Net::experimental::awaitable_operators::operator||;
        auto Result = co_await (
            Self->Config.Associations->Resolve(std::move(*Network)) || Timer.async_wait(Net::use_awaitable));
        if (Result.index() == 1U)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
        auto Resolved = std::move(std::get<0>(Result));
        if (Resolved)
        {
            Value->CachedTarget = std::move(Target);
            Value->CachedEndpoint = *Resolved;
            Value->CacheExpiry = std::chrono::steady_clock::now() + CacheLifetime;
        }
        co_return Resolved;
    }

    auto DatagramSession::State::SendPackets(std::shared_ptr<State> Self, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            if (Self->InputFinished.load(std::memory_order_acquire))
                co_return;
            boost::system::error_code ReceiveError;
            auto Packet =
                co_await Value->Inputs.async_receive(Net::redirect_error(Net::use_awaitable, ReceiveError));
            if (ReceiveError)
            {
                if (Self->InputFinished.load(std::memory_order_acquire) ||
                    Value->Closing.load(std::memory_order_acquire))
                    co_return;
                Self->QueueAssociationFailure(
                    Prism::Fault::FromNative(static_cast<std::error_code>(ReceiveError)), true);
                co_return;
            }
            std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure> Target;
            try
            {
                if (Value->HasCachedTarget(Packet.Target))
                    Target = Value->CachedEndpoint;
                else
                    Target = co_await Resolve(Self, Value, std::move(Packet.Target));
            }
            catch (...)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                throw;
            }
            if (Value->Closing.load(std::memory_order_acquire))
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                co_return;
            }
            if (!Target)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                Self->QueueAssociationFailure(Target.error(), false);
                continue;
            }
            std::optional<Prism::Contract::PayPermit> UpPermit;
            if (Prism::Contract::RequiresPermit(Self->Config.Budget))
            {
                auto Grant = co_await Prism::Contract::ReservePacket(Self->Config.Budget,
                    Prism::Contract::PayloadDirection::Upload, Packet.Payload.size());
                if (!Grant)
                {
                    Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                    Self->QueueAssociationFailure(Grant.error(), false);
                    continue;
                }
                if (Value->Closing.load(std::memory_order_acquire))
                {
                    co_return;
                }
                UpPermit.emplace(std::move(*Grant));
            }
            Prism::Contract::DatagramSendResult Sent;
            try
            {
                Sent = co_await Value->Socket->Send(*Target, Packet.Payload);
            }
            catch (...)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                throw;
            }
            if (Sent.Bytes > Packet.Payload.size())
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                Self->QueueAssociationFailure({Prism::Fault::Code::InvalidArgument}, true);
                co_return;
            }
            if (UpPermit)
            {
                UpPermit->Finish(Sent.Bytes);
            }
            Self->AsyncUploadedBytes.fetch_add(Sent.Bytes, std::memory_order_relaxed);
            Self->RequestReportFlush();
            if (Value->Closing.load(std::memory_order_acquire))
            {
                if (Sent.Failure.Failed() && Sent.Bytes == 0U)
                    Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                co_return;
            }
            if (Sent.Failure.Failed())
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                Self->QueueAssociationFailure(Sent.Failure, false);
                if (Sent.Bytes == 0U)
                    continue;
            }
            Value->LastActivity = std::chrono::steady_clock::now();
            const bool IsV6 = Target->address().is_v6();
            auto& Started = [&]() -> bool&
            {
                if (IsV6)
                {
                    return Value->V6Started;
                }
                return Value->V4Started;
            }();
            auto& Ready = [&]() -> Signal&
            {
                if (IsV6)
                {
                    return Value->V6Ready;
                }
                return Value->V4Ready;
            }();
            if (!Started)
            {
                Started = true;
                (void)Self->Notify(Ready);
            }
        }
    }

    auto DatagramSession::State::ReceiveReplies(std::shared_ptr<State> Self,
        std::shared_ptr<Association> Value, Prism::Contract::DatagramAddressFamily Family)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        auto& Ready = [&]() -> Signal&
        {
            if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
            {
                return Value->V6Ready;
            }
            return Value->V4Ready;
        }();
        boost::system::error_code Error;
        co_await Ready.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error || Value->Closing.load(std::memory_order_acquire))
            co_return;
        std::vector<std::uint8_t> Buffer(Prism::Contract::DatagramAssoc::ReceiveBufferBytes);
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            const auto Received = co_await Value->Socket->Receive(Family, Buffer);
            if (Value->Closing.load(std::memory_order_acquire))
            {
                if (Received.Failure.Succeeded())
                    Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                co_return;
            }
            if (Received.Failure.Failed())
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                Self->QueueAssociationFailure(Received.Failure, false);
                if (Received.Failure.Code == Prism::Fault::Code::OversizedMsg)
                    continue;
                const auto Closed = Self->StopAssociation(Value);
                if (!Closed)
                    Self->QueueAssociationFailure(Closed.error(), true);
                co_return;
            }
            if (Received.Bytes > Buffer.size())
            {
                Self->QueueAssociationFailure({Prism::Fault::Code::InvalidArgument}, true);
                co_return;
            }
            Value->LastActivity = std::chrono::steady_clock::now();
            const auto Type = [&]() -> AddressType
            {
                if (Received.Source.address().is_v4())
                {
                    return AddressType::Ipv4;
                }
                return AddressType::Ipv6;
            }();
            Address ReplyAddress{Type, Received.Source.address().to_string(), Received.Source.port()};
            try
            {
                Self->EnqueueReply(Value,
                    Reply{std::move(ReplyAddress),
                        DatagramPayload(Buffer.begin(), Buffer.begin() + Received.Bytes), {}});
            }
            catch (...)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                throw;
            }
        }
    }

    auto DatagramSession::State::WatchIdle(std::shared_ptr<State> Self, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            auto Deadline = Value->LastActivity + IdleTimeout;
            const auto InputDeadlineTicks = Value->InputDeadlineTicks.load(std::memory_order_acquire);
            if (InputDeadlineTicks != 0)
            {
                const auto InputDeadline =
                    std::chrono::steady_clock::time_point{std::chrono::nanoseconds(InputDeadlineTicks)};
                Deadline = (std::min)(Deadline, InputDeadline);
            }
            Value->Timer.expires_at(Deadline);
            boost::system::error_code Error;
            co_await Value->Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (Value->Closing.load(std::memory_order_acquire))
                co_return;
            if (Error && Error != Net::error::operation_aborted)
            {
                Self->QueueAssociationFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)),
                    true);
                co_return;
            }
            const auto Now = std::chrono::steady_clock::now();
            if (Now < Deadline)
                continue;
            const auto CurrentInputTicks = Value->InputDeadlineTicks.load(std::memory_order_acquire);
            if (CurrentInputTicks == 0 && Now < Value->LastActivity + IdleTimeout)
                continue;
            const auto Closed = Self->StopAssociation(Value);
            if (!Closed)
                Self->QueueAssociationFailure(Closed.error(), true);
            co_return;
        }
    }

    auto DatagramSession::State::RunAssociation(std::shared_ptr<State> Self,
        std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        auto Expected = Association::StartPhase::Pending;
        if (!Value->Phase.compare_exchange_strong(Expected, Association::StartPhase::Running,
                std::memory_order_acq_rel))
            co_return;
        std::exception_ptr Error;
        try
        {
            if (!Value->Closing.load(std::memory_order_acquire))
            {
                auto Opened = Self->Config.Associations->Open(Value->Executor,
                    {.MaxPayloadBytes = Detail::MaxUdpPayloadSize,
                        .MaxPeers = 256,
                        .Sources = Prism::Contract::DatagramSourcePolicy::Any});
                if (Opened && *Opened)
                    Value->Socket = std::move(*Opened);
                else
                    Value->OpenFailure.Record(
                        [&]() -> Prism::Fault::Failure
                        {
                            if (Opened)
                            {
                                return {Prism::Fault::Code::ResourceUnavailable};
                            }
                            return Prism::Fault::Failure{Opened.error()};
                        }());
            }
            if (Value->Socket)
            {
                using Net::experimental::awaitable_operators::operator&&;
                co_await (SendPackets(Self, Value) &&
                    ReceiveReplies(Self, Value, Prism::Contract::DatagramAddressFamily::Ipv4) &&
                    ReceiveReplies(Self, Value, Prism::Contract::DatagramAddressFamily::Ipv6) &&
                    WriteReplies(Self, Value) && WatchIdle(Self, Value));
            }
        }
        catch (...)
        {
            Error = std::current_exception();
            if (!Value->Socket)
            {
                Value->OpenFailure.Record(Prism::Protocols::DatagramFailure::FromException(Error));
                Value->OpenThrew = true;
            }
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Error)
        {
            const auto Failure = Prism::Protocols::DatagramFailure::FromException(Error);
            if (!Value->Closing || Failure.Code != Prism::Fault::Code::Canceled)
                Self->QueueAssociationFailure(Failure, true);
        }
        const auto Closed = Self->StopAssociation(Value);
        if (!Closed)
        {
            Self->QueueAssociationFailure(Closed.error(), true);
        }
        const auto Drained = co_await Value->DrainOnExecutor();
        if (!Drained)
        {
            Self->QueueAssociationFailure(Drained.error(), true);
            co_return;
        }
    }

    auto DatagramSession::State::WaitAssociations(std::shared_ptr<State> Self)
        -> Net::awaitable<void>
    {
        while (!Self->InputFinished.load(std::memory_order_acquire) || Self->Running != 0)
        {
            if (Self->UnknownStarts != 0U)
                break;
            boost::system::error_code Error;
            co_await Self->Changed.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                if (!Self->Closing || !Detail::IsCancellation(Error))
                    Self->FatalFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                break;
            }
        }
    }

    auto DatagramSession::State::WriteReplies(std::shared_ptr<State> Self, std::shared_ptr<Association> Value)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        for (;;)
        {
            boost::system::error_code Error;
            Reply ReplyValue;
            try
            {
                ReplyValue =
                    co_await Value->Replies.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            }
            catch (...)
            {
                const auto Failure =
                    Prism::Protocols::DatagramFailure::FromException(std::current_exception());
                if (!Self->Closing || Failure.Code != Prism::Fault::Code::Canceled)
                    Self->QueueAssociationFailure(Failure, true);
                co_return;
            }
            if (Error)
            {
                if (Value->Closing.load(std::memory_order_acquire) ||
                    Error ==
                        Net::experimental::error::make_error_code(Net::experimental::error::channel_closed))
                {
                    co_return;
                }
                if (!Self->Closing || !Detail::IsCancellation(Error))
                    Self->QueueAssociationFailure(
                        Prism::Fault::FromNative(static_cast<std::error_code>(Error)), true);
                co_return;
            }
            const auto Size = ReplyValue.Payload.size();
            std::optional<Prism::Contract::PayPermit> DownPermit;
            if (Prism::Contract::RequiresPermit(Self->Config.Budget))
            {
                auto Grant = co_await Prism::Contract::ReservePacket(Self->Config.Budget,
                    Prism::Contract::PayloadDirection::Download, Size);
                if (!Grant)
                {
                    Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                    Self->QueueAssociationFailure(Grant.error(), false);
                    continue;
                }
                if (Value->Closing.load(std::memory_order_acquire))
                {
                    co_return;
                }
                DownPermit.emplace(std::move(*Grant));
            }
            ReplyDelivery Result;
            try
            {
                Result = co_await Net::co_spawn(Self->Config.Executor,
                    DeliverReply(Self, PendingReply{Value, std::move(ReplyValue)}), Net::use_awaitable);
            }
            catch (...)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                throw;
            }
            if (Result.Stale)
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (Result.Failure.Failed())
            {
                Self->AsyncDroppedDatagrams.fetch_add(1, std::memory_order_relaxed);
                const bool IsRecoverableDrop =
                    Result.Failure.Code == Prism::Fault::Code::ResourceUnavailable ||
                    Result.Failure.Code == Prism::Fault::Code::WouldBlock ||
                    Result.Failure.Code == Prism::Fault::Code::OversizedMsg ||
                    Result.Failure.Code == Prism::Fault::Code::Timeout ||
                    Result.Failure.Code == Prism::Fault::Code::IoError;
                if (IsRecoverableDrop && !Value->Closing.load(std::memory_order_acquire))
                {
                    Self->RequestReportFlush();
                    continue;
                }
                if (!Value->Closing.load(std::memory_order_acquire) ||
                    Result.Failure.Code != Prism::Fault::Code::Canceled)
                    Self->QueueAssociationFailure(Result.Failure, true);
                co_return;
            }
            if (DownPermit)
            {
                DownPermit->Finish(Size);
            }
            Self->AsyncDownloadedBytes.fetch_add(Size, std::memory_order_relaxed);
            Self->RequestReportFlush();
        }
    }

    auto DatagramSession::State::DeliverReply(std::shared_ptr<State> Self, PendingReply Value)
        -> Net::awaitable<ReplyDelivery>
    {
        boost::system::error_code Error;
        co_await Self->ReplyPermit.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return ReplyDelivery{Prism::Fault::FromNative(static_cast<std::error_code>(Error)), false};

        /** @brief 在回包发送结束时归还许可并记录归还失败。 */
        struct Release final
        {
            State& Owner;

            ~Release()
            {
                try
                {
                    if (!Owner.ReplyPermit.try_send(boost::system::error_code{}))
                        Owner.FatalFailure({Prism::Fault::Code::Blocked});
                }
                catch (...)
                {
                    Owner.FatalFailure(
                        Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
                }
            }
        } Guard{*Self};

        if (Self->Closing || Value.Owner->Closing.load(std::memory_order_acquire) ||
            !Self->IsCurrent(Value.Owner))
            co_return ReplyDelivery{{}, true};
        DatagramSendRequest Request{Value.Owner->Id, std::move(Value.Packet.Source),
            std::move(Value.Packet.Payload)};
        co_return ReplyDelivery{co_await Self->Datagram->AsyncSendTo(std::move(Request)), false};
    }

    auto DatagramSession::State::DrainRemaining(std::shared_ptr<State> Self)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        std::vector<std::shared_ptr<Association>> Pending;
        Pending.reserve(Self->Associations.size());
        for (const auto& [Id, Value] : Self->Associations)
        {
            (void)Id;
            Pending.push_back(Value);
        }
        auto Result = std::expected<void, Prism::Fault::Failure>{};
        for (const auto& Value : Pending)
        {
            if (Value->Running || Value->PendingReplies->load(std::memory_order_acquire) != 0U)
            {
                if (Result)
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                continue;
            }
            if (!Value->Retired.load(std::memory_order_acquire))
            {
                const auto Closed = Self->StopAssociation(Value);
                const auto Drained =
                    co_await Net::co_spawn(Value->Executor, Value->DrainOnExecutor(), Net::use_awaitable);
                Self->AsyncDroppedDatagrams.fetch_add(
                    Value->DiscardedInputs.exchange(0U, std::memory_order_acq_rel),
                    std::memory_order_relaxed);
                if (!Drained)
                {
                    if (!Closed)
                        Prism::Protocols::DatagramFailure::PreservePrimary(Result, Closed.error());
                    Prism::Protocols::DatagramFailure::PreservePrimary(Result, Drained.error());
                    continue;
                }
                if (!Closed && !Prism::Protocols::DatagramFailure::IsRetryableLifecycle(Closed.error()))
                    Prism::Protocols::DatagramFailure::PreservePrimary(Result, Closed.error());
            }
            const auto Found = Self->Associations.find(Value->Id);
            if (Found != Self->Associations.end() && Found->second == Value)
                Self->Associations.erase(Found);
        }
        co_return Result;
    }
} // namespace Prism::Tuic
