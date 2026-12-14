/** @file Association.cpp @brief Hysteria2 单个 SessionId 的持久 UDP pump。 */
#include <Prism/Protocols/Proxy/Hysteria2/Pump/State.hpp>

#include <boost/container/small_vector.hpp>

#include <charconv>
#include <optional>

namespace Prism::Hysteria2
{
    /**
     * @brief 选择 IPv4 或 IPv6 回复使用的 wire 槽位。
     * @param Family 回复的地址族。
     * @return IPv6 返回 1，其余地址族返回 0。
     */
    [[nodiscard]] static auto ReplyWireIndex(const Prism::Contract::DatagramAddressFamily Family) noexcept
        -> unsigned
    {
        if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
        {
            return 1U;
        }
        return 0U;
    }

    /**
     * @brief 选择回复地址的构建类别。
     * @param IsV4 回复地址是否为 IPv4。
     * @return IPv4 地址返回 Ipv4，否则返回 Ipv6。
     */
    [[nodiscard]] static auto ReplyAddressType(const bool IsV4) noexcept
        -> AddressType
    {
        if (IsV4)
        {
            return AddressType::Ipv4;
        }
        return AddressType::Ipv6;
    }

    /**
     * @brief 计算回复载荷所需的分片数。
     * @param Payload 调用期间借用的回复载荷。
     * @param Maximum 已验证有值且大于零的单片容量。
     * @return 所需分片数；空载荷返回 1。
     */
    [[nodiscard]] static auto ReplyFragmentCount(const std::span<const std::uint8_t> Payload,
        const std::optional<std::size_t>& Maximum) noexcept -> decltype(std::size_t{} + 1U)
    {
        if (Payload.empty())
        {
            return 1U;
        }
        return (Payload.size() + *Maximum - 1U) / *Maximum;
    }

    /**
     * @brief 保留包发送错误，或把短写映射为 I/O 错误。
     * @param SendError 发送返回的原生错误，可为空。
     * @return 非空时返回原生错误对应的失败，否则返回 I/O 失败。
     */
    [[nodiscard]] static auto DatagramSendFailure(const std::error_code& SendError)
        -> Prism::Fault::Failure
    {
        if (SendError)
        {
            return Prism::Fault::FromNative(SendError);
        }
        return Prism::Fault::FromNative(std::error_code(make_error_code(Error::IoError)));
    }

    [[nodiscard]] static auto FormatEndpointText(const Address& Input,
        boost::container::small_vector<char, 80>& Output)
        -> bool
    {
        Output.clear();
        if (Input.Type == AddressType::Ipv6)
        {
            Output.push_back('[');
        }
        Output.insert(Output.end(), Input.Host.begin(), Input.Host.end());
        if (Input.Type == AddressType::Ipv6)
        {
            Output.push_back(']');
        }
        Output.push_back(':');
        std::array<char, 5> Port{};
        const auto End = std::to_chars(Port.data(), Port.data() + Port.size(), Input.Port).ptr;
        Output.insert(Output.end(), Port.data(), End);
        return Output.size() <= 2048U;
    }

    [[nodiscard]] auto DatagramSession::PumpState::NetworkTarget(const Address& Input)
        -> std::expected<Prism::Network::Target, Prism::Fault::Failure>
    {
        auto Encoding = Prism::Network::HostEncoding::Domain;
        switch (Input.Type)
        {
        case AddressType::Ipv4:
            Encoding = Prism::Network::HostEncoding::Ipv4Text;
            break;
        case AddressType::Ipv6:
            Encoding = Prism::Network::HostEncoding::Ipv6Text;
            break;
        case AddressType::Domain:
            break;
        default:
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Host = Prism::Network::DecodeHost(Encoding, Input.Host);
        if (!Host)
            return std::unexpected(Host.error());
        return Prism::Network::Target{std::move(*Host), Input.Port, Prism::Network::RouteKind::Forward};
    }

    [[nodiscard]] auto DatagramSession::PumpState::ExceptionFailure(std::exception_ptr Error) noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            if (Error)
                std::rethrow_exception(Error);
        }
        catch (const Net::multiple_exceptions& Multiple)
        {
            try
            {
                return ExceptionFailure(Multiple.first_exception());
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError};
            }
        }
        catch (...)
        {
        }
        return Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Error));
    }

    /** @brief 保留首个真实失败，成功值不覆盖既有原因。 */
    auto DatagramSession::PumpState::PreserveFirst(Prism::Fault::Failure& First,
        Prism::Fault::Failure Value) noexcept
        -> void
    {
        if (First.Succeeded())
            First = Value;
    }

    /** @brief 区分关闭期间预期的取消与其他真实失败。 */
    [[nodiscard]] auto DatagramSession::PumpState::IsUnexpectedFailure(
        const Prism::Fault::Failure& Failure) noexcept
        -> bool
    {
        return Failure.Failed() && Failure.Code != Prism::Fault::Code::Canceled;
    }

    auto DatagramSession::PumpState::IsRetryableDrainFailure(const Prism::Fault::Failure& Failure) noexcept
        -> bool
    {
        return Failure.Code == Prism::Fault::Code::WouldBlock || Failure.Code == Prism::Fault::Code::Blocked;
    }

    /** @brief 主动关闭时仍保留非取消错误。 */
    [[nodiscard]] auto DatagramSession::PumpState::ShouldReportFailure(const Prism::Fault::Failure& Failure,
        bool Closing) noexcept
        -> bool
    {
        return !Closing || IsUnexpectedFailure(Failure);
    }

    /** @brief 工厂必须同时返回成功值和实际 association owner。 */
    [[nodiscard]] auto DatagramSession::PumpState::HasAssociation(
        const std::expected<std::unique_ptr<Prism::Contract::DatagramAssoc>, Prism::Fault::Failure>&
            Value) noexcept
        -> bool
    {
        return Value && *Value;
    }

    /** @brief 检查 timer 或 channel 的非取消错误。 */
    [[nodiscard]] auto DatagramSession::PumpState::IsUnexpectedSignalError(
        const boost::system::error_code& Error) noexcept
        -> bool
    {
        return Error && Error != Net::error::operation_aborted;
    }

    /** @brief 判断失败码和协程取消状态是否都表示调用方取消。 */
    [[nodiscard]] auto DatagramSession::PumpState::IsCallerCancellation(const Prism::Fault::Failure& Failure,
        const Net::cancellation_state& Cancellation) noexcept
        -> bool
    {
        return Failure.Code == Prism::Fault::Code::Canceled &&
            Cancellation.cancelled() != Net::cancellation_type::none;
    }

    /** @brief 检查包是否属于可继续接收的坏帧。 */
    [[nodiscard]] auto DatagramSession::PumpState::IsMalformedDatagram(const Error Status) noexcept
        -> bool
    {
        return Status == Error::BadMessage || Status == Error::NeedMore;
    }

    /** @brief 保留接收的真实终态，普通 EOF 和主动取消不作为失败。 */
    [[nodiscard]] auto DatagramSession::PumpState::InputTerminalFailure(
        const std::optional<Prism::Fault::Failure>& Terminal, const Error Status) noexcept
        -> Prism::Fault::Failure
    {
        if (Terminal)
        {
            if (Terminal->Code == Prism::Fault::Code::Eof)
                return {};
            if (Terminal->Code == Prism::Fault::Code::Canceled)
                return {};
            return *Terminal;
        }
        if (Status == Error::UnexpectedEof)
            return {};
        if (Status == Error::Canceled)
            return {};
        return Prism::Fault::FromNative(make_error_code(Status));
    }

    auto DatagramSession::PumpState::Resolve(std::shared_ptr<PumpState> State,
        std::shared_ptr<PumpAssoc> Value, Address Target)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        if (Value->HasCachedTarget(Target))
            co_return Value->CachedEndpoint;
        auto Network = NetworkTarget(Target);
        if (!Network)
            co_return std::unexpected(Network.error());
        Net::steady_timer Timer(State->Owner->Options_.Executor);
        Timer.expires_after(ResolveTimeout);
        using Net::experimental::awaitable_operators::operator||;
        auto Result = co_await (State->Owner->Options_.Services.Associations->Resolve(std::move(*Network)) ||
            Timer.async_wait(Net::use_awaitable));
        if (Result.index() == 1U)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
        auto Resolved = std::move(std::get<0>(Result));
        if (Resolved)
        {
            if (Target.Type != AddressType::Domain)
            {
                Value->CachedTarget = std::move(Target);
                Value->CachedEndpoint = *Resolved;
            }
        }
        co_return Resolved;
    }

    auto DatagramSession::PumpState::SendPackets(std::shared_ptr<PumpState> State,
        std::shared_ptr<PumpAssoc> Value)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            boost::system::error_code InputError;
            auto PacketValue =
                co_await Value->Inputs.async_receive(Net::redirect_error(Net::use_awaitable, InputError));
            if (InputError)
            {
                if (Value->Closing.load(std::memory_order_acquire) ||
                    Value->InputFinished.load(std::memory_order_acquire))
                    co_return;
                State->QueueAssociationFailure({AssociationFailureAction::Fail,
                    Prism::Fault::FromNative(static_cast<std::error_code>(InputError))});
                co_return;
            }
            PendingSend Pending{*State->Owner};
            auto Target = std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>{Value->CachedEndpoint};
            if (!Value->HasCachedTarget(PacketValue.Target))
                Target = co_await Resolve(State, Value, std::move(PacketValue.Target));
            if (Value->Closing.load(std::memory_order_acquire))
            {
                if (!Target)
                {
                    if (IsUnexpectedFailure(Target.error()))
                        State->QueueAssociationFailure({AssociationFailureAction::Publish, Target.error()});
                }
                co_return;
            }
            if (!Target)
            {
                State->QueueAssociationFailure({AssociationFailureAction::Record, Target.error()});
                continue;
            }
            std::optional<Prism::Contract::PayPermit> UpPermit;
            if (Prism::Contract::RequiresPermit(State->Owner->Budget_))
            {
                auto Grant = co_await Prism::Contract::ReservePacket(State->Owner->Budget_,
                    Prism::Contract::PayloadDirection::Upload, PacketValue.Payload.size());
                if (!Grant)
                {
                    State->QueueAssociationFailure({AssociationFailureAction::Record, Grant.error()});
                    continue;
                }
                if (Value->Closing.load(std::memory_order_acquire))
                {
                    co_return;
                }
                UpPermit.emplace(std::move(*Grant));
            }
            const auto Sent = co_await Value->Socket->Send(*Target, PacketValue.Payload);
            if (Sent.Bytes > PacketValue.Payload.size())
            {
                State->QueueAssociationFailure(
                    {AssociationFailureAction::Fail, {Prism::Fault::Code::InvalidArgument}});
                co_return;
            }
            if (UpPermit)
            {
                UpPermit->Finish(Sent.Bytes);
            }
            State->Owner->RecordAsyncUploaded(Sent.Bytes);
            Pending.Delivered = Sent.Failure.Succeeded() && Sent.Bytes == PacketValue.Payload.size();
            if (Value->Closing.load(std::memory_order_acquire))
            {
                if (IsUnexpectedFailure(Sent.Failure))
                    State->QueueAssociationFailure({AssociationFailureAction::Publish, Sent.Failure});
                co_return;
            }
            if (Sent.Failure.Failed())
            {
                State->QueueAssociationFailure({AssociationFailureAction::Record, Sent.Failure});
                continue;
            }
            if (!Pending.Delivered)
            {
                State->QueueAssociationFailure(
                    {AssociationFailureAction::Record, {Prism::Fault::Code::IoError}});
                continue;
            }
            Value->LastActivity = std::chrono::steady_clock::now();
            const bool IsV6 = Target->address().is_v6();
            auto* Started = &Value->V4Started;
            auto* Ready = &Value->V4Ready;
            if (IsV6)
            {
                Started = &Value->V6Started;
                Ready = &Value->V6Ready;
            }
            if (!*Started)
            {
                *Started = true;
                const auto WakeFailure = Prism::Protocols::DatagramFailure::NotifySignal(*Ready);
                if (WakeFailure.Failed())
                {
                    State->QueueAssociationFailure({AssociationFailureAction::Fail, WakeFailure});
                    co_return;
                }
            }
        }
    }

    namespace
    {
        /** @brief 为同一对端重用回复地址的编码和分片载荷上限。 */
        struct ReplyDestination final
        {
            std::optional<Net::ip::udp::endpoint> Endpoint;
            boost::container::small_vector<char, 80> Text;
            std::optional<std::size_t> Maximum;

            /** @brief 解析并缓存本次回复目标，格式化失败时不交付载荷。 */
            [[nodiscard]] auto Prepare(const Net::ip::udp::endpoint& Source)
                -> bool
            {
                if (Endpoint == Source)
                {
                    return true;
                }
                const auto Type = ReplyAddressType(Source.address().is_v4());
                const Address ReplyAddress{Type, Source.address().to_string(), Source.port()};
                Text.clear();
                if (!FormatEndpointText(ReplyAddress, Text))
                {
                    return false;
                }
                Maximum = Detail::MaxReferenceUdpFragmentPayload(Text.size());
                if (!Maximum)
                {
                    return false;
                }
                Endpoint = Source;
                return true;
            }
        };
        [[nodiscard]] auto IsRecoverableDatagramSend(const Prism::Fault::Failure& Failure) noexcept
            -> bool
        {
            return Failure.Code == Prism::Fault::Code::ResourceUnavailable ||
                Failure.Code == Prism::Fault::Code::WouldBlock ||
                Failure.Code == Prism::Fault::Code::OversizedMsg ||
                Failure.Code == Prism::Fault::Code::Timeout ||
                Failure.Code == Prism::Fault::Code::IoError;
        }
    } // namespace

    auto DatagramSession::PumpState::ReceiveReplies(std::shared_ptr<PumpState> State,
        std::shared_ptr<PumpAssoc> Value, Prism::Contract::DatagramAddressFamily Family)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        auto* Ready = &Value->V4Ready;
        if (Family == Prism::Contract::DatagramAddressFamily::Ipv6)
            Ready = &Value->V6Ready;
        boost::system::error_code Error;
        co_await Ready->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error || Value->Closing.load(std::memory_order_acquire))
            co_return;
        const auto Provider = State->Adapter->Provider();
        if (!Provider)
        {
            State->QueueAssociationFailure({AssociationFailureAction::Fail, {Prism::Fault::Code::IoError}});
            co_return;
        }
        const auto FailAndStop = [&](const Prism::Fault::Failure& Failure)
        {
            State->QueueAssociationFailure({AssociationFailureAction::Fail, Failure});
            (void)Value->Stop(State);
        };
        std::vector<std::uint8_t> Buffer(Prism::Contract::DatagramAssoc::ReceiveBufferBytes);
        ReplyDestination Destination;
        auto& Wire = Value->TxWire[ReplyWireIndex(Family)];
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            const auto Received = co_await Value->Socket->Receive(Family, Buffer);
            if (Value->Closing.load(std::memory_order_acquire))
            {
                if (IsUnexpectedFailure(Received.Failure))
                    State->QueueAssociationFailure({AssociationFailureAction::Publish, Received.Failure});
                co_return;
            }
            if (Received.Failure.Failed())
            {
                State->Owner->RecordAsyncDrop();
                if (Received.Failure.Code == Prism::Fault::Code::OversizedMsg)
                    continue;
                State->QueueAssociationFailure({AssociationFailureAction::Record, Received.Failure});
                (void)Value->Stop(State);
                co_return;
            }
            if (Received.Bytes > Buffer.size() || !Destination.Prepare(Received.Source))
            {
                FailAndStop({Prism::Fault::Code::InvalidArgument});
                co_return;
            }
            Value->LastActivity = std::chrono::steady_clock::now();
            const std::string_view DestinationView{Destination.Text.data(), Destination.Text.size()};
            const auto Maximum = Destination.Maximum;
            const auto Payload = std::span<const std::uint8_t>(Buffer.data(), Received.Bytes);
            const auto FragmentCount = ReplyFragmentCount(Payload, Maximum);
            if (FragmentCount == 0U || FragmentCount > 255U)
            {
                FailAndStop({Prism::Fault::Code::InvalidArgument});
                co_return;
            }
            std::optional<Prism::Contract::PayPermit> DownPermit;
            if (Prism::Contract::RequiresPermit(State->Owner->Budget_))
            {
                auto Grant = co_await Prism::Contract::ReservePacket(State->Owner->Budget_,
                    Prism::Contract::PayloadDirection::Download, Received.Bytes);
                if (!Grant)
                {
                    State->Owner->RecordAsyncDrop();
                    State->QueueAssociationFailure({AssociationFailureAction::Record, Grant.error()});
                    continue;
                }
                if (Value->Closing.load(std::memory_order_acquire))
                    co_return;
                DownPermit.emplace(std::move(*Grant));
            }
            const auto PacketId = Value->NextPacketId++;
            bool AllSent = true;
            for (std::size_t Index = 0; Index < FragmentCount; ++Index)
            {
                const auto Offset = Index * *Maximum;
                const auto Count = (std::min)(*Maximum, Payload.size() - Offset);
                const Detail::ReferenceUdpBuildInput Input{Value->SessionId, PacketId,
                    static_cast<std::uint8_t>(Index), static_cast<std::uint8_t>(FragmentCount),
                    DestinationView, Payload.subspan(Offset, Count)};
                if (!Detail::BuildReferenceUdpFragment(Input, Wire))
                {
                    FailAndStop({Prism::Fault::Code::InvalidArgument});
                    co_return;
                }
                std::error_code SendError;
                const auto Sent =
                    co_await Provider->Send(AsBytes(std::span<const std::uint8_t>(Wire)), SendError);
                if (SendError || Sent != Wire.size())
                {
                    State->Owner->RecordAsyncDrop();
                    const auto SendFailure = DatagramSendFailure(SendError);
                    if (IsRecoverableDatagramSend(SendFailure) && !Value->Closing.load(std::memory_order_acquire))
                    {
                        AllSent = false;
                        break;
                    }
                    State->QueueAssociationFailure({AssociationFailureAction::Publish, SendFailure});
                    (void)Value->Stop(State);
                    co_return;
                }
            }
            if (!AllSent)
            {
                continue;
            }
            if (DownPermit)
                DownPermit->Finish(Received.Bytes);
            State->Owner->RecordAsyncDownloaded(Received.Bytes);
        }
    }

    auto DatagramSession::PumpState::WatchIdle(std::shared_ptr<PumpState> State,
        std::shared_ptr<PumpAssoc> Value)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        while (!Value->Closing.load(std::memory_order_acquire))
        {
            const auto IdleTimeout = State->Owner->Options_.IdleTimeout;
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
            if (IsUnexpectedSignalError(Error))
            {
                State->QueueAssociationFailure({AssociationFailureAction::Fail,
                    Prism::Fault::FromNative(static_cast<std::error_code>(Error))});
                co_return;
            }
            auto CurrentDeadline = Value->LastActivity + IdleTimeout;
            const auto CurrentInputTicks = Value->InputDeadlineTicks.load(std::memory_order_acquire);
            if (CurrentInputTicks != 0)
            {
                const auto InputDeadline =
                    std::chrono::steady_clock::time_point{std::chrono::nanoseconds(CurrentInputTicks)};
                CurrentDeadline = (std::min)(CurrentDeadline, InputDeadline);
            }
            if (std::chrono::steady_clock::now() < CurrentDeadline)
                continue;
            const auto Closed = Value->Stop(State);
            if (!Closed)
            {
                Value->AwaitFailureHandling = true;
                State->QueueAssociationFailure({AssociationFailureAction::Fail, Closed.error(), Value});
            }
            co_return;
        }
    }

    auto DatagramSession::PumpState::GuardAssociationTask(std::shared_ptr<PumpState> State,
        std::shared_ptr<PumpAssoc> Value, Net::awaitable<void> Task)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        std::exception_ptr Error;
        try
        {
            co_await std::move(Task);
        }
        catch (...)
        {
            Error = std::current_exception();
        }
        if (!Error)
            co_return;
        const auto Failure = ExceptionFailure(std::move(Error));
        if (!Value->Closing.load(std::memory_order_acquire))
            State->QueueAssociationFailure({AssociationFailureAction::Fail, Failure});
        else if (IsUnexpectedFailure(Failure))
            State->QueueAssociationFailure({AssociationFailureAction::Publish, Failure});
    }

    auto DatagramSession::PumpState::RunAssociation(std::shared_ptr<PumpState> State,
        std::shared_ptr<PumpAssoc> Value)
        -> Net::awaitable<void>
    {
        auto Expected = PumpAssoc::StartPhase::Pending;
        if (!Value->Phase.compare_exchange_strong(Expected, PumpAssoc::StartPhase::Running,
                std::memory_order_acq_rel))
            co_return;
        std::exception_ptr Error;
        try
        {
            if (!Value->Closing.load(std::memory_order_acquire))
            {
                auto Opened = State->Owner->Options_.Services.Associations->Open(Value->Executor,
                    {.MaxPayloadBytes = Detail::MaxUdpPayloadSize,
                        .MaxPeers = 256,
                        .Sources = Prism::Contract::DatagramSourcePolicy::Contacted});
                if (HasAssociation(Opened))
                    Value->Socket = std::move(*Opened);
                else if (Opened)
                {
                    Value->OpenFailure.Record({Prism::Fault::Code::ResourceUnavailable});
                }
                else
                {
                    Value->OpenFailure.Record(Opened.error());
                }
            }
            if (Value->Socket)
            {
                using Net::experimental::awaitable_operators::operator&&;
                co_await (GuardAssociationTask(State, Value, SendPackets(State, Value)) &&
                    GuardAssociationTask(State, Value,
                        ReceiveReplies(State, Value, Prism::Contract::DatagramAddressFamily::Ipv4)) &&
                    GuardAssociationTask(State, Value,
                        ReceiveReplies(State, Value, Prism::Contract::DatagramAddressFamily::Ipv6)) &&
                    GuardAssociationTask(State, Value, WatchIdle(State, Value)));
            }
        }
        catch (...)
        {
            Error = std::current_exception();
            if (!Value->Socket)
            {
                Value->OpenFailure.Record(ExceptionFailure(Error));
                Value->OpenThrew = true;
            }
        }
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Value->AwaitFailureHandling)
        {
            boost::system::error_code WaitError;
            co_await Value->FailureHandled.async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
            Value->AwaitFailureHandling = false;
            if (IsUnexpectedSignalError(WaitError))
                State->QueueAssociationFailure({AssociationFailureAction::Fail,
                    Prism::Fault::FromNative(static_cast<std::error_code>(WaitError)), Value});
        }
        if (Error)
        {
            const auto Failure = ExceptionFailure(Error);
            if (!Value->Closing.load(std::memory_order_acquire))
                State->QueueAssociationFailure({AssociationFailureAction::Fail, Failure});
            else if (Failure.Code != Prism::Fault::Code::Canceled)
                State->QueueAssociationFailure({AssociationFailureAction::Publish, Failure});
        }
        const auto Closed = Value->Stop(State);
        if (!Closed)
        {
            State->QueueAssociationFailure({AssociationFailureAction::Fail, Closed.error()});
        }
        const auto Drained = co_await Value->DrainOnExecutor();
        if (!Drained)
        {
            if (!IsRetryableDrainFailure(Drained.error()))
                State->QueueAssociationFailure({AssociationFailureAction::Fail, Drained.error()});
            co_return;
        }
    }

} // namespace Prism::Hysteria2
