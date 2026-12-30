/**
 * @file State.cpp
 * @brief H2Mux 连接分发、排空与关闭实现。
 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/IoAdapter.hpp>
#include <Prism/Protocols/Multiplex/H2Mux/State.hpp>
#include <Prism/Protocols/Multiplex/H2Mux/Stream.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Mux::H2Mux
{
    namespace
    {
        constexpr std::size_t CoalescingStreams = 2U;
        constexpr std::size_t CoalescingMaximumPendingBytes = 32U * 1024U;
        constexpr std::uint8_t CoalescingMaximumMisses = 4U;
        constexpr std::uint16_t CoalescingReprobeWrites = 256U;

        /** @brief root 接管应用准入时，对超额 CONNECT 返回可观察的单字节拒绝体。 */
        auto RejectConnect(const std::shared_ptr<Prism::Http2::Session>& Session, const std::int32_t StreamId,
            Prism::Fault::FailState& Failure)
            -> void
        {
            if (!Session)
            {
                (void)Failure.TrySet(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                return;
            }
            const auto Headers =
                Session->SubmitHeaders(StreamId, Prism::Http2::HeaderList{{":status", "200"}}, false);
            if (!Headers)
            {
                (void)Failure.TrySet(Headers.error());
                return;
            }
            const std::array<std::byte, 1> Status{std::byte{0x01}};
            const auto Submitted = Session->SubmitData(StreamId, Status, true);
            if (Submitted != Prism::Http2::SubmitDataStatus::Accepted)
            {
                if (Submitted == Prism::Http2::SubmitDataStatus::Closed)
                {
                    (void)Failure.TrySet(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
                }
                else
                {
                    (void)Failure.TrySet(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                }
            }
        }

        /** @brief 将当前异常转换为可传播的 typed failure。 */
        [[nodiscard]] auto CurrentH2MuxException() noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                throw;
            }
            catch (const boost::system::system_error& Exception)
            {
                return Prism::Fault::FromNative(static_cast<std::error_code>(Exception.code()));
            }
            catch (const std::system_error& Exception)
            {
                return Prism::Fault::FromNative(Exception.code());
            }
            catch (const std::bad_alloc&)
            {
                return {Prism::Fault::Code::ResourceUnavailable,
                    std::make_error_code(std::errc::not_enough_memory)};
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError};
            }
        }

    } // namespace

    H2State::H2State(Prism::SharedIoTransport RawValue, const std::size_t MaxStreamsValue,
        const bool DeferAcceptValue)
        : Strand(Prism::Executor::MakeNewStrand(RawValue->Executor())), Raw(std::move(RawValue)),
          MaxStreams(MaxStreamsValue), DeferAccept(DeferAcceptValue), Notify(Strand, 1),
          RetirementNotify(Strand, 1), ReceiveFlushNotify(Strand, 1), StreamDrainNotify(Strand, 1),
          RunCompletionNotify(Strand, 1), DrainGate(std::make_shared<DrainChannel>(Strand, 1)),
          FlushGate(std::make_shared<FlushChannel>(Strand, 1)),
          Tasks(std::make_shared<Prism::Lifecycle::TaskRegistry>(Strand))
    {
        Plane = std::make_shared<Prism::Transport::IoAdapter>(Raw);
        (void)DrainGate->try_send(boost::system::error_code{});
        (void)FlushGate->try_send(boost::system::error_code{});
    }

    auto H2State::NotifyStreamDrain()
        -> void
    {
        StreamDrainPending.store(true, std::memory_order_release);
        (void)StreamDrainNotify.try_send(boost::system::error_code{});
    }

    auto H2State::NotifyAccept() noexcept
        -> void
    {
        NotifyPending.store(true, std::memory_order_release);
        (void)Notify.try_send(boost::system::error_code{});
    }

    auto H2State::RecordConnectionTerminal(const H2State::Failure Value) noexcept
        -> void
    {
        if (Value.Failed())
            (void)ConnectionTerminal.TrySet(Value);
    }

    auto H2State::ConnectionCloseFailure() const noexcept
        -> H2State::Failure
    {
        const auto Value = ConnectionTerminal.Load();
        if (Value.Failed())
            return Value;
        return {Prism::Fault::Code::Eof};
    }

    [[nodiscard]] auto ValidateConnectPseudoHeaders(const Prism::Http2::HeaderList& RequestHeaders,
        bool& IsConnect)
        -> bool
    {
        const Prism::Http2::Header* Method = nullptr;
        const Prism::Http2::Header* Scheme = nullptr;
        const Prism::Http2::Header* Authority = nullptr;
        const Prism::Http2::Header* Path = nullptr;
        bool RegularHeaderSeen = false;
        for (const auto& Header : RequestHeaders)
        {
            if (Header.Name.empty() || Header.Name.front() != ':')
            {
                RegularHeaderSeen = true;
                continue;
            }
            if (RegularHeaderSeen)
                return true;
            const Prism::Http2::Header** Field = nullptr;
            if (Header.Name == ":method")
                Field = &Method;
            else if (Header.Name == ":scheme")
                Field = &Scheme;
            else if (Header.Name == ":authority")
                Field = &Authority;
            else if (Header.Name == ":path")
                Field = &Path;
            if (!Field || *Field)
                return true;
            *Field = &Header;
        }
        IsConnect = Method && Method->Value == "CONNECT";
        if (!Method || Method->Value.empty())
            return true;
        if (IsConnect)
            return !Authority || Authority->Value.empty() || Scheme || Path;
        return !Scheme || Scheme->Value.empty() || !Path ||
            ((Scheme->Value == "http" || Scheme->Value == "https") && Path->Value.empty());
    }

    auto H2State::OnHeaders(const std::int32_t StreamId, const Prism::Http2::HeaderList& RequestHeaders,
        const bool EndStream)
        -> void
    {
        if (Closed || Streams.contains(StreamId))
            return;
        bool IsConnect = false;
        if (ValidateConnectPseudoHeaders(RequestHeaders, IsConnect))
        {
            const auto Rejected =
                Session->SubmitHeaders(StreamId, Prism::Http2::HeaderList{{":status", "400"}}, true);
            if (!Rejected)
                RecordFailure(Rejected.error());
            else if (!EndStream)
            {
                const auto Reset = Session->ResetStream(StreamId, Prism::Http2::ErrorCancel);
                if (!Reset)
                    RecordFailure(Reset.error());
            }
            return;
        }
        if (!IsConnect)
        {
            const auto Rejected = Session->SubmitHeaders(StreamId,
                Prism::Http2::HeaderList{{":status", "405"}, {"allow", "CONNECT"}}, true);
            if (!Rejected)
                RecordFailure(Rejected.error());
            else if (!EndStream)
            {
                const auto Reset = Session->ResetStream(StreamId, Prism::Http2::ErrorCancel);
                if (!Reset)
                    RecordFailure(Reset.error());
            }
            return;
        }
        const auto QuotaUsed = static_cast<std::size_t>(std::count_if(Streams.begin(), Streams.end(),
            [](const auto& Entry) { return Entry.second->OccupiesQuota(); }));
        if (QuotaUsed >= MaxStreams)
        {
            (void)Prism::Diagnose::Debug("H2MuxStreamQuotaRejected Stream={} Active={} Limit={}", StreamId,
                QuotaUsed, MaxStreams);
            if (DeferAccept.load(std::memory_order_acquire))
            {
                // root 已接管应用层准入：超额 CONNECT 也必须让客户端观察到
                // 单字节 {1} + END_STREAM，而不是只有不可见正文的 RST。
                RejectConnect(Session, StreamId, FirstFailure);
            }
            else
            {
                // 纯帧引擎没有应用层拒绝合同，以 RFC 9113 的 REFUSED_STREAM 结束。
                const auto Reset = Session->ResetStream(StreamId, Prism::Http2::ErrorRefusedStream);
                if (!Reset)
                    RecordFailure(Reset.error());
            }
            return;
        }
        auto Stream = std::make_shared<Http2Stream>(shared_from_this(), StreamId);
        Streams.emplace(StreamId, Stream);
        Incoming.push_back(Stream);
        if (!DeferAccept.load(std::memory_order_acquire))
        {
            const auto Headers =
                Session->SubmitHeaders(StreamId, Prism::Http2::HeaderList{{":status", "200"}}, false);
            if (!Headers)
            {
                RecordFailure(Headers.error());
                RemoveIncoming(StreamId);
                const auto Reset = Stream->StartReset(Prism::Http2::ErrorInternal);
                if (!Reset)
                    RecordFailure(Reset.error());
                return;
            }
        }
        // 远端已在本端 accept 前结束发送：记录该事实，避免 child 启动后把
        // 已收到的 END_STREAM 误当成仍在等待的远端半关闭。
        // 保持 IncomingPending_，仅登记远端半关闭事实。
        if (EndStream)
            Stream->SetRemoteClosed();
        NotifyAccept();
    }

    auto H2State::OnData(const std::int32_t StreamId, const std::span<const std::byte> Data)
        -> void
    {
        if (const auto Iterator = Streams.find(StreamId); Iterator != Streams.end())
        {
            if (Iterator->second->Push(Data))
                return;
        }
        if (Session && Session->CreditPolicy() == Prism::Http2::ReceiveCreditPolicy::Deferred &&
            Session->ConsumeData(StreamId, Data.size()))
            QueueReceiveFlush();
    }

    auto H2State::OnRemoteClose(const Prism::Http2::StreamReceiveClosure& Closure)
        -> void
    {
        const auto Iterator = Streams.find(Closure.StreamId);
        if (Iterator == Streams.end())
            return;
        if (Closure.Kind == Prism::Http2::StreamReceiveClosureKind::EndStream)
        {
            Iterator->second->SetRemoteClosed();
            return;
        }
        Iterator->second->SetRemoteReset(Closure.ErrorCode);
        RemoveIncoming(Closure.StreamId);
    }

    auto H2State::ApplyRefusedStreams()
        -> void
    {
        while (!DeferredRefusedStreams.empty())
        {
            const auto StreamId = DeferredRefusedStreams.front();
            DeferredRefusedStreams.pop_front();
            if (!Session)
            {
                RecordFailure(Failure{Prism::Fault::Code::ProtocolError});
                continue;
            }
            const auto Reset = Session->ResetStream(StreamId, Prism::Http2::ErrorRefusedStream);
            if (!Reset)
                RecordFailure(Reset.error());
        }
    }

    auto H2State::RemoveIncoming(const std::int32_t StreamId)
        -> void
    {
        for (auto Iterator = Incoming.begin(); Iterator != Incoming.end();)
        {
            if ((*Iterator)->StreamId() == StreamId)
            {
                (*Iterator)->MarkIncomingPending(false);
                Iterator = Incoming.erase(Iterator);
            }
            else
            {
                ++Iterator;
            }
        }
    }

    auto H2State::StartRetirementPump()
        -> std::expected<void, Failure>
    {
        if (Closed || !Tasks)
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        if (RetirementPumpStarted)
            return {};
        try
        {
            Prism::Lifecycle::TaskRequest Request;
            Request.Context = Prism::Lifecycle::FromParent(Identity);
            Request.StartOnSubmit = true;
            const auto WeakState = std::weak_ptr<H2State>(shared_from_this());
            Request.Cancel = [WeakState]
            {
                if (const auto State = WeakState.lock())
                    State->Close();
            };
            const auto Started = Tasks->SpawnTracked(Request, RunRetirementPump());
            if (!Started)
            {
                RecordFailure(Started.error());
                Close();
                return std::unexpected(Started.error());
            }
            RetirementPumpStarted = true;
            const auto ReceiveStarted = Tasks->SpawnTracked(std::move(Request), RunReceiveFlushPump());
            if (!ReceiveStarted)
            {
                RecordFailure(ReceiveStarted.error());
                Close();
                return std::unexpected(ReceiveStarted.error());
            }
            return {};
        }
        catch (...)
        {
            const auto Failure = CurrentH2MuxException();
            RecordFailure(Failure);
            Close();
            return std::unexpected(Failure);
        }
    }

    auto H2State::RunRetirementPump()
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        co_await Net::dispatch(Strand, Net::use_awaitable);
        while (true)
        {
            boost::system::error_code NotificationError;
            if (!RetirementPending.exchange(false, std::memory_order_acq_rel))
            {
                co_await RetirementNotify.async_receive(
                    Net::redirect_error(Net::use_awaitable, NotificationError));
                co_await Net::dispatch(Strand, Net::use_awaitable);
                if (NotificationError && !Closed)
                    RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(NotificationError)));
            }
            while (StreamRetirementPending.exchange(false, std::memory_order_acq_rel))
            {
                while (true)
                {
                    const auto Iterator = std::find_if(Streams.begin(), Streams.end(),
                        [](const auto& Entry) { return Entry.second->CanRetire(); });
                    if (Iterator == Streams.end())
                        break;
                    const auto StreamId = Iterator->first;
                    const auto Stream = Iterator->second;
                    const auto EndDrain = co_await Stream->DrainTerminations();
                    co_await Net::dispatch(Strand, Net::use_awaitable);
                    if (!EndDrain)
                    {
                        Stream->MarkRetirementFailed(EndDrain.error());
                        continue;
                    }
                    const auto StreamActivity = Stream->Activity();
                    if (!StreamActivity->IsRetired())
                    {
                        Stream->MarkRetirementFailed(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                        continue;
                    }
                    Stream->MarkRetirementRecovered();
                    if (Stream->CanRetire())
                        RetireStream(StreamId, Stream);
                }
            }
            if (Closed)
            {
                // DrainStreams 在 Tasks::Drain 之后承担最终流关闭；pump 不能等待
                // Streams.empty()，否则会与调用方形成互等死锁。
                const auto PendingControl = std::any_of(Streams.begin(), Streams.end(),
                    [](const auto& Entry) { return Entry.second->HasPendingControl(); });
                if (!PendingControl)
                    co_return;
            }
        }
    }

    auto H2State::RunReceiveFlushPump()
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        co_await Net::dispatch(Strand, Net::use_awaitable);
        while (!Closed)
        {
            if (!ReceiveFlushPending.exchange(false, std::memory_order_acq_rel))
            {
                boost::system::error_code NotificationError;
                co_await ReceiveFlushNotify.async_receive(
                    Net::redirect_error(Net::use_awaitable, NotificationError));
                co_await Net::dispatch(Strand, Net::use_awaitable);
                if (NotificationError && !Closed)
                {
                    RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(NotificationError)));
                    Close();
                }
                continue;
            }
            const auto Flushed = co_await Flush();
            co_await Net::dispatch(Strand, Net::use_awaitable);
            if (!Flushed && !Flushed.CloseCanceled)
            {
                RecordFailure(Flushed.Error);
                Close();
            }
        }
    }

    auto H2State::QueueRetirement()
        -> void
    {
        StreamRetirementPending.store(true, std::memory_order_release);
        RetirementPending.store(true, std::memory_order_release);
        (void)RetirementNotify.try_send(boost::system::error_code{});
    }

    auto H2State::QueueReceiveFlush()
        -> void
    {
        ReceiveFlushPending.store(true, std::memory_order_release);
        (void)ReceiveFlushNotify.try_send(boost::system::error_code{});
    }

    auto H2State::RetireStream(const std::int32_t StreamId, const std::shared_ptr<Http2Stream>& Stream)
        -> void
    {
        const auto Iterator = Streams.find(StreamId);
        if (Iterator == Streams.end() || Iterator->second != Stream)
            return;
        RemoveIncoming(StreamId);
        Stream->MarkRetired();
        Streams.erase(Iterator);
        NotifyAccept();
    }

    auto H2State::RecordFailure(const Failure Value) noexcept
        -> void
    {
        if (Value.Failed())
            (void)FirstFailure.TrySet(Value);
    }

    auto H2State::RecordCloseCancellation(const Failure Value) noexcept
        -> void
    {
        // 连接拆除期间底层 channel/socket 关闭会同步报告 connection_reset；
        // 它不是应用失败，也不得覆盖已排空或首因结果。
        if (Value.Failed() && Value.Native == std::make_error_code(std::errc::connection_reset) &&
            CloseRequested.load(std::memory_order_acquire))
            return;
        if (Value.Code != Prism::Fault::Code::Canceled || !CloseRequested.load(std::memory_order_acquire))
        {
            if (Value.Failed())
            {
                RecordFailure(Value);
            }
            else
            {
                RecordFailure(Failure{Prism::Fault::Code::InvalidArgument});
            }
            return;
        }
        (void)CloseCancellation.TrySet(Value);
    }

    /** @brief 同一个连接 owner 重试关闭命令、任务与所有实际 stream barrier。 */
    auto H2State::Drain()
        -> Net::awaitable<std::expected<void, Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        co_await Net::dispatch(Strand, Net::use_awaitable);
        if (Retired.load(std::memory_order_acquire))
        {
            const auto First = FirstFailure.Load();
            if (First.Failed())
                co_return std::unexpected(First);
            co_return std::expected<void, Failure>{};
        }
        boost::system::error_code GateError;
        co_await DrainGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));

        /** @brief 离开作用域时归还 HTTP/2 会话排空门控。 */
        struct DrainRelease final
        {
            std::shared_ptr<DrainChannel> Gate;

            ~DrainRelease() noexcept
            {
                if (Gate)
                    (void)Gate->try_send(boost::system::error_code{});
            }
        } Release{[this, &GateError]() -> std::shared_ptr<DrainChannel>
            {
                if (GateError)
                {
                    return {};
                }
                return DrainGate;
            }()};

        co_await Net::dispatch(Strand, Net::use_awaitable);
        if (GateError)
        {
            RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(GateError)));
            co_return std::unexpected(FirstFailure.Load());
        }
        try
        {
            Close();
            TasksDrained = false;
            RawDrained = false;
            const auto TaskResult = co_await Tasks->Drain();
            co_await Net::dispatch(Strand, Net::use_awaitable);
            std::vector<std::byte>{}.swap(WireBuffer_);
            TasksDrained = static_cast<bool>(TaskResult);
            if (!TaskResult)
                RecordFailure(TaskResult.error());
            const auto StreamsComplete = co_await DrainStreams();
            const auto RawComplete = co_await DrainRaw();
            co_await Net::dispatch(Strand, Net::use_awaitable);
            RefreshRetirement();
            if (!TasksDrained || !StreamsComplete || !RawComplete)
                RecordFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        catch (const boost::system::system_error& Exception)
        {
            RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Exception.code())));
        }
        catch (const std::system_error& Exception)
        {
            RecordFailure(Prism::Fault::FromNative(Exception.code()));
        }
        catch (const std::bad_alloc&)
        {
            RecordFailure(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::not_enough_memory)});
        }
        const auto First = FirstFailure.Load();
        if (First.Failed())
            co_return std::unexpected(First);
        if (!Retired.load(std::memory_order_acquire))
        {
            const auto CloseFailure = CloseCancellation.Load();
            if (CloseFailure.Failed())
                co_return std::unexpected(CloseFailure);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return std::expected<void, Failure>{};
    }

    /** @brief 等 accepted child 确认连接终态，再排空 I/O 与 tracked 控制并释放 owner。 */
    auto H2State::DrainStreams()
        -> Net::awaitable<bool>
    {
        co_await Net::dispatch(Strand, Net::use_awaitable);
        bool Complete = true;
        std::optional<std::int32_t> LastStreamId;
        while (true)
        {
            const auto Iterator = [this, &LastStreamId]
            {
                if (LastStreamId)
                {
                    return Streams.upper_bound(*LastStreamId);
                }
                return Streams.begin();
            }();
            if (Iterator == Streams.end())
                break;
            const auto StreamId = Iterator->first;
            const auto Stream = Iterator->second;
            if (Stream->AwaitsTerminalClose())
            {
                // accepted stream 仍归其 child owner；根只发布连接终态并等待 child
                // 消费粘滞读终态或显式 Close，不能先封止它后续读取的准入。
                boost::system::error_code NotificationError;
                if (!StreamDrainPending.exchange(false, std::memory_order_acq_rel))
                {
                    co_await StreamDrainNotify.async_receive(
                        Net::redirect_error(Net::use_awaitable, NotificationError));
                    co_await Net::dispatch(Strand, Net::use_awaitable);
                    if (NotificationError)
                    {
                        RecordFailure(
                            Prism::Fault::FromNative(static_cast<std::error_code>(NotificationError)));
                        co_return false;
                    }
                }
                // terminal close 等待是被接受的清理状态；不能为了唤醒线程把它
                // 记成 `Blocked` 首因，否则会覆盖已经交付的 Stream/Connection 终态。
                continue;
            }
            LastStreamId = StreamId;
            const auto Terminations = co_await Stream->DrainTerminations();
            co_await Net::dispatch(Strand, Net::use_awaitable);
            if (!Terminations)
            {
                if (Stream->AwaitsTerminalClose())
                    continue;
                Stream->MarkRetirementFailed(Terminations.error());
                Complete = false;
                continue;
            }
            const auto StreamActivity = Stream->Activity();
            if (!StreamActivity->IsRetired())
            {
                if (Stream->AwaitsTerminalClose())
                    continue;
                Stream->MarkRetirementFailed(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                Complete = false;
                continue;
            }
            Stream->MarkRetirementRecovered();
            if (Stream->CanRetire())
                RetireStream(StreamId, Stream);
            else
                Complete = false;
        }
        co_return Complete&& Streams.empty();
    }

    /** @brief 重试底层关闭并以 raw activity 真实排空作为传输退休证据。 */
    auto H2State::DrainRaw()
        -> Net::awaitable<bool>
    {
        co_await Net::dispatch(Strand, Net::use_awaitable);
        if (!Raw)
        {
            RecordFailure(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            RawDrained = false;
            co_return false;
        }
        const auto Canceled = Raw->Cancel();
        if (!Canceled)
            RecordFailure(Canceled.error());
        const auto ClosedRaw = Raw->Close();
        if (!ClosedRaw)
            RecordFailure(ClosedRaw.error());
        const auto Activity = Raw->Activity();
        if (!Activity)
        {
            RecordFailure(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            RawDrained = false;
            co_return false;
        }
        const auto Drained = co_await Activity->Drain();
        co_await Net::dispatch(Strand, Net::use_awaitable);
        if (!Drained)
            RecordFailure(Drained.error());
        RawDrained = !Raw->IsOpen() && Activity->IsRetired();
        if (!RawDrained)
            RecordFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return RawDrained;
    }

    auto H2State::RefreshRetirement() noexcept
        -> void
    {
        Retired.store(RunCompleted.load(std::memory_order_acquire) && TasksDrained && Streams.empty() &&
                RawDrained,
            std::memory_order_release);
    }

    auto H2State::NotifyRunCompleted() noexcept
        -> void
    {
        RunCompleted.store(true, std::memory_order_release);
        RunCompletionNotify.close();
    }

    auto H2State::WaitForRunCompletion()
        -> Net::awaitable<void>
    {
        if (RunCompleted.load(std::memory_order_acquire))
            co_return;
        boost::system::error_code Error;
        co_await RunCompletionNotify.async_receive(Net::redirect_error(Net::use_awaitable, Error));
    }

    auto H2State::WriteAll(const std::span<const std::byte> Data)
        -> Net::awaitable<std::expected<void, Failure>>
    {
        auto Endpoint = Plane;
        std::size_t Offset = 0;
        while (Offset < Data.size())
        {
            const auto Remaining = Data.size() - Offset;
            Prism::IoResult Part;
            if (const auto Sync = Endpoint->TryWriteSomeSync(Data.subspan(Offset)))
            {
                Part = *Sync;
            }
            else
            {
                Part = co_await Endpoint->WriteSome(Data.subspan(Offset));
            }
            if (Part.Failure.Failed())
                co_return std::unexpected(Part.Failure);
            if (Part.Bytes == 0)
                co_return std::unexpected(Failure{Prism::Fault::Code::WouldBlock});
            if (Part.Bytes > Remaining)
                co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
            Offset += Part.Bytes;
        }
        co_return std::expected<void, Failure>{};
    }

    auto H2State::Flush()
        -> Net::awaitable<FlushResult>
    {
        return FlushOwned(shared_from_this(), false);
    }

    auto H2State::FlushOwned(std::shared_ptr<H2State> Owner, const bool StrandBound)
        -> Net::awaitable<FlushResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (!StrandBound)
        {
            const auto Executor = co_await Net::this_coro::executor;
            if (Executor != Owner->Strand)
                co_return co_await Net::co_spawn(Owner->Strand, FlushOwned(Owner, true), Net::use_awaitable);
        }
        if (!Owner->FlushGate)
            co_return FlushResult{Failure{Prism::Fault::Code::Canceled}, false};
        if (Owner->FlushFailure)
            co_return *Owner->FlushFailure;

        auto Batch = Owner->PendingFlush;
        if (Batch)
            co_return co_await WaitForFlushBatch(Batch);

        boost::system::error_code GateError;
        const bool Immediate = Owner->FlushGate->try_receive(
            [&GateError](boost::system::error_code Error) { GateError = Error; });
        if (!Immediate)
        {
            try
            {
                Batch = std::make_shared<FlushBatch>(Owner->Strand);
                Owner->PendingFlush = Batch;
            }
            catch (...)
            {
                Owner->FlushFailure = FlushResult{CurrentH2MuxException(), false};
                co_return *Owner->FlushFailure;
            }
        }

        /** @brief 离开作用域时释放刷新占用并通知等待者。 */
        struct FlushRelease final
        {
            std::shared_ptr<FlushChannel> Gate;
            std::atomic<bool>& InProgress;
            bool Acquired{false};

            ~FlushRelease() noexcept
            {
                if (!Acquired)
                    return;
                InProgress.store(false, std::memory_order_release);
                if (Gate)
                    (void)Gate->try_send(boost::system::error_code{});
            }
        } Release{Owner->FlushGate, Owner->FlushInProgress};

        Release.Acquired = Immediate && !GateError;
        FlushResult Result;
        try
        {
            if (!Immediate)
            {
                co_await Owner->FlushGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));
                Release.Acquired = !GateError;
                if (Owner->PendingFlush == Batch)
                    Owner->PendingFlush.reset();
            }
            if (GateError)
            {
                if (Owner->FlushFailure)
                    Result = *Owner->FlushFailure;
                else if (Owner->Closed)
                    Result = FlushResult{Failure{Prism::Fault::Code::Canceled}, true};
                else
                    Result =
                        FlushResult{Prism::Fault::FromNative(static_cast<std::error_code>(GateError)), false};
            }
            else
            {
                // 多流并发时先让出一个 executor turn，让相邻流把帧加入同一批；
                // 连续未命中后固定窗口退避，避免顺序稀疏写者每帧支付额外调度。
                if (Immediate && Owner->Streams.size() >= CoalescingStreams && Owner->Session &&
                    Owner->Session->PendingOutputBytes() < CoalescingMaximumPendingBytes)
                {
                    co_await Owner->CoalesceImmediateFlush();
                }
                Owner->FlushInProgress.store(true, std::memory_order_release);
                if (Owner->FlushFailure)
                    Result = *Owner->FlushFailure;
                else
                {
                    constexpr std::size_t MaxRetainedWireBytes = 256U * 1024U;
                    Owner->WireBuffer_.clear();
                    // 一次只交付取得写权时排队的帧；后续帧属于下一批。
                    if (Owner->Session->CollectReusable(Owner->WireBuffer_, MaxRetainedWireBytes))
                    {
                        const auto Written = co_await Owner->WriteAll(Owner->WireBuffer_);
                        if (!Written)
                            Result.Error = Written.error();
                        Owner->WireBuffer_.clear();
                        if (Owner->WireBuffer_.capacity() > MaxRetainedWireBytes)
                            std::vector<std::byte>{}.swap(Owner->WireBuffer_);
                    }
                }
            }
        }
        catch (...)
        {
            Result.Error = CurrentH2MuxException();
        }
        if (!Result && !GateError)
        {
            Result.CloseCanceled = Result.Error.Code == Prism::Fault::Code::Canceled &&
                Owner->CloseRequested.load(std::memory_order_acquire);
            if (!Owner->FlushFailure)
                Owner->FlushFailure = Result;
            Result = *Owner->FlushFailure;
        }
        if (Batch)
        {
            Owner->CompleteFlushBatch(Batch, Result);
        }
        co_return Result;
    }

    auto H2State::WaitForFlushBatch(const std::shared_ptr<FlushBatch>& Batch)
        -> Net::awaitable<FlushResult>
    {
        while (!Batch->Done)
        {
            boost::system::error_code NotificationError;
            Failure Exception;
            try
            {
                co_await Batch->Notify.async_receive(
                    Net::redirect_error(Net::use_awaitable, NotificationError));
            }
            catch (...)
            {
                Exception = CurrentH2MuxException();
            }
            if (Exception.Failed())
                co_return FlushResult{Exception, false};
            if (NotificationError && !Batch->Done)
                co_return FlushResult{
                    Prism::Fault::FromNative(static_cast<std::error_code>(NotificationError)), false};
        }
        co_return Batch->Result;
    }

    auto H2State::CoalesceImmediateFlush()
        -> Net::awaitable<void>
    {
        if (Streams.size() < CoalescingStreams || !Session ||
            Session->PendingOutputBytes() >= CoalescingMaximumPendingBytes)
            co_return;

        bool Probe = CoalescingActive_ || CoalescingMisses_ < CoalescingMaximumMisses;
        if (!Probe && CoalescingReprobeCountdown_ == 0U)
        {
            CoalescingMisses_ = 0U;
            Probe = true;
        }
        else if (!Probe)
        {
            --CoalescingReprobeCountdown_;
        }
        if (!Probe)
            co_return;

        const auto PendingBefore = Session->PendingOutputBytes();
        co_await Net::post(Strand, Net::use_awaitable);
        const bool Hit = Session->PendingOutputBytes() > PendingBefore || PendingFlush;
        if (Hit)
        {
            CoalescingActive_ = true;
            CoalescingMisses_ = 0U;
            CoalescingReprobeCountdown_ = 0U;
            co_return;
        }

        CoalescingActive_ = false;
        ++CoalescingMisses_;
        if (CoalescingMisses_ >= CoalescingMaximumMisses)
            CoalescingReprobeCountdown_ = CoalescingReprobeWrites;
    }

    auto H2State::CompleteFlushBatch(const std::shared_ptr<FlushBatch>& Batch, const FlushResult& Result)
        -> void
    {
        if (PendingFlush == Batch)
            PendingFlush.reset();
        Batch->Result = Result;
        Batch->Done = true;
        Batch->Notify.cancel();
    }

    auto H2State::Close()
        -> void
    {
        CloseRequested.store(true, std::memory_order_release);
        if (!Closed)
        {
            Closed = true;
            (void)ReceiveFlushNotify.try_send(boost::system::error_code{});
            FlushGate->close();
            if (Session)
                Session->CloseWrites();
            Notify.try_send(boost::system::error_code{});
            const auto Terminal = ConnectionCloseFailure();
            for (auto& [StreamId, Stream] : Streams)
            {
                (void)StreamId;
                Stream->SetConnectionClosed(Terminal);
            }
            // 终态前已解析的 CONNECT 仍属于已登记流；直接清空会丢弃其已缓冲
            // DATA 并让 accept owner 永远看不到数据。真正的移除由退休完成。
            QueueRetirement();
        }
        if (Raw)
        {
            const auto Canceled = Raw->Cancel();
            if (!Canceled)
                RecordFailure(Canceled.error());
            const auto ClosedRaw = Raw->Close();
            if (!ClosedRaw)
                RecordFailure(ClosedRaw.error());
        }
    }
} // namespace Prism::Mux::H2Mux
