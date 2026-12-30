/**
 * @file Server.cpp
 * @brief H2Mux 连接根会话所有者实现。
 */
#include <Prism/Protocols/Multiplex/H2Mux/Server.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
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
        /** @brief 组装 H2Mux 服务端广告的流并发、最大帧与流窗口设置项。 */
        [[nodiscard]] auto BuildServerSettings(const std::size_t MaxStreams) noexcept
            -> std::array<Prism::Http2::SettingsEntry, 3>
        {
            const auto MaxAdvertised =
                (std::min)(MaxStreams, static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)()));
            return {{{Prism::Http2::SettingsMaxConcurrentStreams, static_cast<std::uint32_t>(MaxAdvertised)},
                {Prism::Http2::SettingsMaxFrameSize, Prism::Http2::WideDataFrameBytes},
                {Prism::Http2::SettingsInitialWindowSize, Prism::Http2::WideReceiveStreamWindow}}};
        }
    } // namespace

    Http2Server::Http2Server(Prism::SharedIoTransport Inbound, const std::size_t MaxStreams,
        const bool DeferAccept)
        : State_(std::make_shared<H2State>(std::move(Inbound), MaxStreams, DeferAccept))
    {
        State_->Session = std::make_shared<Prism::Http2::Session>(State_->Strand, true,
            Prism::Http2::ReceiveCreditPolicy::Deferred);
        const auto WeakState = std::weak_ptr<H2State>(State_);
        State_->Session->OnHeaders =
            [WeakState](const std::int32_t Id, const Prism::Http2::HeaderList& Headers, const bool EndStream)
        {
            if (const auto State = WeakState.lock())
                State->OnHeaders(Id, Headers, EndStream);
        };
        State_->Session->OnData = [WeakState](const std::int32_t Id, const std::span<const std::byte> Data)
        {
            if (const auto State = WeakState.lock())
                State->OnData(Id, Data);
        };
        State_->Session->OnStreamClose = [WeakState](const Prism::Http2::StreamReceiveClosure& Closure)
        {
            if (const auto State = WeakState.lock())
                State->OnRemoteClose(Closure);
        };
    }

    auto Http2Server::Run()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        /** @brief 保证服务端运行完成状态得到发布。 */
        struct RunCompletionGuard final
        {
            std::shared_ptr<H2State> State;
            bool Published{false};

            auto Publish() noexcept
                -> void
            {
                if (Published)
                    return;
                Published = true;
                State->NotifyRunCompleted();
            }

            ~RunCompletionGuard() noexcept
            {
                Publish();
            }
        } Completion{State_};

        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::dispatch(State_->Strand, Net::use_awaitable);
        const auto Started = State_->StartRetirementPump();
        if (!Started)
        {
            State_->RecordFailure(Started.error());
        }
        else
        {
            try
            {
                const auto LoopResult = co_await RunLoop();
                if (!LoopResult)
                {
                    const auto Failure = LoopResult.error();
                    if (Failure.Code != Prism::Fault::Code::Canceled ||
                        !State_->CloseRequested.load(std::memory_order_acquire))
                        State_->RecordConnectionTerminal(Failure);
                    State_->RecordCloseCancellation(Failure);
                }
            }
            catch (const boost::system::system_error& Exception)
            {
                const auto Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Exception.code()));
                State_->RecordConnectionTerminal(Failure);
                State_->RecordCloseCancellation(Failure);
            }
            catch (const std::system_error& Exception)
            {
                const auto Failure = Prism::Fault::FromNative(Exception.code());
                State_->RecordConnectionTerminal(Failure);
                State_->RecordCloseCancellation(Failure);
            }
            catch (const std::bad_alloc&)
            {
                const Prism::Fault::Failure Failure{Prism::Fault::Code::ResourceUnavailable,
                    std::make_error_code(std::errc::not_enough_memory)};
                State_->RecordConnectionTerminal(Failure);
                State_->RecordFailure(Failure);
            }
        }
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        co_await Net::dispatch(State_->Strand, Net::use_awaitable);
        State_->Close();
        State_->Plane.reset();
        (void)co_await State_->Drain();
        co_await Net::dispatch(State_->Strand, Net::use_awaitable);
        Completion.Publish();
        State_->RefreshRetirement();
        const auto Failure = State_->FirstFailure.Load();
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        if (!State_->Retired.load(std::memory_order_acquire))
        {
            const auto CloseFailure = State_->CloseCancellation.Load();
            if (CloseFailure.Failed())
                co_return std::unexpected(CloseFailure);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto Http2Server::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Drained = co_await State_->Drain();
        if (Drained)
            co_return Drained;
        co_await Net::dispatch(State_->Strand, Net::use_awaitable);
        if (!State_->RetirementPumpStarted)
        {
            State_->RecordFailure(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (State_->RunCompleted.load(std::memory_order_acquire))
            co_return co_await State_->Drain();

        co_await State_->WaitForRunCompletion();
        co_await Net::dispatch(State_->Strand, Net::use_awaitable);
        if (!State_->RunCompleted.load(std::memory_order_acquire))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return co_await State_->Drain();
    }

    auto Http2Server::RunLoop()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::dispatch(State_->Strand, Net::use_awaitable);
        auto Selected = co_await Prism::Transport::Takeover::Select(State_->Raw);
        if (!Selected)
            co_return std::unexpected(Selected.error());
        co_await Net::dispatch(State_->Strand, Net::use_awaitable);
        State_->Plane = std::move(*Selected);
        State_->Session->SendSettings(BuildServerSettings(State_->MaxStreams));
        const auto SettingsFlush = co_await State_->Flush();
        if (SettingsFlush.CloseCanceled)
        {
            State_->RecordCloseCancellation(SettingsFlush.Error);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        if (!SettingsFlush)
        {
            co_return std::unexpected(SettingsFlush.Error);
        }
        std::vector<std::byte> Buffer(65536U);
        std::size_t SyncReads = 0U;
        while (!State_->Closed && State_->Raw && State_->Raw->IsOpen())
        {
            std::optional<Prism::IoResult> Sync;
            if (SyncReads < 4U)
                Sync = State_->Plane->TryReadSomeSync(Buffer);
            Prism::IoResult Part;
            if (Sync)
            {
                Part = *Sync;
                ++SyncReads;
            }
            else
            {
                SyncReads = 0U;
                Part = co_await State_->Plane->ReadSome(Buffer);
                co_await Net::dispatch(State_->Strand, Net::use_awaitable);
            }
            if (Part.Bytes > Buffer.size())
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part.Failure.Native});
            }
            bool CloseCancellation = false;
            if (Part.Bytes != 0U)
            {
                std::error_code FeedError;
                const auto Fed =
                    State_->Session->Feed(std::span<const std::byte>(Buffer.data(), Part.Bytes), FeedError);
                if (!Fed)
                {
                    if (FeedError)
                    {
                        co_return std::unexpected(Prism::Fault::FromNative(FeedError));
                    }
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
                }
                State_->ApplyRefusedStreams();
            }
            const auto PendingBytes = State_->Session->PendingOutputBytes();
            const auto PendingControl = State_->Session->PendingControlBytes();
            const bool TerminalRead = Part.Failure.Failed() || Part.Bytes == 0U;
            const bool CanDeferFlush = !TerminalRead && PendingBytes != 0U && PendingControl <= 16U * 1024U;
            const bool GracefulEnd =
                Part.Failure.Code == Prism::Fault::Code::Eof || (!Part.Failure.Failed() && Part.Bytes == 0U);
            const bool TerminalNeedsFlush = TerminalRead &&
                (Part.Bytes != 0U ||
                    (GracefulEnd &&
                        (PendingBytes != 0U || State_->FlushInProgress.load(std::memory_order_acquire))));
            const bool MustFlush = TerminalNeedsFlush || (!TerminalRead && PendingBytes != 0U);
            if (CanDeferFlush)
            {
                // 有界控制帧由独立泵发送，读循环继续接收 DATA 和 WINDOW_UPDATE。
                State_->QueueReceiveFlush();
            }
            else if (MustFlush)
            {
                const auto Flushed = co_await State_->Flush();
                if (Flushed.CloseCanceled)
                {
                    State_->RecordCloseCancellation(Flushed.Error);
                    CloseCancellation = true;
                }
                else if (!Flushed)
                {
                    co_return std::unexpected(Flushed.Error);
                }
            }
            if (Part.Failure.Failed())
            {
                // 对端在两次读取间复位时，将原生错误交给会话与子流。排空仍独立检查每个回执。
                const bool PeerReset = Part.Bytes == 0U &&
                    Part.Failure.Code == Prism::Fault::Code::ConnectionReset;
                if (PeerReset || Part.Failure.Code == Prism::Fault::Code::Eof)
                {
                    State_->RecordConnectionTerminal(Part.Failure);
                    break;
                }
                // 仅根 owner 的 Close 会取消 Raw 读；标记先于 strand 上的 Close 发布。
                if (Part.Failure.Code != Prism::Fault::Code::Canceled ||
                    !State_->CloseRequested.load(std::memory_order_acquire))
                    co_return std::unexpected(Part.Failure);
                break;
            }
            if (Part.Bytes != 0U && CloseCancellation)
            {
                break;
            }
            if (Part.Bytes == 0U)
            {
                State_->RecordConnectionTerminal(Prism::Fault::Failure{Prism::Fault::Code::Eof});
                break;
            }
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto Http2Server::AcceptStream()
        -> Net::awaitable<std::shared_ptr<Http2Stream>>
    {
        co_await Net::dispatch(State_->Strand, Net::use_awaitable);
        // 终态可能早于 accept 到达；已完成的 CONNECT 及其 DATA 必须先交付给
        // 协议 owner，不能因为连接已关闭而静默丢弃。
        State_->AcceptWaiters.fetch_add(1, std::memory_order_acq_rel);

        /** @brief 离开作用域时归还接纳等待计数并通知等待者。 */
        struct AcceptWaiterRelease final
        {
            std::shared_ptr<H2State> State;

            ~AcceptWaiterRelease() noexcept
            {
                State->AcceptWaiters.fetch_sub(1, std::memory_order_acq_rel);
                State->NotifyAccept();
            }
        } Release{State_};

        while (true)
        {
            if (!State_->Incoming.empty())
            {
                auto Stream = std::move(State_->Incoming.front());
                State_->Incoming.pop_front();
                // DeferAccept 时 pending 保持到 AcceptRequest 提交 200 后再解除。
                if (!State_->DeferAccept.load(std::memory_order_acquire))
                    Stream->MarkIncomingPending(false);
                // 通知只是唤醒提示；消费后必须复位，避免后续 accept 永远跳过等待。
                (void)State_->NotifyPending.exchange(false, std::memory_order_acq_rel);
                co_return Stream;
            }
            // 单槽通知可能被并发流塞满；pending 保证至少再做一次非阻塞检查。
            if (State_->NotifyPending.exchange(false, std::memory_order_acq_rel))
                continue;
            if (!State_->Incoming.empty())
                continue;
            // Close() 已终结所有已登记流，且没有排队流需要交付。
            if (State_->Closed)
                co_return nullptr;
            boost::system::error_code NotificationError;
            co_await State_->Notify.async_receive(Net::redirect_error(Net::use_awaitable, NotificationError));
            co_await Net::dispatch(State_->Strand, Net::use_awaitable);
            if (NotificationError && !State_->Closed)
                co_return nullptr;
        }
        co_return nullptr;
    }

    auto Http2Server::Close()
        -> void
    {
        auto State = State_;
        State->CloseRequested.store(true, std::memory_order_release);
        Net::dispatch(State->Strand, [State] { State->Close(); });
    }

    auto Http2Server::Executor() const
        -> Net::any_io_executor
    {
        return State_->Strand;
    }

} // namespace Prism::Mux::H2Mux
