/**
 * @file Pump.cpp
 * @brief 通用双向中继泵、空闲监视与执行域主调度实现。
 */
#include <Prism/Network/Relay/State.hpp>

#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Network::Relay::Detail
{
    namespace
    {
        /**
         * @brief 对本方向目标载体发起写方向半关闭。
         * @param Owner 按值持有的中继状态。
         * @param Direction 发生 EOF 的读取方向下标。
         * @return 等待写半关闭完成后返回控制结果。
         */
        [[nodiscard]] auto ShutdownDestination(const std::shared_ptr<RelayState> Owner,
            const std::size_t Direction)
            -> Net::awaitable<Prism::IoTransport::ControlResult>
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            const auto DestinationIndex = 1U - Direction;
            const auto Immediate = Owner->TryShutdown(DestinationIndex, !!Cancellation.cancelled());
            if (Immediate)
                co_return *Immediate;
            if (Owner->Fast[DestinationIndex])
                co_return co_await Owner->Fast[DestinationIndex]->ShutdownWrite();
            co_return co_await Owner->Destination(Direction)->WriteShutdown();
        }

        /**
         * @brief 从直通会话优先非阻塞读取，未就绪时异步等待。
         * @param Owner 中继状态。
         * @param Direction 读取方向下标。
         * @param[out] Suspended 实际进入异步挂起时置为 true。
         * @return 读取结果与字节数。
         */
        [[nodiscard]] auto ReadDirect(RelayState& Owner, const std::size_t Direction, bool& Suspended)
            -> Net::awaitable<IoResult>
        {
            const auto Buffer = Owner.Buffers[Direction].WritableBytes();
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            const auto Immediate = Owner.TryRead(Direction, Buffer, !!Cancellation.cancelled());
            if (Immediate)
            {
                co_return *Immediate;
            }
            Suspended = true;
            co_return co_await Owner.Direct[Direction]->Read(Buffer);
        }

        /**
         * @brief 对快速字节流尝试无挂起同步读取。
         * @param Owner 中继状态。
         * @param Direction 读取方向下标。
         * @param[out] Buffer 接收缓冲。
         * @return 命中同步读取时返回结果，否则返回空值。
         */
        [[nodiscard]] auto TryReadFastSync(RelayState& Owner, const std::size_t Direction,
            std::span<std::byte> Buffer) noexcept
            -> std::optional<IoResult>
        {
            if (Owner.Fast[Direction])
                return Owner.Fast[Direction]->TryReadSomeSync(Buffer);
            return std::nullopt;
        }

        /**
         * @brief 对快速字节流尝试无挂起同步写入。
         * @param Owner 中继状态。
         * @param Destination 目标方向下标。
         * @param Window 待写字节窗口。
         * @return 命中同步写入时返回结果，否则返回空值。
         */
        [[nodiscard]] auto TryWriteFastSync(RelayState& Owner, const std::size_t Destination,
            std::span<const std::byte> Window) noexcept
            -> std::optional<IoResult>
        {
            if (Owner.Fast[Destination])
                return Owner.Fast[Destination]->TryWriteSomeSync(Window);
            return std::nullopt;
        }

        /**
         * @brief 按优先级选择快速流、直通会话或通用载体读取一批数据。
         * @param Owner 中继状态。
         * @param Direction 读取方向下标。
         * @param[out] Suspended 进入异步挂起时置为 true。
         * @return 读取结果。
         */
        [[nodiscard]] auto ReadChunk(RelayState& Owner, const std::size_t Direction, bool& Suspended)
            -> Net::awaitable<IoResult>
        {
            const auto Buffer = Owner.Buffers[Direction].WritableBytes();
            if (Owner.Fast[Direction])
            {
                Suspended = true;
                return Owner.Fast[Direction]->ReadSome(Buffer);
            }
            if (Owner.Direct[Direction])
            {
                return ReadDirect(Owner, Direction, Suspended);
            }
            Suspended = true;
            return Owner.Source(Direction)->ReadSome(Buffer);
        }

        /**
         * @brief 为受限账户申请一次有效载荷写入授权。
         * @param Owner 中继状态。
         * @param Direction 传输方向下标。
         * @param Bytes 本次计划写出的字节数。
         * @return 授权成功时返回许可；取消、超限或错误时关闭两端并返回空值。
         */
        [[nodiscard]] auto ReserveWrite(RelayState& Owner, const std::size_t Direction,
            const std::size_t Bytes)
            -> Net::awaitable<std::optional<Contract::PayPermit>>
        {
            auto Way = Contract::PayloadDirection::Upload;
            if (Direction != 0U)
            {
                Way = Contract::PayloadDirection::Download;
            }
            auto Grant = co_await (*Owner.Input.Budget)->Acquire({Bytes, Way, false});
            if (!Grant)
            {
                Owner.Record(Direction, Grant.error());
                Owner.Close();
                co_return std::nullopt;
            }
            const bool Stopped = Owner.Closed || (Owner.Input.IsCancelled && Owner.Input.IsCancelled());
            if (Stopped)
            {
                Owner.Record(Direction, {Fault::Code::Canceled});
                Owner.Close();
                co_return std::nullopt;
            }
            if (Grant->Bytes() == 0U || Grant->Bytes() > Bytes)
            {
                Owner.Record(Direction, {Fault::Code::InvalidArgument});
                Owner.Close();
                co_return std::nullopt;
            }
            co_return std::move(*Grant);
        }

        /**
         * @brief 执行单个方向的通用中继读写循环。
         * @param Owner 按值持有的中继状态。
         * @param Direction 方向下标，0 为上行、1 为下行。
         * @return 等待该方向泵完成并刷出流量后退出。
         */
        [[nodiscard]] auto Pump(const std::shared_ptr<RelayState> Owner, const std::size_t Direction)
            -> Net::awaitable<void>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            std::size_t ImmediateOperations = 0;
            while (!Owner->Closed)
            {
                bool Suspended = false;
#ifndef _WIN32
                if (Owner->Direct[Direction] &&
                    (Owner->Buffers[Direction].Size() == 0 || Owner->TrimOnIdle[Direction]))
                {
                    const auto IdleAfter = Owner->ReadIdleAfter(Direction);
                    const auto Ready = co_await Owner->Direct[Direction]->WaitReadable(IdleAfter);
                    Suspended = true;
                    if (!Owner->AcceptReadiness(Direction, Ready))
                        break;
                    if (Ready.Idle)
                        continue;
                    Owner->TryImmediateRead[Direction] = true;
                }
#endif
                if (!Owner->PrepareReadBuffer(Direction))
                    break;
                const auto Buffer = Owner->Buffers[Direction].WritableBytes();
                IoResult Part;
                if (const auto Immediate = TryReadFastSync(*Owner, Direction, Buffer))
                    Part = *Immediate;
                else
                    Part = co_await ReadChunk(*Owner, Direction, Suspended);
                if (!Owner->AcceptRead(Direction, Part, Buffer.size()))
                    break;
                Owner->TryImmediateRead[Direction] = Part.Bytes != 0;
                std::size_t Written = 0;
                while (Written < Part.Bytes)
                {
                    auto Window = Buffer.subspan(Written, Part.Bytes - Written);
                    std::optional<Contract::PayPermit> Permit;
                    if (Contract::RequiresPermit(Owner->Input.Budget))
                    {
                        Permit = co_await ReserveWrite(*Owner, Direction, Window.size());
                        if (!Permit)
                            break;
                        Window = Window.first(static_cast<std::size_t>(Permit->Bytes()));
                    }
                    const auto Destination = 1U - Direction;
                    IoResult Sent;
                    bool ImmediateWrite = false;
                    if (Owner->Direct[Destination])
                    {
                        const auto Cancellation = co_await Net::this_coro::cancellation_state;
                        const auto Immediate =
                            Owner->TryWrite(Destination, Window, !!Cancellation.cancelled());
                        ImmediateWrite = Immediate.has_value();
                        if (Immediate)
                            Sent = *Immediate;
                        else
                        {
                            boost::system::error_code Error;
                            Sent.Bytes = co_await Owner->Direct[Destination]->Write(Window, Error);
                            Suspended = true;
                            if (Error)
                                Sent.Failure = Fault::FromNative(static_cast<std::error_code>(Error));
                        }
                    }
                    else if (const auto Immediate = TryWriteFastSync(*Owner, Destination, Window))
                    {
                        ImmediateWrite = true;
                        Sent = *Immediate;
                    }
                    else if (Owner->Fast[Destination])
                    {
                        Suspended = true;
                        Sent = co_await Owner->Fast[Destination]->WriteSome(Window);
                    }
                    else
                        Sent = co_await Owner->Destination(Direction)->WriteSome(Window);
                    if (Permit)
                        Permit->Finish(Sent.Bytes);
                    if (!Owner->CommitWrite(Direction, Window.size(), Sent))
                        break;
                    Written += Sent.Bytes;
                    if (ImmediateWrite)
                        ++ImmediateOperations;
                    if (ImmediateOperations >= RelayState::ImmediateBatchSize)
                    {
                        ImmediateOperations = 0;
                        co_await Net::post(Owner->Executor, Net::use_awaitable);
                        Suspended = true;
                    }
                }
                if (Written < Part.Bytes)
                    break;
                if (Part.Failure.Code == Fault::Code::Eof)
                {
                    const auto Shutdown = co_await ShutdownDestination(Owner, Direction);
                    if (!Shutdown)
                    {
                        Owner->Record(Direction, Shutdown.error());
                        Owner->Close();
                    }
                    break;
                }
                if (!Owner->ContinueAfterRead(Direction, Part))
                    break;
                Owner->TrimOnIdle[Direction] = Part.Bytes <= Buffer.size() / 4U && Owner->Direct[Direction] &&
                    !Owner->Direct[Direction]->HasBufferedInput();
                Owner->AdaptBuffer(Direction, Part.Bytes);
                if (Suspended)
                    ImmediateOperations = 0;
                else if (++ImmediateOperations == RelayState::ImmediateBatchSize)
                {
                    ImmediateOperations = 0;
                    co_await Net::post(Owner->Executor, Net::use_awaitable);
                }
            }
            Owner->Buffers[Direction].Release();
            Owner->FlushTraffic(Direction);
            Owner->FinishPump();
        }

        /**
         * @brief 驱动空闲超时检测与周期性流量进度上报。
         * @param Owner 按值持有的中继状态。
         * @return 等待中继关闭或两方向泵均退出后结束。
         */
        [[nodiscard]] auto WaitIdle(const std::shared_ptr<RelayState> Owner)
            -> Net::awaitable<void>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            while (!Owner->Closed && Owner->Completed != 2)
            {
                Owner->Idle.expires_at(Owner->NextTick());
                boost::system::error_code Error;
                co_await Owner->Idle.async_wait(Net::redirect_error(Net::use_awaitable, Error));
                if (Error == Net::error::operation_aborted)
                {
                    const auto Cancellation = co_await Net::this_coro::cancellation_state;
                    if (Cancellation.cancelled() != Net::cancellation_type::none)
                    {
                        Owner->Close();
                    }
                    continue;
                }
                if (Error)
                {
                    Owner->Record(0, Fault::FromNative(static_cast<std::error_code>(Error)));
                }
                else
                {
                    Owner->Input.Observation.PublishProgress(Owner->PendingTraffic);
                    if (Owner->Input.IdleTimeout.count() <= 0)
                    {
                        continue;
                    }
                    if (std::exchange(Owner->ActivitySeen, false))
                    {
                        Owner->LastActivity = std::chrono::steady_clock::now();
                    }
                    if (std::chrono::steady_clock::now() < Owner->LastActivity + Owner->Input.IdleTimeout)
                    {
                        continue;
                    }
                    Owner->Record(0, {Fault::Code::Timeout});
                }
                Owner->Close();
            }
        }

        /**
         * @brief 释放不满足纯 TCP 直通条件的预约会话。
         * @param Owner 持有直通会话的中继状态。
         */
        auto ReleaseNonDirectSessions(const std::shared_ptr<RelayState>& Owner) noexcept
            -> void
        {
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                auto& Session = Owner->Direct[Direction];
                if (!Session || Session->CanPumpDirect())
                    continue;
                const auto Finished = Session->Finish();
                if (!Finished)
                {
                    Owner->Record(Direction, Finished.error());
                    Owner->Close();
                }
                if (!Session->HasPendingRetirement())
                    Session.reset();
            }
        }
    } // namespace

    auto RunOnExecutor(const std::shared_ptr<RelayState> Owner)
        -> Net::awaitable<Result>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Domain = Owner->Input.Inbound->Executor();
        for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
        {
            try
            {
                Owner->Direct[Direction] =
                    co_await Transport::RelaySession::Open(Owner->Source(Direction), Domain);
            }
            catch (...)
            {
                Owner->Record(Direction, CurrentFailure());
                Owner->Close();
                break;
            }
        }
        if (!Owner->Closed && !*Owner->Input.Budget && co_await RunByteRelay(Owner))
            co_return std::move(Owner->Output);
        ReleaseNonDirectSessions(Owner);
        Owner->InitIdleClock();
        try
        {
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                if (Owner->Direct[Direction] || Owner->Closed)
                    continue;
                if (Owner->Source(Direction)->Executor() != Owner->Executor)
                    continue;
                Owner->Fast[Direction] = Owner->Source(Direction)->AcquireRelayStream();
                if (Owner->Fast[Direction] && Owner->Fast[Direction]->Executor() != Owner->Executor)
                    Owner->Fast[Direction].reset();
            }
            for (std::size_t Direction = 0; Direction < Owner->Buffers.size(); ++Direction)
            {
                if (Owner->Closed)
                    break;
                if (Owner->Direct[Direction])
                    continue;
                const auto Size = (std::min)(RelayState::InitialBufferSize, Owner->Input.BufferSize);
                auto Storage = Owner->Input.Bytes->TryAcquireCompact(Size);
                if (!Storage)
                {
                    Owner->Record(Direction, Storage.error());
                    Owner->Close();
                    break;
                }
                Owner->Buffers[Direction] = std::move(*Storage);
            }
            using Net::experimental::awaitable_operators::operator&&;
            if (!Owner->Closed && Owner->NeedsTick())
                co_await (Pump(Owner, 0) && Pump(Owner, 1) && WaitIdle(Owner));
            else if (!Owner->Closed)
                co_await (Pump(Owner, 0) && Pump(Owner, 1));
        }
        catch (...)
        {
            Owner->Record(0, CurrentFailure());
        }
        // 两个泵均已退出；借用流可持有 activity 预约，必须先释放再等待 drain。
        for (auto& Stream : Owner->Fast)
            Stream.reset();
        Owner->Close();
        for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
        {
            auto& Session = Owner->Direct[Direction];
            if (!Session)
                continue;
            const auto Finished = Session->Finish();
            if (!Finished)
                Owner->Record(Direction, Finished.error());
        }
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto First = co_await Owner->Input.Inbound->Activity()->Drain();
        if (!First)
            Owner->Record(0, First.error());
        const auto Second = co_await Owner->Outbound()->Activity()->Drain();
        if (!Second)
            Owner->Record(1, Second.error());
        co_return std::move(Owner->Output);
    }
} // namespace Prism::Network::Relay::Detail
