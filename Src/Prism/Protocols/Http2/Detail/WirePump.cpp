/**
 * @file WirePump.cpp
 * @brief HTTP/2 承载 整块 wire 写泵实现。
 */
#include <Prism/Protocols/Http2/Detail/WirePump.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <system_error>
#include <utility>

namespace Prism::Http2::Detail
{
    WirePump::WirePump(
        Prism::SharedTransmission Carrier,
        SharedH2Session Session,
        FailureCallback OnFailure)
        : Carrier_(std::move(Carrier)), Session_(std::move(Session)), OnFailure_(std::move(OnFailure))
    {
        Batch_.reserve(FlushThreshold);
        Inflight_.reserve(FlushThreshold);
    }

    auto WirePump::CloseFailure() const noexcept -> Prism::Fault::Failure
    {
        return FirstFailure_;
    }

    auto WirePump::RecordFailure(Prism::Fault::Failure Failure) noexcept -> void
    {
        if (!Failure.Failed())
        {
            return;
        }
        if (FirstFailure_.Succeeded())
        {
            FirstFailure_ = Failure;
        }
        if (FailureNotified_ || !OnFailure_)
        {
            return;
        }
        FailureNotified_ = true;
        auto Callback = std::move(OnFailure_);
        try
        {
            Callback(Failure);
        }
        catch (...)
        {
        }
    }

    auto WirePump::EnsurePlane() noexcept -> void
    {
        if (TakeoverTried_ || !Carrier_)
        {
            return;
        }
        TakeoverTried_ = true;
        Takeover_ = Prism::Transport::Detail::TryTakeoverTlsDataPlane(*Carrier_);
    }

    auto WirePump::Plane() noexcept -> Prism::Transport::IByteStream *
    {
        EnsurePlane();
        return Takeover_.Plane();
    }

    auto WirePump::Close() noexcept -> void
    {
        Closed_ = true;
        if (Wake_)
        {
            (void)Wake_->try_send(boost::system::error_code{});
        }
    }

    auto WirePump::IsRetired() const noexcept -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    auto WirePump::Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        // 退休屏障不能被调用方取消提前解除；写协程仍持有 carrier 与批次。
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        Close();
        // 泵终止担保：冲刷路径的失败可能先于任何数据事件（或事件从未投递），
        // 此时写协程尚未启动；Drain 必须启动它以消费 Retired 发布，否则等待方永久挂起。
        StartWriter();
        while (!Retired_.load(std::memory_order_acquire))
        {
            if (!Idle_)
            {
                Idle_ = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
                    co_await Net::this_coro::executor, 4);
            }
            boost::system::error_code Error;
            co_await Idle_->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                Idle_.reset();
            }
        }
        if (FirstFailure_.Failed())
        {
            co_return std::unexpected(FirstFailure_);
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto WirePump::PostEvent(std::shared_ptr<Event> Value) -> WriteResult
    {
        if (FirstFailure_.Failed())
        {
            if (Value->Done)
            {
                (void)Value->Done->try_send(boost::system::error_code{}, FirstFailure_);
            }
            return std::unexpected(FirstFailure_);
        }
        if (Closed_)
        {
            const auto Failure = Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted};
            if (Value->Done)
            {
                (void)Value->Done->try_send(boost::system::error_code{}, Failure);
            }
            return std::unexpected(Failure);
        }
        try
        {
            Events_.push_back(std::move(Value));
        }
        catch (...)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            return std::unexpected(Failure);
        }
        StartWriter();
        (void)Wake_->try_send(boost::system::error_code{});
        return WriteResult{};
    }

    void WirePump::StartWriter()
    {
        if (!Wake_)
        {
            Wake_ = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
                Session_->Executor(), 1);
        }
        if (WriterStarted_)
        {
            return;
        }
        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(Session_->Executor(),
                [Self]() -> Net::awaitable<void> { co_await Self->RunWriter(); },
                [Self](std::exception_ptr Exception)
                {
                    if (Exception)
                    {
                        Self->RecordFailure(
                            Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception)));
                    }
                    Self->Retired_.store(true, std::memory_order_release);
                    if (Self->Idle_)
                    {
                        (void)Self->Idle_->try_send(boost::system::error_code{});
                    }
                });
        }
        catch (...)
        {
            // 协程启动失败时泵永远不会退休：直接发布退休并以失败终止等待方。
            RecordFailure(Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            Retired_.store(true, std::memory_order_release);
            if (Idle_)
            {
                (void)Idle_->try_send(boost::system::error_code{});
            }
            return;
        }
        WriterStarted_ = true;
    }

    auto WirePump::WriteData(std::int32_t StreamId, std::span<const std::byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        if (Data.empty())
        {
            co_return Prism::IoResult{};
        }
        auto Item = std::make_shared<Event>();
        Item->Kind = EventKind::Data;
        Item->StreamId = StreamId;
        try
        {
            Item->Payload.assign(Data.begin(), Data.end());
            Item->Done = std::make_shared<CompletionChannel>(co_await Net::this_coro::executor, 1);
        }
        catch (...)
        {
            co_return Prism::IoResult{0,
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception())};
        }
        const auto Posted = PostEvent(Item);
        if (!Posted)
        {
            co_return Prism::IoResult{0, Posted.error()};
        }
        boost::system::error_code Error;
        const auto Failure = co_await Item->Done->async_receive(
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
        }
        if (Failure.Failed())
        {
            co_return Prism::IoResult{Item->Offset, Failure};
        }
        co_return Prism::IoResult{Data.size(), {}};
    }

    auto WirePump::WriteDataParts(std::int32_t StreamId, std::span<const std::byte> Prefix,
        std::span<const std::byte> Data) -> Net::awaitable<Prism::IoResult>
    {
        if (Prefix.empty() && Data.empty())
        {
            co_return Prism::IoResult{};
        }
        auto Item = std::make_shared<Event>();
        Item->Kind = EventKind::Data;
        Item->StreamId = StreamId;
        try
        {
            Item->Payload.reserve(Prefix.size() + Data.size());
            Item->Payload.insert(Item->Payload.end(), Prefix.begin(), Prefix.end());
            Item->Payload.insert(Item->Payload.end(), Data.begin(), Data.end());
            Item->Done = std::make_shared<CompletionChannel>(co_await Net::this_coro::executor, 1);
        }
        catch (...)
        {
            co_return Prism::IoResult{0,
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception())};
        }
        const auto Posted = PostEvent(Item);
        if (!Posted)
        {
            co_return Prism::IoResult{0, Posted.error()};
        }
        boost::system::error_code Error;
        const auto Failure = co_await Item->Done->async_receive(
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
        }
        if (Failure.Failed())
        {
            co_return Prism::IoResult{Item->Offset, Failure};
        }
        co_return Prism::IoResult{Prefix.size() + Data.size(), {}};
    }

    auto WirePump::WriteControlOrdered(std::span<const std::byte> Bytes) -> Net::awaitable<WriteResult>
    {
        auto Item = std::make_shared<Event>();
        Item->Kind = EventKind::Control;
        try
        {
            Item->Payload.assign(Bytes.begin(), Bytes.end());
            Item->Done = std::make_shared<CompletionChannel>(co_await Net::this_coro::executor, 1);
        }
        catch (...)
        {
            co_return std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
        const auto Posted = PostEvent(Item);
        if (!Posted)
        {
            co_return Posted;
        }
        boost::system::error_code Error;
        const auto Failure = co_await Item->Done->async_receive(
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        if (Failure.Failed())
        {
            co_return std::unexpected(Failure);
        }
        co_return WriteResult{};
    }

    auto WirePump::Finish(std::int32_t StreamId) -> Net::awaitable<WriteResult>
    {
        auto Item = std::make_shared<Event>();
        Item->Kind = EventKind::EndStream;
        Item->StreamId = StreamId;
        try
        {
            Item->Done = std::make_shared<CompletionChannel>(co_await Net::this_coro::executor, 1);
        }
        catch (...)
        {
            co_return std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
        const auto Posted = PostEvent(Item);
        if (!Posted)
        {
            co_return Posted;
        }
        boost::system::error_code Error;
        const auto Failure = co_await Item->Done->async_receive(
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        if (Failure.Failed())
        {
            co_return std::unexpected(Failure);
        }
        co_return WriteResult{};
    }

    auto WirePump::ShutdownWrite() -> Net::awaitable<WriteResult>
    {
        auto Item = std::make_shared<Event>();
        Item->Kind = EventKind::Shutdown;
        try
        {
            Item->Done = std::make_shared<CompletionChannel>(co_await Net::this_coro::executor, 1);
        }
        catch (...)
        {
            co_return std::unexpected(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
        const auto Posted = PostEvent(Item);
        if (!Posted)
        {
            co_return Posted;
        }
        boost::system::error_code Error;
        const auto Failure = co_await Item->Done->async_receive(
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        if (Failure.Failed())
        {
            co_return std::unexpected(Failure);
        }
        co_return WriteResult{};
    }

    auto WirePump::FlushControl() -> Net::awaitable<WriteResult>
    {
        if (Closed_)
        {
            co_return std::unexpected(FirstFailure_.Failed()
                    ? FirstFailure_
                    : Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
        }
        if (FirstFailure_.Failed())
        {
            co_return std::unexpected(FirstFailure_);
        }
        try
        {
            // 读 driver 永不因 wire 背压挂起：控制帧只移交进泵内控制批次并唤醒写协程。
            // 全双工紧耦合拓扑下，若读 driver 在控制直写里挂起，peer 的 WUP 停摆，
            // 两侧写协程互等信用形成结构死锁。完成语义为批次所有权移交（与 DATA 一致），
            // 物理写由泵内唯一写协程按严格优先序冲刷。
            if (Session_)
            {
                std::vector<std::byte> Pending;
                if (Session_->Collect(Pending) && !Pending.empty())
                {
                    ControlBatch_.insert(ControlBatch_.end(), Pending.begin(), Pending.end());
                    StartWriter();
                    if (Wake_)
                    {
                        const auto Sent = Wake_->try_send(boost::system::error_code{});
                    }
                }
            }
        }
        catch (...)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            RecordFailure(Failure);
            co_return std::unexpected(Failure);
        }
        co_return WriteResult{};
    }

    auto WirePump::CompleteEvent(std::shared_ptr<Event> &Current,
        Prism::Fault::Failure Failure) noexcept -> void
    {
        if (Current && Current->Done)
        {
            (void)Current->Done->try_send(boost::system::error_code{}, Failure);
        }
        Current.reset();
    }

    auto WirePump::WriteWire(std::span<const std::byte> Chunk) -> Net::awaitable<Prism::IoResult>
    {
        if (auto *Plane = Takeover_.Plane())
        {
            co_return co_await Plane->WriteSome(Chunk);
        }
        if (Carrier_)
        {
            co_return co_await Carrier_->WriteSome(Chunk);
        }
        co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
    }

    auto WirePump::DrainControl() noexcept -> bool
    {
        // DATA 帧只经 AppendData 直装批次，TxBuffer 中只剩控制帧；全部移入独立控制批次。
        if (!Session_)
        {
            return false;
        }
        return Session_->Collect(ControlBatch_);
    }

    auto WirePump::FlushControlBatch() -> Net::awaitable<WriteResult>
    {
        if (ControlBatch_.empty())
        {
            co_return WriteResult{};
        }
        EnsurePlane();
        std::vector<std::byte> Pending;
        Pending.swap(ControlBatch_);
        std::size_t Offset = 0;
        while (Offset < Pending.size())
        {
            const auto Chunk =
                std::span<const std::byte>(Pending.data() + Offset, Pending.size() - Offset);
            const auto Written = co_await WriteWire(Chunk);
            if (Written.Failure.Failed())
            {
                RecordFailure(Written.Failure);
                co_return std::unexpected(Written.Failure);
            }
            if (Written.Bytes == 0)
            {
                const auto Failure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                RecordFailure(Failure);
                co_return std::unexpected(Failure);
            }
            Offset += Written.Bytes;
        }
        co_return WriteResult{};
    }

    auto WirePump::FlushBatch() -> Net::awaitable<WriteResult>
    {
        // 控制帧严格优先于流控 DATA：信用更新必须先于任何窗口等待上 wire。
        const auto ControlFlushed = co_await FlushControlBatch();
        if (!ControlFlushed)
        {
            co_return ControlFlushed;
        }
        if (Batch_.empty())
        {
            co_return WriteResult{};
        }
        EnsurePlane();
        std::size_t Offset = 0;
        Inflight_.clear();
        Inflight_.swap(Batch_);
        Batch_.reserve(FlushThreshold);
        while (Offset < Inflight_.size())
        {
            const auto Chunk =
                std::span<const std::byte>(Inflight_.data() + Offset, Inflight_.size() - Offset);
            const auto Written = co_await WriteWire(Chunk);
            if (Written.Failure.Failed())
            {
                RecordFailure(Written.Failure);
                co_return std::unexpected(Written.Failure);
            }
            if (Written.Bytes == 0)
            {
                const auto Failure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                RecordFailure(Failure);
                co_return std::unexpected(Failure);
            }
            Offset += Written.Bytes;
        }
        co_return WriteResult{};
    }

    auto WirePump::AssembleDataFrame(Event &Current) -> Net::awaitable<bool>
    {
        const auto FrameLimit = static_cast<std::size_t>(Session_->PeerMaxFrameSize());
        auto Writable = Session_->WritableBytes(Current.StreamId);
        if (Writable == 0)
        {
            const auto Flushed = co_await FlushBatch();
            if (!Flushed)
            {
                co_return false;
            }
            using Net::experimental::awaitable_operators::operator||;
            boost::system::error_code WakeError;
            auto Ready = Session_->AwaitWritable(Current.StreamId, 1U);
            auto Wake = Wake_->async_receive(Net::redirect_error(Net::use_awaitable, WakeError));
            const auto Result = co_await (std::move(Ready) || std::move(Wake));
            if (Result.index() == 1)
            {
                if (WakeError)
                {
                    RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(WakeError)));
                    co_return false;
                }
                co_return true;
            }
            if (!std::get<0>(Result))
            {
                RecordFailure(std::get<0>(Result).error());
                co_return false;
            }
            Writable = Session_->WritableBytes(Current.StreamId);
            if (Writable == 0)
            {
                co_return true;
            }
        }
        const auto Count =
            (std::min)((std::min)(Writable, FrameLimit), Current.Payload.size() - Current.Offset);
        const auto Status = Session_->AppendData(Current.StreamId,
            std::span<const std::byte>(Current.Payload).subspan(Current.Offset, Count), false, Batch_);
        if (Status != SubmitDataStatus::Accepted)
        {
            const auto Code = Status == SubmitDataStatus::Closed
                ? Prism::Fault::Code::ConnectionAborted
                : Prism::Fault::Code::InvalidArgument;
            RecordFailure({Code});
            co_return false;
        }
        Current.Offset += Count;
        // 同步 plane 写在热路径内联完成不挂起：装配循环必须让出 executor，
        // 否则写协程独霸串行域，读 driver 无法运行处理 WINDOW_UPDATE，信用永远不来。
        co_await Net::post(Session_->Executor(), Net::use_awaitable);
        if (Batch_.size() >= FlushThreshold)
        {
            const auto Flushed = co_await FlushBatch();
            if (!Flushed)
            {
                co_return false;
            }
        }
        co_return true;
    }

    auto WirePump::RunWriter() -> Net::awaitable<void>
    {
        while (true)
        {
            if (FirstFailure_.Failed())
            {
                while (!Events_.empty())
                {
                    auto Front = std::move(Events_.front());
                    Events_.pop_front();
                    if (Front->Done)
                    {
                        (void)Front->Done->try_send(boost::system::error_code{}, FirstFailure_);
                    }
                }
                co_return;
            }
            if (Events_.empty())
            {
                if (Closed_)
                {
                    const auto Flushed = co_await FlushBatch();
                    if (!Flushed)
                    {
                        RecordFailure(Flushed.error());
                    }
                    co_return;
                }
                if (!Batch_.empty())
                {
                    const auto Flushed = co_await FlushBatch();
                    if (!Flushed)
                    {
                        RecordFailure(Flushed.error());
                        continue;
                    }
                }
                else if (!ControlBatch_.empty())
                {
                    const auto ControlFlushed = co_await FlushControlBatch();
                    if (!ControlFlushed)
                    {
                        RecordFailure(ControlFlushed.error());
                        continue;
                    }
                }
                boost::system::error_code Error;
                co_await Wake_->async_receive(Net::redirect_error(Net::use_awaitable, Error));
                continue;
            }
            auto Current = std::move(Events_.front());
            Events_.pop_front();
            switch (Current->Kind)
            {
            case EventKind::Data:
            {
                bool Failed = false;
                while (Current->Offset < Current->Payload.size())
                {
                    if (FirstFailure_.Failed() || Closed_)
                    {
                        const auto Failure = FirstFailure_.Failed()
                            ? FirstFailure_
                            : Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted};
                        if (Current->Done)
                        {
                            (void)Current->Done->try_send(boost::system::error_code{}, Failure);
                        }
                        Failed = true;
                        break;
                    }
                    const auto Progress = co_await AssembleDataFrame(*Current);
                    if (!Progress)
                    {
                        if (Current->Done)
                        {
                            const auto Failure = FirstFailure_.Failed()
                                ? FirstFailure_
                                : Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted};
                            (void)Current->Done->try_send(boost::system::error_code{}, Failure);
                        }
                        Failed = true;
                        break;
                    }
                }
                if (Failed)
                {
                    break;
                }
                // DATA 已全部移入泵的批次；调用方可归还输入，物理冲刷由泵负责。
                if (Current->Done)
                {
                    (void)Current->Done->try_send(boost::system::error_code{}, Prism::Fault::Failure{});
                }
                if (Batch_.size() >= FlushThreshold || Events_.empty())
                {
                    const auto Flushed = co_await FlushBatch();
                    if (!Flushed)
                    {
                        RecordFailure(Flushed.error());
                        break;
                    }
                }
                break;
            }
            case EventKind::Control:
            {
                // 保序控制帧（gRPC trailers 等）：预编码字节直接进批次尾部，
                // 不经过 TxBuffer，次序天然排在已装配 DATA 之后。
                Batch_.insert(Batch_.end(), Current->Payload.begin(), Current->Payload.end());
                const auto Flushed = co_await FlushBatch();
                if (Current->Done)
                {
                    (void)Current->Done->try_send(boost::system::error_code{},
                        Flushed ? Prism::Fault::Failure{} : Flushed.error());
                }
                if (!Flushed)
                {
                    RecordFailure(Flushed.error());
                }
                break;
            }
            case EventKind::EndStream:
            {
                        const auto Status =
                    Session_->AppendData(Current->StreamId, {}, true, Batch_);
                if (Status != SubmitDataStatus::Accepted)
                {
                    const auto Code = Status == SubmitDataStatus::Closed
                        ? Prism::Fault::Code::ConnectionAborted
                        : Prism::Fault::Code::InvalidArgument;
                    if (Current->Done)
                    {
                        (void)Current->Done->try_send(boost::system::error_code{},
                            Prism::Fault::Failure{Code});
                    }
                    RecordFailure({Code});
                    break;
                }
                const auto Flushed = co_await FlushBatch();
                if (Current->Done)
                {
                    (void)Current->Done->try_send(boost::system::error_code{},
                        Flushed ? Prism::Fault::Failure{} : Flushed.error());
                }
                if (!Flushed)
                {
                    RecordFailure(Flushed.error());
                }
                break;
            }
            case EventKind::Shutdown:
            {
                const auto Flushed = co_await FlushBatch();
                Prism::Fault::Failure Failure = Flushed ? Prism::Fault::Failure{} : Flushed.error();
                if (Failure.Succeeded())
                {
                    if (auto *Plane = Takeover_.Plane())
                    {
                        const auto Shutdown = co_await Plane->ShutdownWrite();
                        if (!Shutdown)
                        {
                            Failure = Shutdown.error();
                        }
                    }
                    else if (Carrier_)
                    {
                        const auto Shutdown = co_await Carrier_->WriteShutdown();
                        if (!Shutdown)
                        {
                            Failure = Shutdown.error();
                        }
                    }
                }
                if (Current->Done)
                {
                    (void)Current->Done->try_send(boost::system::error_code{}, Failure);
                }
                if (Failure.Failed())
                {
                    RecordFailure(Failure);
                }
                break;
            }
            }
        }
    }

} // namespace Prism::Http2::Detail
