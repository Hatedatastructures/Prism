/**
 * @file WirePump.cpp
 * @brief HTTP/2 数据和控制帧写泵实现。
 */
#include <Prism/Protocols/Http/V2/Detail/WirePump.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <limits>
#include <system_error>
#include <utility>

namespace Prism::Http2::Detail
{
    WirePump::WirePump(std::shared_ptr<Prism::Transport::ByteStream> Endpoint, SharedH2Session Session,
        FailureCallback OnFailure)
        : Endpoint_(std::move(Endpoint)), Session_(std::move(Session)), OnFailure_(std::move(OnFailure))
    {
    }

    auto WirePump::CloseFailure() const noexcept
        -> Prism::Fault::Failure
    {
        return FirstFailure_;
    }

    auto WirePump::RecordFailure(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (!Failure.Failed())
        {
            return;
        }
        if (FirstFailure_.Succeeded())
        {
            FirstFailure_ = Failure;
        }
        Closed_ = true;
        if (Wake_)
        {
            (void)Wake_->try_send(boost::system::error_code{});
        }
        if (FailureNotified_ || !OnFailure_)
        {
            return;
        }
        FailureNotified_ = true;
        auto Callback = std::move(OnFailure_);
        try
        {
            Callback(FirstFailure_);
        }
        catch (...)
        {
        }
    }

    auto WirePump::WithinBudget(std::size_t Additional, const std::size_t Limit) const noexcept
        -> bool
    {
        const auto QueuedBytes = EventBytes_;
        const auto BatchBytes = Batch_.size();
        const auto ControlBytes = ControlBatch_.size();
        const auto InflightBytes = Inflight_.size();
        std::size_t PendingBytes = 0U;
        if (Session_)
        {
            PendingBytes = Session_->PendingOutputBytes();
        }
        const std::size_t Values[]{QueuedBytes, BatchBytes, ControlBytes, InflightBytes, PendingBytes, 24U};
        for (const auto Value : Values)
        {
            if (Value > Limit || Additional > Limit - Value)
                return false;
            Additional += Value;
        }
        return true;
    }

    auto WirePump::RejectOverBudget() noexcept
        -> Prism::Fault::Failure
    {
        RecordFailure({Prism::Fault::Code::ResourceUnavailable});
        return FirstFailure_;
    }

    auto WirePump::FailOutstanding(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (FirstFailure_.Failed())
            Failure = FirstFailure_;
        CompleteEvent(Current_, Failure);
        while (!Events_.empty())
        {
            auto Item = std::move(Events_.front());
            Events_.pop_front();
            CompleteEvent(Item, Failure);
        }
    }

    auto WirePump::Plane() noexcept
        -> Prism::Transport::ByteStream*
    {
        return Endpoint_.get();
    }

    auto WirePump::Close() noexcept
        -> void
    {
        Closed_ = true;
        if (Wake_)
        {
            (void)Wake_->try_send(boost::system::error_code{});
        }
    }

    auto WirePump::NotifyInputClosed(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (InputClosed_)
            return;
        InputClosed_ = true;
        if (Failure.Failed())
        {
            InputFailure_ = Failure;
        }
        else
        {
            InputFailure_ = {Prism::Fault::Code::Eof};
        }
        if (Wake_)
            (void)Wake_->try_send(boost::system::error_code{});
    }

    auto WirePump::CancelPending() noexcept
        -> bool
    {
        // 在途冲刷批次同样构成未完成写：仅控制帧或已移交批次正在被物理写出时，
        // 不请求下层取消会让挂起写永远无法完成，写泵随之无法退休。
        const bool Idle =
            !Current_ && Events_.empty() && Batch_.empty() && ControlBatch_.empty() && Inflight_.empty();
        if (Closed_ || FirstFailure_.Failed() || Idle)
            return false;
        FirstFailure_ = {Prism::Fault::Code::Canceled};
        Closed_ = true;
        if (Wake_)
            (void)Wake_->try_send(boost::system::error_code{});
        return true;
    }

    auto WirePump::IsRetired() const noexcept
        -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    auto WirePump::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        // 退休屏障不能被调用方取消提前解除；写协程仍持有 传输 与批次。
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
            const auto Idle = Idle_;
            co_await Idle->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error && !IsRetired())
            {
                RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
        if (FirstFailure_.Failed())
        {
            co_return std::unexpected(FirstFailure_);
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto WirePump::PostEvent(std::shared_ptr<Event> Value)
        -> WriteResult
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
        auto PendingCount = Events_.size();
        if (Current_)
        {
            ++PendingCount;
        }
        if (PendingCount >= EventLimit ||
            !WithinBudget(Value->Reservation, WireBudget - ControlReserve - FrameReserve))
        {
            return std::unexpected(RejectOverBudget());
        }
        try
        {
            Events_.push_back(Value);
            EventBytes_ += Value->Reservation;
        }
        catch (...)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            RecordFailure(Failure);
            return std::unexpected(Failure);
        }
        StartWriter();
        if (FirstFailure_.Failed())
            return std::unexpected(FirstFailure_);
        if (Wake_)
            (void)Wake_->try_send(boost::system::error_code{});
        return WriteResult{};
    }

    auto WirePump::StartWriter() noexcept
        -> void
    {
        if (WriterStarted_ || Retired_.load(std::memory_order_acquire))
        {
            return;
        }
        try
        {
            if (!Wake_)
                Wake_ = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
                    Session_->Executor(), 1);
            auto Self = shared_from_this();
            WriterStarted_ = true;
            Net::co_spawn(
                Session_->Executor(), [Self]() -> Net::awaitable<void> { co_await Self->RunWriter(); },
                [Self](std::exception_ptr Error) noexcept { Self->RetireWriter(std::move(Error)); });
        }
        catch (...)
        {
            WriterStarted_ = false;
            RetireWriter(std::current_exception());
        }
    }

    auto WirePump::AcquireEvent(const EventKind Kind, const Net::any_io_executor& CallerExecutor)
        -> std::shared_ptr<Event>
    {
        for (auto Iterator = FreeEvents_.begin(); Iterator != FreeEvents_.end(); ++Iterator)
        {
            auto& Candidate = *Iterator;
            if (Candidate && Candidate.use_count() == 1 && Candidate->Done &&
                Candidate->Done.use_count() == 1 && Candidate->Done->is_open() &&
                Candidate->Done->get_executor() == CallerExecutor)
            {
                auto Reused = std::move(Candidate);
                FreeEvents_.erase(Iterator);
                Reused->Kind = Kind;
                Reused->StreamId = 0;
                Reused->Payload.clear();
                Reused->Borrowed = {};
                Reused->Headers.clear();
                Reused->Offset = 0;
                Reused->Reservation = 0;
                return Reused;
            }
        }
        auto Created = std::make_shared<Event>();
        Created->Kind = Kind;
        Created->Done = std::make_shared<CompletionChannel>(CallerExecutor, 1);
        return Created;
    }

    auto WirePump::RecycleEvent(std::shared_ptr<Event> Item) noexcept
        -> void
    {
        constexpr std::size_t MaxFreeEvents = 4U;
        constexpr std::size_t MaxRetainedPayloadBytes = 64U * 1024U;
        if (Closed_ || Retired_.load(std::memory_order_acquire) || FreeEvents_.size() >= MaxFreeEvents ||
            !Item || Item.use_count() != 1 || !Item->Done || Item->Done.use_count() != 1 ||
            !Item->Done->is_open())
        {
            return;
        }
        Item->Borrowed = {};
        Item->Headers.clear();
        Item->Offset = 0;
        Item->Reservation = 0;
        if (Item->Payload.capacity() > MaxRetainedPayloadBytes)
        {
            std::vector<std::byte>{}.swap(Item->Payload);
        }
        else
        {
            Item->Payload.clear();
        }
        try
        {
            FreeEvents_.push_back(std::move(Item));
        }
        catch (...)
        {
        }
    }

    auto WirePump::RetireWriter(std::exception_ptr Error) noexcept
        -> void
    {
        if (Error)
            RecordFailure(Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Error)));
        if (FirstFailure_.Failed())
            FailOutstanding(FirstFailure_);
        std::vector<std::byte>{}.swap(Batch_);
        std::vector<std::byte>{}.swap(ControlBatch_);
        std::vector<std::byte>{}.swap(Inflight_);
        FreeEvents_.clear();
        FreeEvents_.shrink_to_fit();
        Retired_.store(true, std::memory_order_release);
        if (Idle_)
            Idle_->close();
    }

    auto WirePump::WriteData(std::int32_t StreamId, std::span<const std::byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        if (Data.empty())
        {
            co_return Prism::IoResult{};
        }
        if (!WithinBudget(Data.size(), WireBudget - ControlReserve - FrameReserve))
            co_return Prism::IoResult{0, RejectOverBudget()};
        std::shared_ptr<Event> Item;
        try
        {
            Item = AcquireEvent(EventKind::Data, co_await Net::this_coro::executor);
            Item->StreamId = StreamId;
            Item->Reservation = Data.size();
            Item->Payload.assign(Data.begin(), Data.end());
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
        const auto Failure =
            co_await Item->Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return Prism::IoResult{0, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
        }
        const auto WrittenOffset = Item->Offset;
        RecycleEvent(std::move(Item));
        if (Failure.Failed())
        {
            co_return Prism::IoResult{WrittenOffset, Failure};
        }
        co_return Prism::IoResult{Data.size(), {}};
    }

    auto WirePump::WriteDataParts(std::int32_t StreamId, std::span<const std::byte> Prefix,
        std::span<const std::byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        // 正文由调用方持有到真实回执，不能因调用者取消提前解除借用。
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Prefix.empty() && Data.empty())
        {
            co_return Prism::IoResult{};
        }
        if (Data.size() > (std::numeric_limits<std::size_t>::max)() - Prefix.size())
            co_return Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}};
        if (!WithinBudget(Prefix.size(), WireBudget - ControlReserve - FrameReserve))
            co_return Prism::IoResult{0, RejectOverBudget()};
        std::shared_ptr<Event> Item;
        try
        {
            Item = AcquireEvent(EventKind::Data, co_await Net::this_coro::executor);
            Item->StreamId = StreamId;
            Item->Reservation = Prefix.size();
            Item->Payload.assign(Prefix.begin(), Prefix.end());
            Item->Borrowed = Data;
        }
        catch (...)
        {
            co_return Prism::IoResult{0,
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception())};
        }
        WriteResult Posted;
        try
        {
            Posted = PostEvent(Item);
        }
        catch (...)
        {
            Item->Borrowed = {};
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            RecordFailure(Failure);
            co_return Prism::IoResult{Item->Offset, Failure};
        }
        if (!Posted)
        {
            Item->Borrowed = {};
            co_return Prism::IoResult{Item->Offset, Posted.error()};
        }
        try
        {
            boost::system::error_code Error;
            const auto Failure =
                co_await Item->Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (!Error)
            {
                const auto WrittenOffset = Item->Offset;
                RecycleEvent(std::move(Item));
                if (Failure.Failed())
                    co_return Prism::IoResult{WrittenOffset, Failure};
                co_return Prism::IoResult{Prefix.size() + Data.size(), {}};
            }
            Item->Borrowed = {};
            const auto WaitFailure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
            RecordFailure(WaitFailure);
            co_return Prism::IoResult{Item->Offset, WaitFailure};
        }
        catch (...)
        {
            Item->Borrowed = {};
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            RecordFailure(Failure);
            co_return Prism::IoResult{Item->Offset, Failure};
        }
    }

    auto WirePump::FinishHeaders(std::int32_t StreamId, HeaderList Headers)
        -> Net::awaitable<WriteResult>
    {
        if (Headers.size() > WireBudget / sizeof(Header))
            co_return std::unexpected(RejectOverBudget());
        std::size_t Bytes = Headers.size() * sizeof(Header);
        for (const auto& Header : Headers)
        {
            if (Header.Name.size() > WireBudget - Bytes)
                co_return std::unexpected(RejectOverBudget());
            Bytes += Header.Name.size();
            if (Header.Value.size() > WireBudget - Bytes)
                co_return std::unexpected(RejectOverBudget());
            Bytes += Header.Value.size();
        }
        if (!WithinBudget(Bytes, WireBudget - ControlReserve - FrameReserve))
            co_return std::unexpected(RejectOverBudget());
        auto Item = std::make_shared<Event>();
        Item->Kind = EventKind::Headers;
        Item->StreamId = StreamId;
        Item->Reservation = Bytes;
        Item->Headers = std::move(Headers);
        Item->Done = std::make_shared<CompletionChannel>(co_await Net::this_coro::executor, 1);
        const auto Posted = PostEvent(Item);
        if (!Posted)
            co_return Posted;
        boost::system::error_code Error;
        const auto Failure =
            co_await Item->Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        co_return WriteResult{};
    }

    auto WirePump::Finish(std::int32_t StreamId)
        -> Net::awaitable<WriteResult>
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
        const auto Failure =
            co_await Item->Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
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

    auto WirePump::ShutdownWrite()
        -> Net::awaitable<WriteResult>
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
        const auto Failure =
            co_await Item->Done->async_receive(Net::redirect_error(Net::use_awaitable, Error));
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

    auto WirePump::FlushControl()
        -> Net::awaitable<WriteResult>
    {
        co_return PostControl();
    }

    auto WirePump::PostControl()
        -> WriteResult
    {
        if (Closed_)
        {
            if (FirstFailure_.Failed())
            {
                return std::unexpected(FirstFailure_);
            }
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
        }
        if (FirstFailure_.Failed())
        {
            return std::unexpected(FirstFailure_);
        }
        try
        {
            // 读 driver 永不因 wire 背压挂起：控制帧只移交进泵内控制批次并唤醒写协程。
            // 全双工紧耦合拓扑下，若读 driver 在控制直写里挂起，peer 的 WUP 停摆，
            // 两侧写协程互等信用形成结构死锁。完成语义为批次所有权移交（与 DATA 一致），
            // 物理写由泵内唯一写协程按严格优先序冲刷。
            if (Session_)
            {
                if (!WithinBudget(0, WireBudget))
                    return std::unexpected(RejectOverBudget());
                if (Session_->CollectReusable(ControlBatch_, FlushThreshold))
                {
                    StartWriter();
                    if (FirstFailure_.Failed())
                        return std::unexpected(FirstFailure_);
                    if (Wake_)
                    {
                        (void)Wake_->try_send(boost::system::error_code{});
                    }
                }
            }
        }
        catch (...)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            RecordFailure(Failure);
            return std::unexpected(Failure);
        }
        return WriteResult{};
    }

    auto WirePump::CompleteEvent(std::shared_ptr<Event>& Current, Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Current)
        {
            EventBytes_ -= Current->Reservation;
            Current->Borrowed = {};
        }
        if (Current && Current->Done)
        {
            (void)Current->Done->try_send(boost::system::error_code{}, Failure);
        }
        Current.reset();
    }

    auto WirePump::WriteWire(std::span<const std::byte> Chunk)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Endpoint_)
            co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
        co_return co_await Endpoint_->WriteSome(Chunk);
    }

    auto WirePump::FlushInflight()
        -> Net::awaitable<WriteResult>
    {
        std::size_t Offset = 0;
        std::size_t SyncWrites = 0U;
        while (Offset < Inflight_.size())
        {
            // 每次底层回执后检查停止状态：取消与成功短写交错时不得再次提交。
            if (FirstFailure_.Failed())
            {
                co_return std::unexpected(FirstFailure_);
            }
            const auto Chunk =
                std::span<const std::byte>(Inflight_.data() + Offset, Inflight_.size() - Offset);
            Prism::IoResult Written;
            if (Endpoint_ && SyncWrites < 4U)
            {
                if (const auto Sync = Endpoint_->TryWriteSomeSync(Chunk))
                {
                    Written = *Sync;
                    ++SyncWrites;
                }
                else
                {
                    SyncWrites = 0U;
                    Written = co_await WriteWire(Chunk);
                }
            }
            else
            {
                SyncWrites = 0U;
                Written = co_await WriteWire(Chunk);
            }
            if (Written.Failure.Failed())
            {
                RecordFailure(Written.Failure);
                co_return std::unexpected(Written.Failure);
            }
            if (Written.Bytes == 0 || Written.Bytes > Chunk.size())
            {
                const auto Failure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                RecordFailure(Failure);
                co_return std::unexpected(Failure);
            }
            Offset += Written.Bytes;
        }
        Inflight_.clear();
        co_return WriteResult{};
    }

    auto WirePump::FlushControlBatch()
        -> Net::awaitable<WriteResult>
    {
        if (ControlBatch_.empty())
        {
            co_return WriteResult{};
        }
        Inflight_.clear();
        Inflight_.swap(ControlBatch_);
        co_return co_await FlushInflight();
    }

    auto WirePump::FlushBatch()
        -> Net::awaitable<WriteResult>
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
        Inflight_.clear();
        Inflight_.swap(Batch_);
        co_return co_await FlushInflight();
    }

    auto WirePump::AssembleDataFrame(Event& Current)
        -> Net::awaitable<bool>
    {
        auto Writable = Session_->WritableBytes(Current.StreamId);
        if (Writable == 0)
        {
            if (!co_await FlushBatch() || FirstFailure_.Failed() || Closed_)
                co_return false;
            Writable = Session_->WritableBytes(Current.StreamId);
            if (Writable == 0 && InputClosed_)
            {
                RecordFailure(InputFailure_);
                co_return false;
            }
            if (Writable != 0)
                co_return true;
            using Net::experimental::awaitable_operators::operator||;
            boost::system::error_code WakeError;
            auto Ready = Session_->AwaitWritable(Current.StreamId, 1U);
            auto Wake = Wake_->async_receive(Net::redirect_error(Net::use_awaitable, WakeError));
            const auto Result = co_await (std::move(Ready) || std::move(Wake));
            if (FirstFailure_.Failed() || Closed_)
                co_return false;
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
                co_return true;
        }
        const auto FrameLimit =
            (std::min)(static_cast<std::size_t>(Session_->PeerMaxFrameSize()), FrameReserve - 9U);
        std::span<const std::byte> Pending;
        if (Current.Offset < Current.Payload.size())
        {
            Pending = std::span<const std::byte>(Current.Payload).subspan(Current.Offset);
        }
        else
        {
            Pending = Current.Borrowed.subspan(Current.Offset - Current.Payload.size());
        }
        auto Count = (std::min)((std::min)(Writable, FrameLimit), Pending.size());
        if (!WithinBudget(Count + 9U, WireBudget))
        {
            if (!co_await FlushBatch() || FirstFailure_.Failed() || Closed_)
                co_return false;
            Writable = Session_->WritableBytes(Current.StreamId);
            if (Writable == 0)
                co_return true;
            const auto CurrentFrameLimit =
                (std::min)(static_cast<std::size_t>(Session_->PeerMaxFrameSize()), FrameReserve - 9U);
            Count = (std::min)((std::min)(Writable, CurrentFrameLimit), Pending.size());
            if (!WithinBudget(Count + 9U, WireBudget))
            {
                (void)RejectOverBudget();
                co_return false;
            }
        }
        if (Batch_.capacity() < FlushThreshold)
        {
            Batch_.reserve(FlushThreshold);
        }
        const auto Status = Session_->AppendData({Current.StreamId, Pending.first(Count), false}, Batch_);
        if (Status == SubmitDataStatus::Blocked)
        {
            // 即使控制状态暂时与快照不一致，也要让读驱动有机会处理信用更新。
            co_await Net::post(Session_->Executor(), Net::use_awaitable);
            co_return true;
        }
        if (Status != SubmitDataStatus::Accepted)
        {
            auto Code = Prism::Fault::Code::InvalidArgument;
            if (Status == SubmitDataStatus::Closed)
                Code = Prism::Fault::Code::ConnectionAborted;
            RecordFailure({Code});
            co_return false;
        }
        Current.Offset += Count;
        YieldBytes_ += Count;
        if (Batch_.size() >= FlushThreshold && !co_await FlushBatch())
            co_return false;
        constexpr std::size_t YieldBudgetBytes = 256U * 1024U;
        if (YieldBytes_ >= YieldBudgetBytes)
        {
            YieldBytes_ = 0U;
            co_await Net::post(Session_->Executor(), Net::use_awaitable);
        }
        co_return true;
    }

    auto WirePump::RunDataEvent()
        -> Net::awaitable<WriteResult>
    {
        while (Current_->Offset < Current_->Payload.size() + Current_->Borrowed.size())
        {
            if (FirstFailure_.Failed() || Closed_)
            {
                auto Failure = Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted};
                if (FirstFailure_.Failed())
                {
                    Failure = FirstFailure_;
                }
                co_return std::unexpected(Failure);
            }
            if (!co_await AssembleDataFrame(*Current_))
            {
                auto Failure = Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted};
                if (FirstFailure_.Failed())
                {
                    Failure = FirstFailure_;
                }
                co_return std::unexpected(Failure);
            }
        }
        if (FirstFailure_.Failed() || Closed_)
        {
            auto Failure = Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted};
            if (FirstFailure_.Failed())
            {
                Failure = FirstFailure_;
            }
            co_return std::unexpected(Failure);
        }
        // 普通 DATA 的回执表示所有权已移交，不等待下层物理写。
        CompleteEvent(Current_, {});
        if (Batch_.size() >= FlushThreshold || Events_.empty())
            co_return co_await FlushBatch();
        co_return WriteResult{};
    }

    auto WirePump::RunHeadersEvent()
        -> Net::awaitable<WriteResult>
    {
        // 先收集既有控制帧，随后提交 trailers，避免提前封止仍在排队的 DATA。
        const auto Control = PostControl();
        if (!Control)
            co_return Control;
        const auto Submitted = Session_->SubmitHeaders(Current_->StreamId, Current_->Headers, true);
        if (!Submitted)
            co_return Submitted;
        if (!WithinBudget(0, WireBudget))
            co_return std::unexpected(RejectOverBudget());
        (void)Session_->Collect(Batch_);
        co_return co_await FlushBatch();
    }

    auto WirePump::RunEvent()
        -> Net::awaitable<WriteResult>
    {
        switch (Current_->Kind)
        {
        case EventKind::Data:
            co_return co_await RunDataEvent();
        case EventKind::Headers:
            co_return co_await RunHeadersEvent();
        case EventKind::EndStream: {
            if (!WithinBudget(9U, WireBudget))
                co_return std::unexpected(RejectOverBudget());
            const auto Status = Session_->AppendData({Current_->StreamId, {}, true}, Batch_);
            if (Status != SubmitDataStatus::Accepted)
            {
                auto Code = Prism::Fault::Code::InvalidArgument;
                if (Status == SubmitDataStatus::Closed)
                {
                    Code = Prism::Fault::Code::ConnectionAborted;
                }
                co_return std::unexpected(Prism::Fault::Failure{Code});
            }
            co_return co_await FlushBatch();
        }
        case EventKind::Shutdown: {
            const auto Flushed = co_await FlushBatch();
            if (!Flushed)
                co_return Flushed;
            if (!Endpoint_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            co_return co_await Endpoint_->ShutdownWrite();
        }
        }
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
    }

    auto WirePump::RunWriter()
        -> Net::awaitable<void>
    {
        while (true)
        {
            if (FirstFailure_.Failed())
            {
                FailOutstanding(FirstFailure_);
                co_return;
            }
            if (!Events_.empty())
            {
                Current_ = std::move(Events_.front());
                Events_.pop_front();
                const auto Result = co_await RunEvent();
                Prism::Fault::Failure Failure;
                if (FirstFailure_.Failed())
                {
                    Failure = FirstFailure_;
                }
                else if (!Result)
                {
                    Failure = Result.error();
                }
                CompleteEvent(Current_, Failure);
                if (Failure.Failed())
                    RecordFailure(Failure);
                continue;
            }
            if (!Batch_.empty() || !ControlBatch_.empty())
            {
                const auto Flushed = co_await FlushBatch();
                if (!Flushed)
                    RecordFailure(Flushed.error());
                continue;
            }
            if (Closed_)
                co_return;
            boost::system::error_code Error;
            co_await Wake_->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
    }

} // namespace Prism::Http2::Detail
