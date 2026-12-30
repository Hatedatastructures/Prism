/**
 * @file WriteQueue.cpp
 * @brief XHTTP Stream-one 写队列实现。
 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Protocols/Xhttp/StreamIo/WriteQueue.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <exception>
#include <memory>
#include <new>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail::Detail
{
    WriteQueue::WriteQueue(Net::any_io_executor Executor, WriteCallback Write, FinishCallback Finish)
        : Ex_(std::move(Executor)), Write_(std::move(Write)), Finish_(std::move(Finish)),
          Idle_(std::make_shared<IdleChannel>(Ex_, 1))
    {
    }

    [[nodiscard]] auto WriteQueue::Write(std::span<const std::byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        if (Data.empty())
            co_return Prism::IoResult{};
        if (Closed_ || Finished_ || !Write_)
            co_return Prism::IoResult{0, NotConnected()};
        if (StreamId_ < 0)
        {
            if (Data.size() > MaxPreBindPendingBytes ||
                Pending_.size() > MaxPreBindPendingBytes - Data.size())
            {
                co_return Prism::IoResult{0, Prism::Fault::Failure{Prism::Fault::Code::OversizedMsg}};
            }
            try
            {
                Pending_.insert(Pending_.end(), Data.begin(), Data.end());
            }
            catch (const std::bad_alloc&)
            {
                co_return Prism::IoResult{0, ExceptionFailure()};
            }
            co_return Prism::IoResult{Data.size(), {}};
        }
        WriteCommand Command{StreamId_, Data, false, true};
        if (CanWriteDirect())
            co_return co_await WriteDirect(Command);
        co_return co_await Enqueue(Command);
    }

    [[nodiscard]] auto WriteQueue::Finish()
        -> Net::awaitable<WriteResult>
    {
        if (Closed_ || Finished_ || !Finish_)
            co_return std::unexpected(NotConnected());
        Finished_ = true;
        if (StreamId_ < 0)
        {
            PendingFinish_ = true;
            co_return WriteResult{};
        }
        const auto Result = co_await Enqueue(WriteCommand{StreamId_, {}, true, true});
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return WriteResult{};
    }

    void WriteQueue::BindStream(std::int32_t StreamId, FailureCallback Failure)
    {
        if (Closed_ || StreamId_ >= 0)
            return;
        StreamId_ = StreamId;
        Failure_ = std::move(Failure);
        if (!Pending_.empty())
        {
            auto Pending = std::move(Pending_);
            QueueWrite(QueuedWrite{StreamId_, std::move(Pending), false, {}});
        }
        if (PendingFinish_)
        {
            PendingFinish_ = false;
            if (!Closed_)
                QueueWrite(QueuedWrite{StreamId_, {}, true, {}});
        }
    }

    void WriteQueue::Close()
    {
        if (!Closed_)
        {
            Closed_ = true;
            std::vector<std::byte>{}.swap(Pending_);
            PendingFinish_ = false;
            FailQueued(NotConnected());
        }
        if (!WriterRunning_)
            DirectCompletion_.reset();
        RefreshRetired();
        NotifyIdle();
    }

    [[nodiscard]] auto WriteQueue::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Close();
        while (!IsRetired())
        {
            Idle_->reset();
            if (IsRetired())
                break;
            boost::system::error_code Error;
            co_await Idle_->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        const auto Failure = FirstFailure_.Load();
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    [[nodiscard]] auto WriteQueue::IsRetired() const noexcept
        -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    WriteQueue::WriteRequest::WriteRequest(Net::any_io_executor Executor, WriteCommand Command)
        : StreamId(Command.StreamId), Data(Command.Data.begin(), Command.Data.end()),
          EndStream(Command.EndStream)
    {
        if (Command.AwaitCompletion)
            Done = std::make_shared<CompletionChannel>(std::move(Executor), 1);
    }

    [[nodiscard]] auto WriteQueue::NotConnected() noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected));
    }

    [[nodiscard]] auto WriteQueue::ExceptionFailure() noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
    }

    [[nodiscard]] auto WriteQueue::CanWriteDirect() const noexcept
        -> bool
    {
        return !WriterRunning_ && WriteQueue_.empty();
    }

    [[nodiscard]] auto WriteQueue::Enqueue(WriteCommand Command)
        -> Net::awaitable<Prism::IoResult>
    {
        std::shared_ptr<WriteRequest> Request;
        try
        {
            Request = std::make_shared<WriteRequest>(Ex_, Command);
            WriteQueue_.push_back(Request);
            StartWriter();
        }
        catch (const std::bad_alloc&)
        {
            const auto Failure = ExceptionFailure();
            if (Request && Request->Done)
                (void)Request->Done->try_send(boost::system::error_code{}, 0, Failure);
            FailQueued(Failure);
            Closed_ = true;
            NotifyFailure(Failure);
            RefreshRetired();
            NotifyIdle();
            co_return Prism::IoResult{0, Failure};
        }
        if (!Request->Done)
            co_return Prism::IoResult{Command.Data.size(), {}};
        boost::system::error_code WaitError;
        const auto [Written, Failure] =
            co_await Request->Done->async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
        if (WaitError)
            co_return Prism::IoResult{0, Prism::Fault::FromNative(static_cast<std::error_code>(WaitError))};
        co_return Prism::IoResult{Written, Failure};
    }

    auto WriteQueue::RunDirectWriter(WriteCommand Command, std::shared_ptr<CompletionChannel> Completion)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        Prism::IoResult Result{0, NotConnected()};
        try
        {
            if (!Closed_ && Write_)
                Result = co_await Write_(Command.StreamId, Command.Data);
        }
        catch (...)
        {
            Result.Failure = ExceptionFailure();
        }
        (void)Completion->try_send(boost::system::error_code{}, Result.Bytes, Result.Failure);
    }

    [[nodiscard]] auto WriteQueue::CompleteDirectWrite(const std::size_t Written,
        const Prism::Fault::Failure PhysicalFailure)
        -> Prism::IoResult
    {
        WriterRunning_ = false;
        if (!PhysicalFailure.Failed())
        {
            try
            {
                StartWriter();
            }
            catch (...)
            {
                const auto Failure = ExceptionFailure();
                Closed_ = true;
                FailQueued(Failure);
                NotifyFailure(Failure);
                RefreshRetired();
                NotifyIdle();
                return Prism::IoResult{Written, Failure};
            }
        }
        if (PhysicalFailure.Failed())
        {
            Closed_ = true;
            FailQueued(PhysicalFailure);
            NotifyFailure(PhysicalFailure);
            RefreshRetired();
            NotifyIdle();
            return Prism::IoResult{Written, PhysicalFailure};
        }
        RefreshRetired();
        NotifyIdle();
        return Prism::IoResult{Written, {}};
    }

    [[nodiscard]] auto WriteQueue::WriteDirect(WriteCommand Command)
        -> Net::awaitable<Prism::IoResult>
    {
        const auto ParentCancellation = co_await Net::this_coro::cancellation_state;
        WriterRunning_ = true;
        // 无父取消槽连接时直接内联调用写回调，消除每次写入的 co_spawn 协程帧与完成通道开销。
        if (!ParentCancellation.slot().is_connected())
        {
            Prism::IoResult DirectResult{0, NotConnected()};
            try
            {
                if (!Closed_ && Write_)
                    DirectResult = co_await Write_(Command.StreamId, Command.Data);
            }
            catch (...)
            {
                DirectResult.Failure = ExceptionFailure();
            }
            co_return CompleteDirectWrite(DirectResult.Bytes, DirectResult.Failure);
        }

        std::shared_ptr<CompletionChannel> Completion;
        try
        {
            if (DirectCompletion_ && DirectCompletion_.use_count() == 1 && DirectCompletion_->is_open())
            {
                DirectCompletion_->reset();
                Completion = DirectCompletion_;
            }
            else
            {
                Completion = std::make_shared<CompletionChannel>(Ex_, 1);
                DirectCompletion_ = Completion;
            }
        }
        catch (...)
        {
            co_return CompleteDirectWrite(0U, ExceptionFailure());
        }

        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(
                Ex_, [Self, Command, Completion]() -> Net::awaitable<void>
                { return Self->RunDirectWriter(Command, Completion); },
                [Completion](std::exception_ptr Exception)
                {
                    if (Exception)
                    {
                        (void)Completion->try_send(boost::system::error_code{}, 0,
                            Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception)));
                    }
                });
        }
        catch (...)
        {
            co_return CompleteDirectWrite(0U, ExceptionFailure());
        }

        (void)co_await Net::this_coro::throw_if_cancelled(false);
        Net::cancellation_signal Shield;
        boost::system::error_code WaitError;
        const auto [Written, PhysicalFailure] = co_await Completion->async_receive(
            Net::bind_cancellation_slot(Shield.slot(), Net::redirect_error(Net::use_awaitable, WaitError)));
        if (WaitError)
        {
            co_return CompleteDirectWrite(0U, Prism::Fault::FromNative(static_cast<std::error_code>(WaitError)));
        }
        auto Result = CompleteDirectWrite(Written, PhysicalFailure);
        if (!Result.Failure.Failed() && ParentCancellation.cancelled() != Net::cancellation_type::none)
            Result.Failure = {Prism::Fault::Code::Canceled};
        co_return Result;
    }

    void WriteQueue::QueueWrite(QueuedWrite Value)
    {
        try
        {
            auto Request = std::make_shared<WriteRequest>(Ex_,
                WriteCommand{Value.StreamId, Value.Data, Value.EndStream, false});
            Request->Done = std::move(Value.Completion);
            WriteQueue_.push_back(std::move(Request));
            StartWriter();
        }
        catch (const std::bad_alloc&)
        {
            const auto Failure = ExceptionFailure();
            FailQueued(Failure);
            Closed_ = true;
            NotifyFailure(Failure);
            RefreshRetired();
            NotifyIdle();
        }
    }

    void WriteQueue::StartWriter()
    {
        if (WriterRunning_ || Closed_ || WriteQueue_.empty())
            return;
        WriterRunning_ = true;
        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(
                Ex_, [Self]() -> Net::awaitable<void> { return Self->WriteLoop(); },
                [Self](std::exception_ptr Exception) { Self->CompleteWriteLoop(std::move(Exception)); });
        }
        catch (const std::bad_alloc&)
        {
            WriterRunning_ = false;
            throw;
        }
    }

    void WriteQueue::FailQueued(Prism::Fault::Failure Failure)
    {
        while (!WriteQueue_.empty())
        {
            auto Request = std::move(WriteQueue_.front());
            WriteQueue_.pop_front();
            if (Request->Done)
                (void)Request->Done->try_send(boost::system::error_code{}, 0, Failure);
        }
    }

    void WriteQueue::NotifyFailure(Prism::Fault::Failure Failure) noexcept
    {
        if (!Failure.Failed())
            return;
        (void)FirstFailure_.TrySet(Failure);
        if (!Failure_)
            return;
        auto Callback = std::move(Failure_);
        try
        {
            Callback(Failure);
        }
        catch (...)
        {
            (void)FirstFailure_.TrySet(
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
        }
    }

    auto WriteQueue::WriteLoop()
        -> Net::awaitable<void>
    {
        while (!WriteQueue_.empty())
        {
            auto Request = std::move(WriteQueue_.front());
            WriteQueue_.pop_front();
            ActiveRequest_ = Request;
            Prism::Fault::Failure Failure;
            std::size_t Written = 0;
            if (!Closed_ && Request->EndStream)
            {
                if (Finish_)
                {
                    const auto Result = co_await Finish_(Request->StreamId);
                    if (!Result)
                        Failure = Result.error();
                }
                else
                {
                    Failure = NotConnected();
                }
            }
            else if (!Closed_ && Write_ && !Request->EndStream)
            {
                const auto Result =
                    co_await Write_(Request->StreamId, std::span<const std::byte>(Request->Data));
                Failure = Result.Failure;
                Written = Result.Bytes;
            }
            else
            {
                Failure = NotConnected();
            }
            if (Request->Done)
                (void)Request->Done->try_send(boost::system::error_code{}, Written, Failure);
            ActiveRequest_.reset();
            if (!Failure.Failed())
                continue;
            Closed_ = true;
            FailQueued(Failure);
            NotifyFailure(Failure);
            break;
        }
        co_return;
    }

    auto WriteQueue::CompleteWriteLoop(std::exception_ptr Exception) noexcept
        -> void
    {
        if (Exception)
        {
            const auto Failure = Prism::Contract::InboundAdmission::ExceptionFailure(std::move(Exception));
            if (ActiveRequest_ && ActiveRequest_->Done)
                (void)ActiveRequest_->Done->try_send(boost::system::error_code{}, 0, Failure);
            ActiveRequest_.reset();
            Closed_ = true;
            FailQueued(Failure);
            NotifyFailure(Failure);
        }
        WriterRunning_ = false;
        if (!Closed_ && !WriteQueue_.empty())
        {
            try
            {
                StartWriter();
            }
            catch (...)
            {
                const auto Failure = ExceptionFailure();
                Closed_ = true;
                FailQueued(Failure);
                NotifyFailure(Failure);
            }
        }
        RefreshRetired();
        NotifyIdle();
    }

    auto WriteQueue::RefreshRetired() noexcept
        -> void
    {
        Retired_.store(Closed_ && Pending_.empty() && !WriterRunning_ && WriteQueue_.empty() &&
                !ActiveRequest_,
            std::memory_order_release);
    }

    auto WriteQueue::NotifyIdle() noexcept
        -> void
    {
        (void)Idle_->try_send(boost::system::error_code{});
    }
} // namespace Prism::Xhttp::Detail::Detail
