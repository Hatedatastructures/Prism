/** @file DataPlaneWriter.cpp @brief 有界预约、顺序写入及写方向封止。 */
#include <Prism/Transport/DataPlaneWriter.hpp>

#include <Prism/Foundation/Fault/FailureState.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <deque>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace Prism::Transport
{
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    struct DataPlaneWriter::Entry final
    {
        Entry(Net::any_io_executor Executor, std::uint64_t Number, std::size_t Size, std::size_t Charge)
            : Ready(std::move(Executor), 1), Sequence(Number), Bytes(Size), Reserved(Charge) {}
        Signal Ready;
        std::uint64_t Sequence;
        std::size_t Bytes;
        std::size_t Reserved;
        bool Started{false}, Released{false};
    };

    struct DataPlaneWriter::State final
    {
        static constexpr std::size_t Storage = 68U * 1024U, Record = 16U * 1024U, Overhead = 256U;
        static constexpr std::size_t Capacity = 64;
        State(std::shared_ptr<IByteStream> Value, std::size_t Limit)
            : Stream(std::move(Value)), Executor(Stream->Executor()), FinishChanged(Executor, 1),
              DrainChanged(Executor, 1), Budget(Limit), Used(Storage) {}

        [[nodiscard]] auto OnExecutor() const noexcept -> bool
        {
            const auto* Strand = Executor.target<Net::strand<Net::any_io_executor>>();
            if (Strand) return Strand->running_in_this_thread();
            const auto* ContextStrand = Executor.target<Net::strand<Net::io_context::executor_type>>();
            return ContextStrand && ContextStrand->running_in_this_thread();
        }
        auto Send(Signal& Target) noexcept -> void
        {
            try { (void)Target.try_send(boost::system::error_code{}); }
            catch (...)
            {
                Failure.Record({Fault::Code::Blocked});
                try { Target.close(); } catch (...) {}
            }
        }
        auto Notify() noexcept -> void
        {
            if (!Queue.empty()) Send(Queue.front()->Ready);
            Send(FinishChanged);
            Send(DrainChanged);
        }
        auto Release(const std::shared_ptr<Entry>& Value) noexcept -> void
        {
            if (!OnExecutor()) { Failure.Record({Fault::Code::Blocked}); return; }
            if (Value->Released) return;
            const auto Position = std::find(Queue.begin(), Queue.end(), Value);
            if (Position == Queue.end()) { Failure.Record({Fault::Code::Blocked}); return; }
            Used -= Value->Reserved;
            Value->Released = true;
            Queue.erase(Position);
            Notify();
        }
        auto Close(Fault::Failure Reason) noexcept -> void
        {
            if (!OnExecutor()) { Failure.Record({Fault::Code::Blocked}); return; }
            if (Reason.Succeeded()) Reason = {Fault::Code::Canceled};
            Failure.Record(Reason);
            Sealed = true;
            for (auto It = Queue.begin(); It != Queue.end();)
            {
                auto Value = *It;
                Send(Value->Ready);
                if (Value->Started) { ++It; continue; }
                Used -= Value->Reserved;
                Value->Released = true;
                It = Queue.erase(It);
            }
            Notify();
        }
        std::shared_ptr<IByteStream> Stream;
        Net::any_io_executor Executor;
        Signal FinishChanged, DrainChanged;
        std::deque<std::shared_ptr<Entry>> Queue;
        std::size_t Budget, Used;
        std::uint64_t Next{1};
        Fault::FailureState Failure;
        bool Sealed{false}, FinishRequested{false}, FinishBusy{false}, Finished{false}, DrainBusy{false};
    };

    DataPlaneWriter::Reservation::Reservation(std::shared_ptr<State> Owner, std::shared_ptr<Entry> Value) noexcept
        : Owner_(std::move(Owner)), Entry_(std::move(Value)) {}
    DataPlaneWriter::Reservation::Reservation(Reservation&& Other) noexcept = default;
    auto DataPlaneWriter::Reservation::operator=(Reservation&& Other) noexcept -> Reservation&
    {
        if (this != &Other) { Reset(); Owner_ = std::move(Other.Owner_); Entry_ = std::move(Other.Entry_); }
        return *this;
    }
    DataPlaneWriter::Reservation::~Reservation() { Reset(); }
    auto DataPlaneWriter::Reservation::Reset() noexcept -> void
    {
        if (Owner_ && Entry_) Owner_->Release(Entry_);
        Entry_.reset();
        Owner_.reset();
    }

    DataPlaneWriter::DataPlaneWriter(std::shared_ptr<IByteStream> Stream, std::size_t Budget)
    {
        if (!Stream || Budget < State::Storage) throw std::invalid_argument("invalid data plane budget");
        State_ = std::make_shared<State>(std::move(Stream), Budget);
    }

    auto DataPlaneWriter::Reserve(std::size_t Bytes) -> std::expected<Reservation, Fault::Failure>
    {
        auto Owner = State_;
        if (!Owner->OnExecutor()) return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (const auto Failure = Owner->Failure.Load(); Failure.Failed()) return std::unexpected(Failure);
        if (Owner->Sealed) return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        if (Owner->Queue.size() >= State::Capacity || Owner->Next == (std::numeric_limits<std::uint64_t>::max)())
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        const auto Records = Bytes / State::Record + (Bytes % State::Record != 0);
        if (Records > ((std::numeric_limits<std::size_t>::max)() - Bytes) / State::Overhead)
            return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg});
        const auto Charge = Bytes + Records * State::Overhead;
        if (Charge > Owner->Budget - Owner->Used)
            return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
        try
        {
            auto Value = std::make_shared<Entry>(Owner->Executor, Owner->Next, Bytes, Charge);
            Owner->Queue.push_back(Value);
            ++Owner->Next;
            Owner->Used += Charge;
            return Reservation(std::move(Owner), std::move(Value));
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (const boost::system::system_error& Error)
        {
            return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            return std::unexpected(Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            return std::unexpected(Fault::Failure{Fault::Code::IoError});
        }
    }

    auto DataPlaneWriter::Commit(Reservation Ticket, std::span<const std::byte> Buffer)
        -> Net::awaitable<WriteReceipt>
    {
        return CommitState(State_, std::move(Ticket), Buffer);
    }

    auto DataPlaneWriter::CommitState(std::shared_ptr<State> Owner, Reservation Ticket,
        std::span<const std::byte> Buffer) -> Net::awaitable<WriteReceipt>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        auto Value = Ticket.Entry_;
        if (!Owner || Owner != Ticket.Owner_ || !Value || !Owner->OnExecutor() || Buffer.size() != Value->Bytes)
            co_return WriteReceipt{0, {0, {Fault::Code::InvalidArgument}}};
        const auto Sequence = Value->Sequence;
        if (Value->Released)
            co_return WriteReceipt{Sequence, {0, Owner->Failure.Load()}};
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return WriteReceipt{Sequence, {0, {Fault::Code::Canceled}}};
        Value->Started = true;
        while (!Value->Released && Owner->Failure.Load().Succeeded() && Owner->Queue.front() != Value)
        {
            boost::system::error_code Error;
            co_await Value->Ready.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                auto Failure = Owner->Failure.Load();
                if (!Failure.Failed()) Failure = Fault::FromNative(static_cast<std::error_code>(Error));
                co_return WriteReceipt{Sequence, {0, Failure}};
            }
        }
        if (const auto Failure = Owner->Failure.Load(); Failure.Failed())
            co_return WriteReceipt{Sequence, {0, Failure}};
        try
        {
            auto Result = co_await Owner->Stream->WriteSome(Buffer);
            if (Result.Failure.Failed()) Owner->Close(Result.Failure);
            if (const auto Failure = Owner->Failure.Load(); Failure.Failed()) Result.Failure = Failure;
            co_return WriteReceipt{Sequence, Result};
        }
        catch (const boost::system::system_error& Error)
        {
            const auto Failure = Fault::FromNative(static_cast<std::error_code>(Error.code()));
            Owner->Close(Failure);
            co_return WriteReceipt{Sequence, {0, Failure}};
        }
        catch (...)
        {
            const Fault::Failure Failure{Fault::Code::IoError};
            Owner->Close(Failure);
            co_return WriteReceipt{Sequence, {0, Failure}};
        }
    }

    auto DataPlaneWriter::Finish() -> IByteStream::ControlResult
    {
        auto Owner = State_;
        if (!Owner->OnExecutor()) return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (const auto Failure = Owner->Failure.Load(); Failure.Failed()) return std::unexpected(Failure);
        Owner->Sealed = true;
        Owner->FinishRequested = true;
        Owner->Notify();
        return {};
    }

    auto DataPlaneWriter::AwaitFinish() -> Net::awaitable<IByteStream::ControlResult>
    {
        return AwaitFinishState(State_);
    }

    auto DataPlaneWriter::AwaitFinishState(std::shared_ptr<State> Owner)
        -> Net::awaitable<IByteStream::ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!Owner->OnExecutor() || !Owner->FinishRequested)
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Owner->Finished) co_return IByteStream::ControlResult{};
        if (Owner->FinishBusy) co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
        Owner->FinishBusy = true;
        struct Guard final { std::shared_ptr<State> Owner; ~Guard() { Owner->FinishBusy = false; Owner->Notify(); } };
        Guard Scope{Owner};
        while (!Owner->Queue.empty() && Owner->Failure.Load().Succeeded())
        {
            boost::system::error_code Error;
            co_await Owner->FinishChanged.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                auto Failure = Owner->Failure.Load();
                if (!Failure.Failed()) Failure = Fault::FromNative(static_cast<std::error_code>(Error));
                co_return std::unexpected(Failure);
            }
        }
        if (const auto Failure = Owner->Failure.Load(); Failure.Failed()) co_return std::unexpected(Failure);
        IByteStream::ControlResult Result;
        try { Result = co_await Owner->Stream->ShutdownWrite(); }
        catch (const boost::system::system_error& Error)
        { Result = std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code()))); }
        catch (...) { Result = std::unexpected(Fault::Failure{Fault::Code::IoError}); }
        if (!Result) { Owner->Close(Result.error()); co_return std::unexpected(Owner->Failure.Load()); }
        if (const auto Failure = Owner->Failure.Load(); Failure.Failed()) co_return std::unexpected(Failure);
        Owner->Finished = true;
        co_return IByteStream::ControlResult{};
    }

    auto DataPlaneWriter::BeginClose(Fault::Failure Failure) noexcept -> void { State_->Close(Failure); }

    auto DataPlaneWriter::Drain() -> Net::awaitable<IByteStream::ControlResult>
    {
        return DrainState(State_);
    }

    auto DataPlaneWriter::DrainState(std::shared_ptr<State> Owner)
        -> Net::awaitable<IByteStream::ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!Owner->OnExecutor() || !Owner->Sealed)
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Owner->DrainBusy) co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
        Owner->DrainBusy = true;
        struct Guard final { std::shared_ptr<State> Owner; ~Guard() { Owner->DrainBusy = false; } } Scope{Owner};
        while (!Owner->Queue.empty() || Owner->FinishBusy ||
            (Owner->FinishRequested && !Owner->Finished && Owner->Failure.Load().Succeeded()))
        {
            if (Owner->Queue.empty() && Owner->FinishRequested && !Owner->Finished && !Owner->FinishBusy)
            {
                const auto Result = co_await AwaitFinishState(Owner);
                if (!Result) co_return std::unexpected(Result.error());
                continue;
            }
            boost::system::error_code Error;
            co_await Owner->DrainChanged.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                auto Failure = Owner->Failure.Load();
                if (!Failure.Failed()) Failure = Fault::FromNative(static_cast<std::error_code>(Error));
                co_return std::unexpected(Failure);
            }
        }
        if (const auto Failure = Owner->Failure.Load(); Failure.Failed()) co_return std::unexpected(Failure);
        co_return IByteStream::ControlResult{};
    }
}
