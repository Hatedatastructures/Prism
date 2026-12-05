/** @file Xudp.cpp @brief VLESS XUDP 生命周期与数据面状态机实现。 */
#include <Prism/Protocols/Vless/Xudp/Detail/Assoc.hpp>
#include <Prism/Protocols/Vless/Xudp/Detail/FrameRead.hpp>
#include <Prism/Protocols/Vless/Xudp/Detail/RootSess.hpp>
#include <Prism/Protocols/Vless/Xudp/Detail/State.hpp>
#include <Prism/Protocols/Vless/Xudp/Detail/Writer.hpp>
#include <Prism/Protocols/Vless/Xudp/VlessXudp.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/post.hpp>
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
        [[nodiscard]] auto IsRetryableLifecycleFailure(const Prism::Fault::Failure Failure) noexcept
            -> bool
        {
            return Failure.Failed() &&
                (Failure.Code == Prism::Fault::Code::Canceled ||
                    Failure.Code == Prism::Fault::Code::WouldBlock ||
                    Failure.Code == Prism::Fault::Code::Blocked);
        }

        /** @brief 非阻塞发送暂不可用时继续等待异步发送。 */
        [[nodiscard]] auto IsWouldBlock(const boost::system::error_code Error) noexcept
            -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again;
        }

        [[nodiscard]] auto AssociationCleanupFailure(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                std::rethrow_exception(Error);
            }
            catch (const boost::system::system_error& Failure)
            {
                const auto Value = Prism::Fault::FromNative(static_cast<std::error_code>(Failure.code()));
                if (Value.Failed())
                {
                    return Prism::Fault::Failure{Value};
                }
                return Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
            catch (const std::system_error& Failure)
            {
                const auto Value = Prism::Fault::FromNative(Failure.code());
                if (Value.Failed())
                {
                    return Prism::Fault::Failure{Value};
                }
                return Prism::Fault::Failure{Prism::Fault::Code::IoError};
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

        template <class Action>
        [[nodiscard]] auto TryAssociationCleanup(RunFailureState& Failure, Action&& Work) noexcept
            -> bool
        {
            try
            {
                Work();
                return true;
            }
            catch (...)
            {
                Failure.Record(AssociationCleanupFailure(std::current_exception()));
                return false;
            }
        }
    } // namespace

    [[nodiscard]] auto TaskScopePhysicallyRetired(const Prism::Lifecycle::TaskStats& Stats) noexcept
        -> bool
    {
        return Stats.Active == 0U && !Stats.DrainBlocked;
    }

    [[nodiscard]] auto TaskScopePhysicallyRetired(
        const std::shared_ptr<Prism::Lifecycle::TaskReg>& Scope) noexcept
        -> bool
    {
        return Scope && TaskScopePhysicallyRetired(Scope->Stats());
    }

    auto RunFailureState::Record(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Failed() && (First.Succeeded() || IsRetryableLifecycleFailure(First)))
        {
            First = std::move(Failure);
        }
    }

    auto MakeRunFailureHandler(const std::shared_ptr<RunFailureState>& State)
        -> Prism::Lifecycle::TaskReg::FailureHandler
    {
        return [State](const Prism::Lifecycle::TaskIdentity&, Prism::Fault::Failure Failure)
        { State->Record(std::move(Failure)); };
    }

    /** @brief 保存待写 XUDP 包、完成回执及写入状态。 */
    struct Writer::Entry final
    {
        Entry(Net::any_io_executor Executor, WritePacket PacketValue)
            : Value(std::move(PacketValue)), Completion(Executor, 1)
        {
        }

        WritePacket Value;
        Net::experimental::channel<void(boost::system::error_code, WriteResult)> Completion;
        std::size_t WireBytes{0};
        bool Completed{false};
    };

    Writer::Writer(Prism::SharedIoCarrier Inbound, std::shared_ptr<Prism::Lifecycle::TaskReg> Tasks,
        std::shared_ptr<RunFailureState> Failure)
        : Inbound_(std::move(Inbound)), Tasks_(std::move(Tasks)), Failure_(std::move(Failure)),
          DirectWrites_(std::make_shared<Prism::Lifecycle::DrainFence>(Tasks_->Reclaimer())),
          DirectFinished_(Tasks_->Executor(), 1)
    {
    }

    auto Writer::BindIdentity(Prism::Lifecycle::TaskIdentity Identity)
        -> void
    {
        Identity_ = Identity;
    }

    auto Writer::BindBorrowed(Prism::Transport::RelaySess* Session) noexcept
        -> void
    {
        Borrowed_ = Session;
    }

    auto Writer::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        boost::system::error_code Error;
        const auto Count = co_await Borrowed_->Write(Buffer, Error);
        co_return Prism::IoResult{Count, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto Writer::Send(WritePacket Packet)
        -> Net::awaitable<WriteResult>
    {
        co_await Net::dispatch(Tasks_->Executor(), Net::use_awaitable);
        if (Closed_)
        {
            co_return WriteResult{0, 0, {Prism::Fault::Code::Canceled}};
        }
        if (DirectWrites_->IsSealed())
            co_return WriteResult{0, 0, {Prism::Fault::Code::Canceled}};
        if (Packet.Wire.empty() || Packet.PayloadSize > Packet.Wire.size())
        {
            co_return WriteResult{0, 0, {Prism::Fault::Code::InvalidArgument}};
        }
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (!Running_ && Queue_.empty())
        {
            auto Owner = shared_from_this();
            if (!DirectWrites_->Enter())
                co_return WriteResult{0, 0, {Prism::Fault::Code::Canceled}};
            Prism::Lifecycle::DrainReservation Reservation(*DirectWrites_);
            Running_ = true;
            DirectActive_ = true;
            co_return co_await WriteDirect(std::move(Owner), std::move(Packet));
        }
        const auto EntryValue = std::make_shared<Entry>(Tasks_->Executor(), std::move(Packet));
        Queue_.push_back(EntryValue);
        if (!PumpRunning_)
        {
            try
            {
                StartPump();
            }
            catch (...)
            {
                PumpRunning_ = false;
                Failure_->Record({Prism::Fault::Code::IoError});
                Close();
            }
        }
        co_return co_await EntryValue->Completion.async_receive(Net::use_awaitable);
    }

    auto Writer::StartPump()
        -> void
    {
        Running_ = true;
        PumpRunning_ = true;
        PumpWaitDirect_ = DirectActive_;
        Prism::Lifecycle::TaskRequest Request{.Context = Prism::Lifecycle::FromParent(Identity_),
            .StartOnSubmit = true};
        const auto Weak = weak_from_this();
        Request.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Close();
        };
        if (!Tasks_->SpawnTracked(std::move(Request), Pump(shared_from_this())))
        {
            Running_ = false;
            PumpRunning_ = false;
            Close();
        }
    }

    auto Writer::Seal() noexcept
        -> void
    {
        DirectWrites_->Seal();
    }

    auto Writer::DirectActivity() const noexcept
        -> std::shared_ptr<Prism::Lifecycle::DrainFence>
    {
        return DirectWrites_;
    }

    auto Writer::Close() noexcept
        -> void
    {
        if (Closed_)
        {
            return;
        }
        Closed_ = true;
        Seal();
        if (PumpRunning_ && PumpWaitDirect_)
            (void)DirectFinished_.try_send(boost::system::error_code{});
        while (!Queue_.empty())
        {
            Complete(Queue_.front(), WriteResult{0, 0, {Prism::Fault::Code::Canceled}});
            Queue_.pop_front();
        }
        try
        {
            const auto Canceled = Inbound_->Cancel();
            if (!Canceled)
                Failure_->Record(Canceled.error());
            const auto Closed = Inbound_->Close();
            if (!Closed)
                Failure_->Record(Closed.error());
        }
        catch (const boost::system::system_error& Error)
        {
            Failure_->Record(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            Failure_->Record(Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            Failure_->Record(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    auto Writer::Complete(const std::shared_ptr<Entry>& Item, WriteResult Result) noexcept
        -> void
    {
        if (Item->Completed)
        {
            return;
        }
        Item->Completed = true;
        (void)Item->Completion.try_send(boost::system::error_code{}, Result);
    }

    auto Writer::WriteDirect(std::shared_ptr<Writer> Owner, WritePacket Packet)
        -> Net::awaitable<WriteResult>
    {
        std::size_t Written = 0U;
        Prism::Fault::Failure Failure;
        try
        {
            while (Written < Packet.Wire.size() && !Owner->Closed_)
            {
                const auto Buffer = std::span(Packet.Wire).subspan(Written);
                Prism::IoResult Part;
                if (Owner->Borrowed_)
                {
                    Part = co_await Owner->WriteSome(Buffer);
                }
                else
                {
                    Part = co_await Owner->Inbound_->WriteSome(Buffer);
                }
                if (Part.Bytes > Packet.Wire.size() - Written)
                {
                    Failure = {Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                    break;
                }
                Written += Part.Bytes;
                if (Part.Failure.Failed())
                {
                    Failure = Part.Failure;
                    break;
                }
                if (Part.Bytes == 0U)
                {
                    Failure = {Prism::Fault::Code::WouldBlock};
                    break;
                }
            }
            if (Owner->Closed_ && !Failure.Failed())
                Failure = {Prism::Fault::Code::Canceled};
        }
        catch (const boost::system::system_error& Error)
        {
            Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            Failure = Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            Failure = {Prism::Fault::Code::IoError};
        }
        const bool Success = !Failure.Failed() && Written == Packet.Wire.size();
        if (!Success && !Failure.Failed())
            Failure = {Prism::Fault::Code::IoError};
        if (!Success)
        {
            Owner->Failure_->Record(Failure);
            Owner->Close();
        }
        Owner->DirectActive_ = false;
        if (Owner->PumpRunning_ && Owner->PumpWaitDirect_)
            (void)Owner->DirectFinished_.try_send(boost::system::error_code{});
        else if (!Owner->PumpRunning_)
            Owner->Running_ = false;
        if (Success)
        {
            co_return WriteResult{Packet.PayloadSize, Written, Failure};
        }
        co_return WriteResult{0U, Written, Failure};
    }

    auto Writer::SelectBatch()
        -> std::vector<std::byte>
    {
        constexpr std::size_t BatchBytes = 64U * 1024U;
        std::size_t Bytes = 0U;
        while (!Queue_.empty())
        {
            if (Active_.size() == Active_.capacity())
                break;
            const auto Size = Queue_.front()->Value.Wire.size();
            if (!Active_.empty())
            {
                if (Bytes >= BatchBytes)
                    break;
                if (Size > BatchBytes - Bytes)
                    break;
            }
            Bytes += Size;
            Active_.push_back(Queue_.front());
            Queue_.pop_front();
        }
        std::vector<std::byte> Batch;
        if (Active_.size() > 1U)
        {
            Batch.reserve(Bytes);
            for (const auto& Item : Active_)
                Batch.insert(Batch.end(), Item->Value.Wire.begin(), Item->Value.Wire.end());
        }
        return Batch;
    }

    auto Writer::AdvanceBatch(std::size_t Bytes, const bool Failed, const bool Closing) noexcept
        -> void
    {
        std::size_t Index = 0U;
        while (Bytes != 0U)
        {
            if (Index >= Active_.size())
                break;
            const auto Item = Active_[Index];
            const auto Count = (std::min)(Bytes, Item->Value.Wire.size() - Item->WireBytes);
            Item->WireBytes += Count;
            Bytes -= Count;
            if (Item->WireBytes != Item->Value.Wire.size())
                break;
            if (Closing)
            {
                // 关闭前已提交的合并写必须等真实完成，逐帧保留实际 wire 进度。
                ++Index;
                continue;
            }
            if (Failed)
            {
                // 错误落在最后触及的帧；之前完整写入的帧可成功交付。
                if (Bytes == 0U)
                    break;
            }
            Complete(Item, {Item->Value.PayloadSize, Item->WireBytes, {}});
            Active_.erase(Active_.begin() + Index);
        }
    }

    auto Writer::FailBatch(const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Active_.empty())
            return;
        Complete(Active_.front(), {0U, Active_.front()->WireBytes, Failure});
        for (std::size_t Index = 1U; Index < Active_.size(); ++Index)
            Complete(Active_[Index], {0U, Active_[Index]->WireBytes, {Prism::Fault::Code::Canceled}});
        Active_.clear();
    }

    auto Writer::WriteBatch()
        -> Net::awaitable<void>
    {
        auto Batch = SelectBatch();
        const auto Total = [&]() -> std::size_t
        {
            if (Batch.empty())
            {
                return Active_.front()->Value.Wire.size();
            }
            return Batch.size();
        }();
        std::size_t Written = 0U;
        Prism::Fault::Failure Failure;
        while (Written < Total)
        {
            if (Closed_)
                break;
            const auto Buffer = [&]() -> std::span<const std::byte>
            {
                if (Batch.empty())
                {
                    return std::span<const std::byte>(Active_.front()->Value.Wire);
                }
                return std::span<const std::byte>(Batch);
            }();
            Prism::IoResult Part;
            if (Borrowed_)
            {
                Part = co_await WriteSome(Buffer.subspan(Written));
            }
            else
            {
                Part = co_await Inbound_->WriteSome(Buffer.subspan(Written));
            }
            if (Part.Bytes > Total - Written)
            {
                Failure = {Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                break;
            }
            Written += Part.Bytes;
            if (Part.Failure.Failed())
                Failure = Part.Failure;
            else if (Part.Bytes == 0U)
                Failure = {Prism::Fault::Code::WouldBlock};
            else if (Closed_)
                Failure = {Prism::Fault::Code::Canceled};
            AdvanceBatch(Part.Bytes, Failure.Failed(), Closed_);
            if (Failure.Failed())
                break;
        }
        if (Closed_ && !Failure.Failed())
            Failure = {Prism::Fault::Code::Canceled};
        if (!Failure.Failed())
        {
            if (Written != Total)
                Failure = {Prism::Fault::Code::IoError};
        }
        if (Failure.Failed())
        {
            FailBatch(Failure);
            Failure_->Record(Failure);
            Close();
        }
    }

    auto Writer::Pump(std::shared_ptr<Writer> Owner)
        -> Net::awaitable<void>
    {
        try
        {
            if (Owner->PumpWaitDirect_)
            {
                boost::system::error_code Error;
                co_await Owner->DirectFinished_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
                Owner->PumpWaitDirect_ = false;
                if (Error && !Owner->Closed_)
                    throw boost::system::system_error(Error);
            }
            while (!Owner->Closed_ && !Owner->Queue_.empty())
            {
                co_await Owner->WriteBatch();
            }
        }
        catch (const boost::system::system_error& Error)
        {
            const auto Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            Owner->Failure_->Record(Failure);
            Owner->FailBatch(Failure);
            Owner->Close();
        }
        catch (const std::system_error& Error)
        {
            const auto Failure = Prism::Fault::FromNative(Error.code());
            Owner->Failure_->Record(Failure);
            Owner->FailBatch(Failure);
            Owner->Close();
        }
        catch (...)
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::IoError};
            Owner->Failure_->Record(Failure);
            Owner->FailBatch(Failure);
            Owner->Close();
        }
        Owner->Running_ = false;
        Owner->PumpRunning_ = false;
        Owner->PumpWaitDirect_ = false;
    }

    FrameCompletion::FrameCompletion(std::shared_ptr<State> Root) : Root_(std::move(Root))
    {
    }

    FrameCompletion::~FrameCompletion()
    {
        (void)Root_->FrameFinished.try_send(boost::system::error_code{});
    }

    Association::Association(Net::any_io_executor Ex, std::shared_ptr<Prism::Lifecycle::TaskReg> Scope,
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
                    while (Incoming.try_receive([](boost::system::error_code, Frame) {})) {}
                    while (Ready.try_receive([](boost::system::error_code) {})) {}
                    IncomingBytes = 0U;
                });
        }
    }

    State::State(Prism::SharedIoCarrier Value, Prism::Protocols::DatagramBinding Binding,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        : Inbound(std::move(Value)), Services(std::move(Binding.Services)),
          Observation(std::move(Binding.Observation)), Executor(Net::make_strand(Inbound->Executor())),
          FrameFinished(Executor, 1), DrainChanged(Executor), Failure(std::make_shared<RunFailureState>()),
          Loops(std::make_shared<Prism::Lifecycle::TaskReg>(Executor, MakeRunFailureHandler(Failure))),
          Children(
              std::make_shared<Prism::Lifecycle::TaskReg>(Executor, MakeRunFailureHandler(Failure))),
          Writes(std::make_shared<Prism::Lifecycle::TaskReg>(Executor, MakeRunFailureHandler(Failure))),
          Lifetime(Loops->Reclaimer()), RequiredGenerationUseState(std::move(UseState)),
          Output(std::make_shared<Writer>(Inbound, Writes, Failure)), DirectWrites(Output->DirectActivity())
    {
    }

    auto State::Stop() noexcept
        -> void
    {
        if (Stopping.exchange(true))
            return;
        const auto Self = shared_from_this();
        Net::dispatch(Executor, [Self] { Self->StopOnExecutor(); });
    }

    auto State::Cancel() noexcept
        -> void
    {
        Cancelled.store(true, std::memory_order_release);
        Stop();
    }

    auto State::RecordFailure(Prism::Fault::Failure Value) noexcept
        -> void
    {
        Failure->Record(std::move(Value));
    }

    [[nodiscard]] auto State::PhysicalRetirementReady() const noexcept
        -> bool
    {
        return TaskScopePhysicallyRetired(Children) && TaskScopePhysicallyRetired(Loops) &&
            TaskScopePhysicallyRetired(Writes) && DirectWrites->Active() == 0U && !DirectWrites->IsBlocked() &&
            Lifetime.Active() == 0U && !Lifetime.IsBlocked() &&
            Associations.empty() && !RetiringAssociations && !Borrowed &&
            CarrierRetired.load(std::memory_order_acquire);
    }

    [[nodiscard]] auto State::ReleaseResources()
        -> Net::awaitable<bool>
    {
        co_await Net::dispatch(Executor, Net::use_awaitable);
        if (ResourcesReleased.load(std::memory_order_acquire))
            co_return true;
        if (!PhysicalRetirementReady())
            co_return false;
        Output.reset();
        Inbound.reset();
        Services = {};
        Observation = {};
        Metadata = {};
        Admission = {};
        Lease.Release();
        GenerationLease = {};
        RequiredGenerationUseState.reset();
        ResourcesReleased.store(true, std::memory_order_release);
        co_return true;
    }

    auto State::StopOnExecutor() noexcept
        -> void
    {
        Stopping.store(true);
        if (Output)
            Output->Close();
        CancelAssociationsOnExecutor();
        (void)Loops->Cancel();
        (void)Children->Cancel();
        (void)Writes->Cancel();
    }

    auto State::CancelAssociationsOnExecutor() noexcept
        -> void
    {
        for (const auto& [Id, Value] : Associations)
        {
            (void)Id;
            Value->Cancel();
        }
        for (auto Value = RetiringAssociations; Value; Value = Value->RetiringNext)
            Value->Cancel();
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
            Value->IncomingBytes == 0U && !Value->Socket.is_open() && TaskScopePhysicallyRetired(Value->Tasks);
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
        auto Active = Root->Associations.begin();
        while (Active != Root->Associations.end())
        {
            const auto Value = Active->second;
            if (!(co_await DrainAssociation(Root, Value)))
            {
                ++Active;
                continue;
            }
            FinishAssociation(Root, Value);
            Active = Root->Associations.erase(Active);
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
            const auto Local = Value->Socket.local_endpoint(Error);
            if (Error)
            {
                Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                return false;
            }
            if (Local.protocol() != Target.protocol())
            {
                ++Value->SocketEpoch;
                Value->Socket.close(Error);
                if (Error)
                {
                    Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                    return false;
                }
            }
        }
        if (Value->Socket.is_open())
            return true;
        Value->Socket.open(Target.protocol(), Error);
        if (Error)
        {
            Root->RecordFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            return false;
        }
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
            std::array<std::uint8_t, MaxDatagram> Response;
            Net::ip::udp::endpoint Source;
            boost::system::error_code Error;
            const auto Count = co_await Value->Socket.async_receive_from(Net::buffer(Response), Source,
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
            const std::span<const std::uint8_t> Payload(Response.data(), Count);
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

    auto PreserveRunFailure(State& Root, Prism::Fault::Failure Failure)
        -> void
    {
        Root.RecordFailure(std::move(Failure));
    }

    [[nodiscard]] auto CurrentRunResult(const State& Root)
        -> RunResult
    {
        if (Root.Failure->First.Failed())
        {
            if (Root.PhysicalRetirementReady() && IsRetryableLifecycleFailure(Root.Failure->First))
            {
                if (Root.Cancelled.load(std::memory_order_acquire))
                {
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                }
                return {};
            }
            return std::unexpected(Root.Failure->First);
        }
        return {};
    }

    auto RunFrames(std::shared_ptr<State> Root)
        -> Net::awaitable<void>
    {
        FrameCompletion Completion(Root);
        FrameRead Input(Root->Inbound, Root->Borrowed.get());
        while (!Root->Stopping.load())
        {
            if (Input.HasBuffered())
                co_await Net::post(Root->Executor, Net::use_awaitable);
            if (Root->Stopping.load())
                break;
            auto Packet = co_await ReadBufferedFrame(Input);
            if (!Packet)
            {
                const auto Failure = Packet.error();
                if (Failure.Code != Prism::Fault::Code::Eof || Failure.Native)
                    PreserveRunFailure(*Root, Failure);
                break;
            }
            const auto Found = Root->Associations.find(Packet->SessionId);
            if (Packet->StatusValue == Status::End)
            {
                if (Found != Root->Associations.end())
                {
                    const auto Retiring = Found->second;
                    Retiring->Cancel();
                    Retiring->RetiringNext = std::move(Root->RetiringAssociations);
                    Root->RetiringAssociations = Retiring;
                    Root->Associations.erase(Found);
                }
                continue;
            }
            if (Packet->StatusValue == Status::KeepAlive)
                continue;
            if (Found == Root->Associations.end())
            {
                if (Packet->StatusValue != Status::New || !Packet->HasTarget)
                {
                    Prism::Lifecycle::TaskRequest Request{
                        .Context = Prism::Lifecycle::FromParent(Root->Metadata.TaskIdentity),
                        .StartOnSubmit = true};
                    Request.Context.StreamId = Prism::StreamId{Packet->SessionId};
                    (void)Root->Children->SpawnTracked(std::move(Request),
                        RejectAssociation(Root, Packet->SessionId));
                    continue;
                }
                if (!StartAssociation(Root, std::move(*Packet)))
                    break;
            }
            else
            {
                constexpr std::size_t MaxIncomingBytes = 2U * 1024U * 1024U;
                const auto Association = Found->second;
                const auto PayloadBytes = Packet->Payload.size();
                if (PayloadBytes > MaxIncomingBytes - Association->IncomingBytes)
                    Association->Cancel();
                else
                {
                    Association->IncomingBytes += PayloadBytes;
                    if (!Association->Incoming.try_send(boost::system::error_code{}, std::move(*Packet)))
                    {
                        Association->IncomingBytes -= PayloadBytes;
                        Association->Cancel();
                    }
                }
            }
        }
        Root->Stop();
    }

    auto DrainOwnedResources(const std::shared_ptr<State>& Root)
        -> Net::awaitable<void>
    {
        Root->CancelAssociationsOnExecutor();
        const auto Children = co_await Root->Children->Drain();
        if (!Children)
            PreserveRunFailure(*Root, Children.error());
        const auto Loops = co_await Root->Loops->Drain();
        if (!Loops)
            PreserveRunFailure(*Root, Loops.error());
        const auto Writes = co_await Root->Writes->Drain();
        if (!Writes)
            PreserveRunFailure(*Root, Writes.error());
        const auto DirectWrites = co_await Root->DirectWrites->Drain();
        if (!DirectWrites)
            PreserveRunFailure(*Root, DirectWrites.error());
        if (TaskScopePhysicallyRetired(Root->Children) && TaskScopePhysicallyRetired(Root->Loops))
        {
            const bool Associations = co_await RetireAssociationOwners(Root);
            if (!Associations)
                PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
        }
        else
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});

        if (Root->Borrowed && TaskScopePhysicallyRetired(Root->Children) &&
            TaskScopePhysicallyRetired(Root->Loops) && TaskScopePhysicallyRetired(Root->Writes) &&
            Root->DirectWrites->Active() == 0U && !Root->DirectWrites->IsBlocked())
        {
            Root->Output->BindBorrowed(nullptr);
            const auto Finished = co_await Root->Borrowed->AbortUncommitted();
            if (!Finished)
                PreserveRunFailure(*Root, Finished.error());
            if (!Root->Borrowed->HasPendingRetirement())
                Root->Borrowed.reset();
        }
        if (Root->Borrowed)
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
            co_return;
        }

        const auto InboundActivity = [&]() -> std::shared_ptr<Prism::Contract::CarrAct>
        {
            if (Root->Inbound)
            {
                return Root->Inbound->Activity();
            }
            return nullptr;
        }();
        if (!InboundActivity)
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
            co_return;
        }
        const auto Carrier = co_await InboundActivity->Drain();
        if (!Carrier)
            PreserveRunFailure(*Root, Carrier.error());
        const bool CarrierRetired = InboundActivity->IsRetired();
        Root->CarrierRetired.store(CarrierRetired, std::memory_order_release);
        if (!CarrierRetired)
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
        }
    }

    auto WaitForDrainCompletion(const std::shared_ptr<State>& Root)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await Root->DrainChanged.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (Error && Error != Net::error::operation_aborted)
        {
            PreserveRunFailure(*Root, Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
    }

    auto SignalDrainCompletion(State& Root) noexcept
        -> void
    {
        Root.DrainInProgress = false;
        try
        {
            (void)Root.DrainChanged.cancel();
        }
        catch (const boost::system::system_error& Error)
        {
            PreserveRunFailure(Root, Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
    }

    auto DrainActivityResources(const std::shared_ptr<State>& Root)
        -> Net::awaitable<RunResult>
    {
        const auto Lifetime = co_await Root->Lifetime.Drain();
        if (!Lifetime)
            PreserveRunFailure(*Root, Lifetime.error());
        if (Root->Lifetime.Active() != 0U)
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
            co_return CurrentRunResult(*Root);
        }
        if (!Root->ResourcesReleased.load(std::memory_order_acquire))
        {
            if (!Root->PhysicalRetirementReady())
                co_await DrainOwnedResources(Root);
            co_return co_await FinishPhysicalRetirement(Root);
        }
        co_return CurrentRunResult(*Root);
    }

    [[nodiscard]] auto FinishPhysicalRetirement(const std::shared_ptr<State>& Root)
        -> Net::awaitable<RunResult>
    {
        if (Root->Cancelled.load(std::memory_order_acquire) && Root->Failure->First.Succeeded())
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Canceled});
        }
        if (!Root->PhysicalRetirementReady())
        {
            PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
        }
        else
        {
            const bool Released = co_await Root->ReleaseResources();
            if (!Released)
                PreserveRunFailure(*Root, {Prism::Fault::Code::Blocked});
        }
        co_return CurrentRunResult(*Root);
    }

    auto DrainRunResources(const std::shared_ptr<State>& Root, Prism::Lifecycle::DrainReservation Reservation)
        -> Net::awaitable<RunResult>
    {
        co_await DrainOwnedResources(Root);
        if (Root->DrainInProgress)
        {
            Reservation.Transfer();
            Root->Lifetime.Leave();
            const auto Lifetime = co_await Root->Lifetime.Drain();
            if (!Lifetime)
                PreserveRunFailure(*Root, Lifetime.error());
            co_await WaitForDrainCompletion(Root);
            co_return CurrentRunResult(*Root);
        }
        Root->DrainInProgress = true;
        Root->DrainChanged.expires_at(std::chrono::steady_clock::time_point::max());
        Reservation.Transfer();
        Root->Lifetime.Leave();
        const auto Lifetime = co_await Root->Lifetime.Drain();
        if (!Lifetime)
            PreserveRunFailure(*Root, Lifetime.error());
        const auto Result = co_await FinishPhysicalRetirement(Root);
        SignalDrainCompletion(*Root);
        co_return Result;
    }

    RootSess::SessionActivity::SessionActivity(std::shared_ptr<State> Value) : State_(std::move(Value))
    {
    }

    auto SealState(State& Root) noexcept
        -> void
    {
        Root.Lifetime.Seal();
        Root.Loops->Seal();
        Root.Children->Seal();
        Root.Writes->Seal();
        Root.DirectWrites->Seal();
    }

    auto RootSess::SessionActivity::Seal() noexcept
        -> void
    {
        SealState(*State_);
    }

    [[nodiscard]] auto RootSess::SessionActivity::Executor() const
        -> Net::any_io_executor
    {
        return State_->Executor;
    }

    [[nodiscard]] auto RootSess::SessionActivity::IsRetired() const noexcept
        -> bool
    {
        return State_->ResourcesReleased.load(std::memory_order_acquire) &&
            State_->CarrierRetired.load(std::memory_order_acquire) && State_->Lifetime.Active() == 0U &&
            !State_->Lifetime.IsBlocked() && TaskScopePhysicallyRetired(State_->Children) &&
            TaskScopePhysicallyRetired(State_->Loops) && TaskScopePhysicallyRetired(State_->Writes);
    }

    auto DrainOnExecutor(std::shared_ptr<State> Root)
        -> Net::awaitable<RunResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        SealState(*Root);
        Root->Stop();
        if (Root->DrainInProgress)
        {
            co_await WaitForDrainCompletion(Root);
            co_return CurrentRunResult(*Root);
        }
        Root->DrainInProgress = true;
        Root->DrainChanged.expires_at(std::chrono::steady_clock::time_point::max());
        const auto Result = co_await DrainActivityResources(Root);
        SignalDrainCompletion(*Root);
        co_return Result;
    }

    auto DrainOwned(std::shared_ptr<State> Root)
        -> Net::awaitable<RunResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        SealState(*Root);
        Root->Stop();
        const auto Executor = Root->Executor;
        co_return co_await Net::co_spawn(Executor, DrainOnExecutor(std::move(Root)), Net::use_awaitable);
    }

    [[nodiscard]] auto RootSess::SessionActivity::Drain()
        -> Net::awaitable<RunResult>
    {
        return DrainOwned(State_);
    }

    RootSess::RootSess(Prism::SharedIoCarrier Inbound, Prism::Protocols::DatagramBinding Binding,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        : State_(std::make_shared<State>(std::move(Inbound), std::move(Binding), std::move(UseState))),
          Activity_(std::make_shared<SessionActivity>(State_))
    {
    }

    auto FailAndDrain(std::shared_ptr<State> Root, Prism::Fault::Failure Failure)
        -> Net::awaitable<RunResult>
    {
        PreserveRunFailure(*Root, std::move(Failure));
        Root->Stop();
        const auto Drain = co_await DrainOnExecutor(Root);
        if (!Drain)
            PreserveRunFailure(*Root, Drain.error());
        co_return CurrentRunResult(*Root);
    }

    auto RunOnExecutor(std::shared_ptr<State> Root, Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<RunResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Root->Started.exchange(true))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Root->ResourcesReleased.load(std::memory_order_acquire))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        if (!Request.GenerationUseState || Request.GenerationUseState != Root->RequiredGenerationUseState)
        {
            co_return co_await FailAndDrain(Root, {Prism::Fault::Code::InvalidArgument});
        }
        auto Generation = Root->RequiredGenerationUseState->Acquire();
        if (!Generation)
            co_return co_await FailAndDrain(Root, Generation.error());
        Root->GenerationLease = std::move(*Generation);
        if (!Root->Lifetime.Enter())
        {
            co_return co_await FailAndDrain(Root, {Prism::Fault::Code::Canceled});
        }
        Prism::Lifecycle::DrainReservation Lifetime(Root->Lifetime);
        Root->Lease = std::move(Request.Lease);
        Root->Admission = Root->Lease.Streams();
        Root->Metadata = std::move(Request.Metadata);
        Root->Output->BindIdentity(Root->Metadata.TaskIdentity);

        auto Borrowed = co_await Prism::Transport::RelaySess::Open(Root->Inbound, Root->Inbound->Executor());
        if (Borrowed && (!Borrowed->CanPumpDirect() || Root->Stopping.load()))
        {
            const auto Finished = Borrowed->Finish();
            if (!Finished)
                PreserveRunFailure(*Root, Finished.error());
            if (Borrowed->HasPendingRetirement())
            {
                Root->Borrowed = std::move(Borrowed);
                Root->Stop();
            }
            else
                Borrowed.reset();
        }
        if (Borrowed)
        {
            Root->Borrowed = std::move(Borrowed);
            Root->Output->BindBorrowed(Root->Borrowed.get());
        }

        Prism::Lifecycle::TaskRequest Loop{.Context =
                                               Prism::Lifecycle::FromParent(Root->Metadata.TaskIdentity),
            .StartOnSubmit = true};
        const auto Weak = std::weak_ptr<State>(Root);
        Loop.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Stop();
        };
        bool FrameStarted = false;
        if (!Root->Stopping.load())
        {
            const auto Frame = Root->Loops->SpawnTracked(std::move(Loop), RunFrames(Root));
            if (!Frame)
            {
                PreserveRunFailure(*Root, Frame.error());
                Root->Stop();
            }
            else
            {
                FrameStarted = true;
            }
        }

        if (FrameStarted)
        {
            boost::system::error_code CompletionError;
            co_await Root->FrameFinished.async_receive(
                Net::redirect_error(Net::use_awaitable, CompletionError));
            if (CompletionError)
            {
                PreserveRunFailure(*Root,
                    Prism::Fault::FromNative(static_cast<std::error_code>(CompletionError)));
            }
        }
        Root->Stop();
        co_return co_await DrainRunResources(Root, std::move(Lifetime));
    }

    auto RunOwned(std::shared_ptr<State> Root, Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<RunResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Executor = Root->Executor;
        co_return co_await Net::co_spawn(
            Executor, RunOnExecutor(std::move(Root), std::move(Request)), Net::use_awaitable);
    }

    [[nodiscard]] auto RootSess::Run(Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<RunResult>
    {
        return RunOwned(State_, std::move(Request));
    }

    [[nodiscard]] auto RootSess::Activity() const
        -> std::shared_ptr<Prism::Contract::CarrAct>
    {
        return Activity_;
    }

    [[nodiscard]] auto RootSess::IsRetired() const noexcept
        -> bool
    {
        return Activity_->IsRetired();
    }

    [[nodiscard]] auto RootSess::UsesBorrowedCarrier() const noexcept
        -> bool
    {
        return State_->Borrowed != nullptr;
    }

    auto RootSess::Cancel() noexcept
        -> void
    {
        Activity_->Seal();
        State_->Cancel();
    }

    auto RootSess::Close() noexcept
        -> void
    {
        Activity_->Seal();
        State_->Stop();
    }

    RootSess::~RootSess()
    {
        Close();
    }

    [[nodiscard]] auto ReadAddress(std::span<const std::uint8_t> Data)
        -> std::optional<Address>
    {
        Address Result;
        Result.Target.Route = Prism::Network::RouteKind::Forward;
        std::size_t Offset = 0;
        auto& Host = Result.Target.Host;
        auto& Port = Result.Target.Port;
        if (Data.size() - Offset < 2U)
        {
            return std::nullopt;
        }
        Port = static_cast<std::uint16_t>(Data[Offset] << 8U | Data[Offset + 1U]);
        Offset += 2U;
        if (Offset >= Data.size())
        {
            return std::nullopt;
        }
        const auto Family = Data[Offset++];
        if (Family == FamilyIpv4)
        {
            if (Data.size() - Offset < 4U)
            {
                return std::nullopt;
            }
            Prism::Network::Ipv4Bytes Bytes;
            std::copy_n(Data.begin() + static_cast<std::ptrdiff_t>(Offset), 4U, Bytes.Bytes.begin());
            Host = Prism::Network::Host(Bytes);
            Offset += 4U;
            Result.Consumed = Offset;
            return Result;
        }
        if (Family == FamilyFqdn)
        {
            if (Offset >= Data.size())
            {
                return std::nullopt;
            }
            const auto Length = static_cast<std::size_t>(Data[Offset++]);
            if (Data.size() - Offset < Length)
            {
                return std::nullopt;
            }
            auto Domain = Prism::Network::DecodeHost(Prism::Network::HostEncoding::Domain,
                {reinterpret_cast<const char*>(Data.data() + Offset), Length});
            if (!Domain)
                return std::nullopt;
            Host = std::move(*Domain);
            Offset += Length;
            Result.Consumed = Offset;
            return Result;
        }
        if (Family == FamilyIpv6)
        {
            if (Data.size() - Offset < 16U)
            {
                return std::nullopt;
            }
            Net::ip::address_v6::bytes_type Bytes{};
            std::copy_n(Data.begin() + static_cast<std::ptrdiff_t>(Offset), 16U, Bytes.begin());
            Host = Prism::Network::Host(Prism::Network::Ipv6Bytes{Bytes});
            Offset += 16U;
            Result.Consumed = Offset;
            return Result;
        }
        return std::nullopt;
    }

    FrameRead::FrameRead(Prism::SharedIoCarrier Inbound,
        Prism::Transport::RelaySess* Borrowed)
        : Inbound_(std::move(Inbound)), Borrowed_(Borrowed)
    {
    }

    auto FrameRead::ReadExact(std::span<std::byte> Output)
        -> Net::awaitable<Prism::IoResult>
    {
        std::size_t Done = 0;
        while (Done < Output.size())
        {
            if (Begin_ != End_)
            {
                const auto Count = (std::min)(End_ - Begin_, Output.size() - Done);
                std::copy_n(Buffer_.begin() + static_cast<std::ptrdiff_t>(Begin_), Count,
                    Output.begin() + static_cast<std::ptrdiff_t>(Done));
                Begin_ += Count;
                Done += Count;
                continue;
            }
            if (Terminal_)
                co_return Prism::IoResult{Done, *Terminal_};
            if (!Inbound_)
                co_return Prism::IoResult{Done, {Prism::Fault::Code::InvalidArgument}};
            const auto Limit = [&]() -> std::size_t
            {
                if (ReadAhead_)
                {
                    return Buffer_.size();
                }
                return (std::min)(Buffer_.size(), Output.size() - Done);
            }();
            const auto Space = std::span(Buffer_).first(Limit);
            Prism::IoResult Part;
            if (Borrowed_)
            {
                Part = co_await Borrowed_->Read(Space);
            }
            else
            {
                Part = co_await Inbound_->ReadSome(Space);
            }
            if (Part.Bytes > Space.size())
                co_return Prism::IoResult{Done, {Prism::Fault::Code::InvalidArgument, Part.Failure.Native}};
            Begin_ = 0;
            End_ = Part.Bytes;
            if (Part.Failure.Failed())
                Terminal_ = Part.Failure;
            if (Part.Bytes == 0U && !Terminal_)
                co_return Prism::IoResult{Done, {Prism::Fault::Code::WouldBlock}};
        }
        co_return Prism::IoResult{Done, {}};
    }

    [[nodiscard]] auto ReadBufferedFrame(FrameRead& Input)
        -> Net::awaitable<std::expected<Frame, Prism::Fault::Failure>>
    {
        std::array<std::uint8_t, 6> Prefix{};
        const auto PrefixBytes = std::as_writable_bytes(std::span<std::uint8_t>(Prefix));
        const auto PrefixRead = co_await Input.ReadExact(PrefixBytes);
        if (PrefixRead.Failure.Failed())
        {
            auto Failure = PrefixRead.Failure;
            if (Failure.Code == Prism::Fault::Code::Eof && PrefixRead.Bytes > 0U)
                Failure.Code = Prism::Fault::Code::BadMessage;
            co_return std::unexpected(std::move(Failure));
        }
        if (PrefixRead.Bytes != Prefix.size())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        const auto Length = static_cast<std::size_t>(Prefix[0] << 8U | Prefix[1]);
        Frame Result;
        Result.SessionId = static_cast<std::uint16_t>(Prefix[2] << 8U | Prefix[3]);
        Result.StatusValue = static_cast<Status>(Prefix[4]);
        const auto Option = Prefix[5];
        if (Result.StatusValue == Status::End)
        {
            co_return Result;
        }
        if (Result.StatusValue != Status::New && Result.StatusValue != Status::Keep &&
            Result.StatusValue != Status::KeepAlive)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        if (Length < 4U)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        if (Length > 4U)
        {
            std::vector<std::uint8_t> Body(Length - 4U);
            const auto BodyBytes = std::as_writable_bytes(std::span<std::uint8_t>(Body));
            const auto BodyRead = co_await Input.ReadExact(BodyBytes);
            if (BodyRead.Failure.Failed())
            {
                auto Failure = BodyRead.Failure;
                if (Failure.Code == Prism::Fault::Code::Eof)
                    Failure.Code = Prism::Fault::Code::BadMessage;
                co_return std::unexpected(std::move(Failure));
            }
            if (BodyRead.Bytes != Body.size() || Body.empty())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            }
            if (Body[0] != NetworkUdp)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            }
            auto Target = ReadAddress(std::span<const std::uint8_t>(Body).subspan(1));
            if (!Target)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            }
            Result.Target = std::move(Target->Target);
            Result.HasTarget = true;
        }
        if ((Option & OptionError) != 0U)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        }
        if ((Option & OptionData) == 0U)
        {
            co_return Result;
        }
        std::array<std::uint8_t, 2> PayloadLengthWire{};
        const auto LengthBytes = std::as_writable_bytes(std::span<std::uint8_t>(PayloadLengthWire));
        const auto LengthRead = co_await Input.ReadExact(LengthBytes);
        if (LengthRead.Failure.Failed())
        {
            auto Failure = LengthRead.Failure;
            if (Failure.Code == Prism::Fault::Code::Eof)
                Failure.Code = Prism::Fault::Code::BadMessage;
            co_return std::unexpected(std::move(Failure));
        }
        if (LengthRead.Bytes != PayloadLengthWire.size())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        const auto PayloadLength =
            static_cast<std::size_t>(PayloadLengthWire[0] << 8U | PayloadLengthWire[1]);
        Result.Payload.resize(PayloadLength);
        const auto PayloadBytes = std::as_writable_bytes(std::span<std::uint8_t>(Result.Payload));
        const auto PayloadRead = co_await Input.ReadExact(PayloadBytes);
        if (PayloadRead.Failure.Failed())
        {
            auto Failure = PayloadRead.Failure;
            if (Failure.Code == Prism::Fault::Code::Eof)
                Failure.Code = Prism::Fault::Code::BadMessage;
            co_return std::unexpected(std::move(Failure));
        }
        if (PayloadRead.Bytes != Result.Payload.size())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        co_return Result;
    }

    [[nodiscard]] auto ReadFrame(Prism::SharedIoCarrier Inbound)
        -> Net::awaitable<std::expected<Frame, Prism::Fault::Failure>>
    {
        FrameRead Input(std::move(Inbound));
        Input.DisableReadAhead();
        co_return co_await ReadBufferedFrame(Input);
    }

    [[nodiscard]] auto EncodeReply(Reply Value)
        -> std::vector<std::byte>
    {
        if (Value.Payload.size() > MaxDatagram)
            return {};
        const auto V4 = Value.Source.address().is_v4();
        const auto Length = [V4]() -> std::uint16_t
        {
            if (V4)
            {
                return 12;
            }
            return 24;
        }();
        std::vector<std::byte> Wire;
        Wire.reserve(2U + static_cast<std::size_t>(Length) + 2U + Value.Payload.size());
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Length >> 8U)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Length)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.SessionId >> 8U)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.SessionId)});
        Wire.push_back(std::byte{2});
        Wire.push_back(std::byte{1});
        Wire.push_back(std::byte{2});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.Source.port() >> 8U)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.Source.port())});
        std::uint8_t WireAddressType{3};
        if (V4)
        {
            WireAddressType = 1;
        }
        Wire.push_back(std::byte{WireAddressType});
        const auto Add = [&Wire](auto Address)
        {
            for (const auto Byte : Address.to_bytes())
                Wire.push_back(std::byte{Byte});
        };
        if (V4)
            Add(Value.Source.address().to_v4());
        else
            Add(Value.Source.address().to_v6());
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.Payload.size() >> 8U)});
        Wire.push_back(std::byte{static_cast<std::uint8_t>(Value.Payload.size())});
        for (const auto Byte : Value.Payload)
            Wire.push_back(std::byte{Byte});
        return Wire;
    }

    [[nodiscard]] auto EncodeEnd(std::uint16_t Id)
        -> std::vector<std::byte>
    {
        return {std::byte{0}, std::byte{4}, std::byte{static_cast<std::uint8_t>(Id >> 8)},
            std::byte{static_cast<std::uint8_t>(Id)}, std::byte{3}, std::byte{OptionError}};
    }

} // namespace Prism::Vless::Xudp
