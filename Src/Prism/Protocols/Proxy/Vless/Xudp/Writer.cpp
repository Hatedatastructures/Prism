/**
 * @file Writer.cpp
 * @brief VLESS XUDP 串行回包写入与任务域失败状态实现。
 */
#include <Prism/Protocols/Proxy/Vless/Packet/Xudp.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Assoc.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/FrameRead.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/RootSession.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/State.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Writer.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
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
    [[nodiscard]] auto TaskScopePhysicallyRetired(const Prism::Lifecycle::TaskStats& Stats) noexcept
        -> bool
    {
        return Stats.Active == 0U && !Stats.DrainBlocked;
    }

    [[nodiscard]] auto TaskScopePhysicallyRetired(
        const std::shared_ptr<Prism::Lifecycle::TaskRegistry>& Scope) noexcept
        -> bool
    {
        return Scope && TaskScopePhysicallyRetired(Scope->Stats());
    }

    auto RunFailureState::Record(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (Failure.Failed() &&
            (First.Succeeded() || Prism::Protocols::DatagramFailure::IsRetryableLifecycle(First)))
        {
            First = std::move(Failure);
        }
    }

    auto MakeRunFailureHandler(const std::shared_ptr<RunFailureState>& State)
        -> Prism::Lifecycle::TaskRegistry::FailureHandler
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

    Writer::Writer(Prism::SharedIoTransport Inbound, std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks,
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

    auto Writer::BindBorrowed(Prism::Transport::RelaySession* Session) noexcept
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
        catch (...)
        {
            Failure_->Record(Prism::Protocols::DatagramFailure::FromException(std::current_exception()));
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
        catch (...)
        {
            Failure = Prism::Protocols::DatagramFailure::FromException(std::current_exception());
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
        catch (...)
        {
            const auto Failure = Prism::Protocols::DatagramFailure::FromException(std::current_exception());
            Owner->Failure_->Record(Failure);
            Owner->FailBatch(Failure);
            Owner->Close();
        }
        Owner->Running_ = false;
        Owner->PumpRunning_ = false;
        Owner->PumpWaitDirect_ = false;
    }
} // namespace Prism::Vless::Xudp
