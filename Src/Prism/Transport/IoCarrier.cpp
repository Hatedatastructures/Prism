/** @file IoCarrier.cpp @brief typed传输前门的非模板生命周期与操作实现。 */
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/Io/IoCallback.hpp>
#include <Prism/Transport/Io/IoReq.hpp>
#include <Prism/Transport/Detail/IoControl.hpp>
#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/post.hpp>

#include <memory>
#include <span>
#include <utility>
#include <variant>

namespace Prism
{
    IoCarrier::IoCarrier(ExecutorType Executor)
        : Activity_(std::make_shared<Transport::Detail::IoActivity>(Executor)),
          Control_(std::make_shared<ControlOwner>(std::move(Executor), Activity_))
    {
    }

    IoCarrier::~IoCarrier() noexcept = default;

    IoCarrier::IoSequence::IoSequence(Transport::Detail::IoActivity::Operation Operation) noexcept
        : Operation_(std::move(Operation))
    {
    }

    IoCarrier::IoSequence::~IoSequence()
    {
        Operation_.Returned();
    }

    auto IoCarrier::AcquireIoSequence()
        -> std::expected<IoSequence, Fault::Failure>
    {
        auto Self = weak_from_this().lock();
        if (!Self)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        auto Reservation = Activity_->TryAcquire(std::move(Self));
        if (!Reservation)
            return std::unexpected(Reservation.error());
        return IoSequence(std::move(*Reservation));
    }

    auto IoCarrier::PostResult(ExecutorType QueueExecutor, Completion Handler, IoResult Result)
        -> void
    {
        Transport::Detail::PostResult(std::move(QueueExecutor), std::move(Handler), std::move(Result));
    }

    auto IoCarrier::Executor() const
        -> ExecutorType
    {
        return Activity_->Executor();
    }

    auto IoCarrier::get_executor() const
        -> ExecutorType
    {
        return Executor();
    }

    auto IoCarrier::Activity() const noexcept
        -> std::shared_ptr<Contract::CarrAct>
    {
        return Activity_;
    }

    auto IoCarrier::TransportType() const noexcept
        -> Type
    {
        if (const auto* Next = NextLayer())
            return Next->TransportType();
        return Type::Tcp;
    }

    auto IoCarrier::Close()
        -> ControlResult
    {
        auto Result = Control_->Submit(weak_from_this().lock(), ControlOwner::CloseFlag);
        if (Result && OwnsClose())
            Activity_->Seal();
        return Result;
    }

    auto IoCarrier::Cancel()
        -> ControlResult
    {
        return Control_->Submit(weak_from_this().lock(), ControlOwner::CancelFlag);
    }

    auto IoCarrier::SetTimeout(std::chrono::milliseconds Timeout)
        -> void
    {
        if (auto* Next = NextLayer())
            Next->SetTimeout(Timeout);
    }

    auto IoCarrier::IsOpen() const
        -> bool
    {
        if (const auto* Next = NextLayer())
            return Next->IsOpen();
        return false;
    }

    auto IoCarrier::NextLayer() noexcept
        -> IoCarrier*
    {
        return nullptr;
    }

    auto IoCarrier::NextLayer() const noexcept
        -> const IoCarrier*
    {
        return nullptr;
    }

    auto IoCarrier::Release()
        -> std::shared_ptr<IoCarrier>
    {
        return {};
    }

    auto IoCarrier::AcquireRelayStream()
        -> std::unique_ptr<Transport::ByteStream>
    {
        return {};
    }

    auto IoCarrier::DataPlaneLeaf() noexcept
        -> std::shared_ptr<Transport::Reliable>
    {
        return {};
    }

    auto IoCarrier::IoIdle() const noexcept
        -> bool
    {
        return Activity_->IsIdle();
    }

    auto IoCarrier::SealIoForTransfer() noexcept
        -> bool
    {
        return Activity_->SealForTransfer();
    }

    auto IoCarrier::CommitIoTransfer() noexcept
        -> bool
    {
        return Activity_->CommitTransfer();
    }

    auto IoCarrier::IsIoTransferSealed() const noexcept
        -> bool
    {
        return Activity_->IsTransferSealed();
    }

    auto IoCarrier::DrainIoForTransfer()
        -> Net::awaitable<ControlResult>
    {
        return Activity_->DrainForTransfer();
    }

    auto IoCarrier::ReadForwardingPrefix(std::span<std::byte>) noexcept
        -> std::size_t
    {
        return 0;
    }

    auto IoCarrier::AcquireTransferNext() noexcept
        -> std::shared_ptr<IoCarrier>
    {
        return {};
    }

    auto IoCarrier::SnapshotTransferRead() const noexcept
        -> std::optional<TransferReadState>
    {
        return std::nullopt;
    }

    auto IoCarrier::CommitTransferRead() noexcept
        -> void
    {
    }

    auto IoCarrier::OwnsClose() const noexcept
        -> bool
    {
        return true;
    }

    auto IoCarrier::RequiresExternalCloseReceipt() const noexcept
        -> bool
    {
        return false;
    }

    auto IoCarrier::CloseReceipt() const noexcept
        -> std::shared_ptr<Contract::CarrClsAck>
    {
        return Control_;
    }

    auto IoCarrier::AwaitCloseDispatch() const
        -> Net::awaitable<ControlResult>
    {
        co_return co_await CloseReceipt()->AwaitCloseDispatch();
    }

    auto IoCarrier::Ready(Completion Handler)
        -> ReadyCompletion
    {
        Transport::Detail::QueuedCompletion Queued(std::move(Handler));
        const auto Cancellation = Queued.Cancellation();
        return {Completion(std::move(Queued)), Cancellation};
    }

    auto IoCarrier::Invocation::get_executor() const noexcept
        -> executor_type
    {
        return Carrier->Activity_->Executor();
    }

    auto IoCarrier::Invocation::operator()()
        -> void
    {
        if (!!Cancellation.cancelled())
        {
            PostResult(Carrier->Activity_->Executor(), std::move(Handler_), {0, {Fault::Code::Canceled}});
            return;
        }
        Carrier->Execute(Input, std::move(Handler_));
    }

    auto IoCarrier::AwaitOperation(Initiation Value)
        -> Net::awaitable<IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
        {
            co_await Net::post(Value.Fallback, Net::use_awaitable);
            co_return IoResult{0, {Fault::Code::Canceled}};
        }
        auto Token = Net::use_awaitable;
        co_return co_await Net::async_initiate<Net::use_awaitable_t<>, void(IoResult)>(std::move(Value),
                                                                                       Token);
    }

    auto IoCarrier::AwaitShutdown(Initiation Value)
        -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Result = co_await AwaitOperation(std::move(Value));
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return ControlResult{};
    }

    auto IoCarrier::BeginStep(Transport::Detail::IoRequest Input, Completion Handler)
        -> void
    {
        const auto Allocator = Net::get_associated_allocator(Handler);
        Net::post(Activity_->Executor(),
                  Net::bind_allocator(Allocator,
                                      Invocation(weak_from_this().lock(), Input, Ready(std::move(Handler)))));
    }

    auto IoCarrier::Begin(Transport::Detail::IoRequest Input, Completion Handler)
        -> void
    {
        auto Self = weak_from_this().lock();
        if (!Self)
        {
            PostResult(Activity_->Executor(), std::move(Handler), {0, {Fault::Code::InvalidArgument}});
            return;
        }
        auto Reservation = Reserve(Input, Self);
        if (!Reservation)
        {
            PostResult(Activity_->Executor(), std::move(Handler), {0, Reservation.error()});
            return;
        }
        Completion Tracked(Transport::Detail::TrackedIo(std::move(*Reservation), std::move(Handler)));
        const auto Allocator = Net::get_associated_allocator(Tracked);
        Net::post(
            Activity_->Executor(),
            Net::bind_allocator(Allocator, Invocation(std::move(Self), Input, Ready(std::move(Tracked)))));
    }

    auto IoCarrier::Reserve(const Transport::Detail::IoRequest& Input, std::shared_ptr<IoCarrier> Carrier)
        -> std::expected<Transport::Detail::IoActivity::Operation, Fault::Failure>
    {
        if (std::holds_alternative<Transport::Detail::ShutdownRequest>(Input))
            return Activity_->TryAcquireControl(std::move(Carrier));
        return Activity_->TryAcquire(std::move(Carrier));
    }

    auto IoCarrier::Execute(Transport::Detail::IoRequest Input, Completion Handler)
        -> void
    {
        if (auto* Read = std::get_if<Transport::Detail::ReadRequest>(&Input))
        {
            if (!Read->Exact)
            {
                StartRead(Read->Buffer, std::move(Handler));
                return;
            }
            Net::async_initiate<Completion, void(IoResult)>(
                Net::co_composed<void(IoResult)>(ExactRead{}, Executor()), Handler,
                ReadInput{weak_from_this().lock(), Read->Buffer});
            return;
        }
        if (auto* Write = std::get_if<Transport::Detail::WriteRequest>(&Input))
        {
            if (!Write->Exact)
            {
                StartWrite(Write->Buffer, std::move(Handler));
                return;
            }
            Net::async_initiate<Completion, void(IoResult)>(
                Net::co_composed<void(IoResult)>(ExactWrite{}, Executor()), Handler,
                WriteInput{weak_from_this().lock(), Write->Buffer});
            return;
        }
        StartWriteShutdown(std::move(Handler));
    }

    auto IoCarrier::ReadSome(std::span<std::byte> Buffer)
        -> Net::awaitable<IoResult>
    {
        return AwaitOperation(
            Initiation{weak_from_this().lock(), Transport::Detail::ReadRequest{Buffer, false},
                Activity_->Executor(), false});
    }

    auto IoCarrier::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<IoResult>
    {
        return AwaitOperation(
            Initiation{weak_from_this().lock(), Transport::Detail::WriteRequest{Buffer, false},
                Activity_->Executor(), false});
    }

    auto IoCarrier::ReadExact(std::span<std::byte> Buffer)
        -> Net::awaitable<IoResult>
    {
        return AwaitOperation(
            Initiation{weak_from_this().lock(), Transport::Detail::ReadRequest{Buffer, true},
                Activity_->Executor(), false});
    }

    auto IoCarrier::WriteExact(std::span<const std::byte> Buffer)
        -> Net::awaitable<IoResult>
    {
        return AwaitOperation(
            Initiation{weak_from_this().lock(), Transport::Detail::WriteRequest{Buffer, true},
                Activity_->Executor(), false});
    }

    auto IoCarrier::WriteShutdown()
        -> Net::awaitable<ControlResult>
    {
        return AwaitShutdown(
            Initiation{weak_from_this().lock(), Transport::Detail::ShutdownRequest{},
                Activity_->Executor(), false});
    }
} // namespace Prism
