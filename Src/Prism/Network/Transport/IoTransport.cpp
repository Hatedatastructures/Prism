/**
 * @file IoTransport.cpp
 * @brief typed传输前门的非模板生命周期与操作实现。
 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Detail/IoControl.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/Io/Request.hpp>
#include <Prism/Network/Transport/IoAdapter.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <variant>

namespace Prism
{
    IoTransport::IoTransport(ExecutorType Executor)
        : Activity_(std::make_shared<Transport::Detail::IoActivity>(Executor)),
          Control_(std::make_shared<ControlOwner>(std::move(Executor), Activity_))
    {
    }

    IoTransport::~IoTransport() noexcept = default;

    IoTransport::IoSequence::IoSequence(Transport::Detail::IoActivity::Operation Operation) noexcept
        : Operation_(std::move(Operation))
    {
    }

    IoTransport::IoSequence::~IoSequence()
    {
        Operation_.Returned();
    }

    auto IoTransport::AcquireIoSequence()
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

    auto IoTransport::PostResult(ExecutorType QueueExecutor, Completion Handler, IoResult Result)
        -> void
    {
        Transport::Detail::PostResult(std::move(QueueExecutor), std::move(Handler), std::move(Result));
    }

    auto IoTransport::Executor() const
        -> ExecutorType
    {
        return Activity_->Executor();
    }

    auto IoTransport::get_executor() const
        -> ExecutorType
    {
        return Executor();
    }

    auto IoTransport::Activity() const noexcept
        -> std::shared_ptr<Contract::TransportAction>
    {
        return Activity_;
    }

    auto IoTransport::TransportType() const noexcept
        -> Type
    {
        if (const auto* Next = NextLayer())
            return Next->TransportType();
        return Type::Tcp;
    }

    auto IoTransport::Close()
        -> ControlResult
    {
        auto Result = Control_->Submit(weak_from_this().lock(), ControlOwner::CloseFlag);
        if (Result && OwnsClose())
            Activity_->Seal();
        return Result;
    }

    auto IoTransport::Cancel()
        -> ControlResult
    {
        return Control_->Submit(weak_from_this().lock(), ControlOwner::CancelFlag);
    }

    auto IoTransport::SetTimeout(std::chrono::milliseconds Timeout)
        -> void
    {
        if (auto* Next = NextLayer())
            Next->SetTimeout(Timeout);
    }

    auto IoTransport::IsOpen() const
        -> bool
    {
        if (const auto* Next = NextLayer())
            return Next->IsOpen();
        return false;
    }

    auto IoTransport::NextLayer() noexcept
        -> IoTransport*
    {
        return nullptr;
    }

    auto IoTransport::NextLayer() const noexcept
        -> const IoTransport*
    {
        return nullptr;
    }

    auto IoTransport::Release()
        -> std::shared_ptr<IoTransport>
    {
        return {};
    }

    auto IoTransport::AcquireRelayStream()
        -> std::unique_ptr<Transport::ByteStream>
    {
        return {};
    }

    auto IoTransport::DataPlaneLeaf() noexcept
        -> std::shared_ptr<Transport::Reliable>
    {
        return {};
    }

    auto IoTransport::IoIdle() const noexcept
        -> bool
    {
        return Activity_->IsIdle();
    }

    auto IoTransport::SealIoForTransfer() noexcept
        -> bool
    {
        return Activity_->SealForTransfer();
    }

    auto IoTransport::CommitIoTransfer() noexcept
        -> bool
    {
        return Activity_->CommitTransfer();
    }

    auto IoTransport::IsIoTransferSealed() const noexcept
        -> bool
    {
        return Activity_->IsTransferSealed();
    }

    auto IoTransport::DrainIoForTransfer()
        -> Net::awaitable<ControlResult>
    {
        return Activity_->DrainForTransfer();
    }

    auto IoTransport::ReadForwardingPrefix(std::span<std::byte>) noexcept
        -> std::size_t
    {
        return 0;
    }

    auto IoTransport::AcquireTransferNext() noexcept
        -> std::shared_ptr<IoTransport>
    {
        return {};
    }

    auto IoTransport::SnapshotTransferRead() const noexcept
        -> std::optional<TransferReadState>
    {
        return std::nullopt;
    }

    auto IoTransport::CommitTransferRead() noexcept
        -> void
    {
    }

    auto IoTransport::OwnsClose() const noexcept
        -> bool
    {
        return true;
    }

    auto IoTransport::RequiresExternalCloseReceipt() const noexcept
        -> bool
    {
        return false;
    }

    auto IoTransport::CloseReceipt() const noexcept
        -> std::shared_ptr<Contract::TransportCloseAck>
    {
        return Control_;
    }

    auto IoTransport::AwaitCloseDispatch() const
        -> Net::awaitable<ControlResult>
    {
        co_return co_await CloseReceipt()->AwaitCloseDispatch();
    }

    auto IoTransport::Ready(Completion Handler)
        -> ReadyCompletion
    {
        Transport::Detail::QueuedCompletion Queued(std::move(Handler));
        const auto Cancellation = Queued.Cancellation();
        return {Completion(std::move(Queued)), Cancellation};
    }

    auto IoTransport::Invocation::get_executor() const noexcept
        -> executor_type
    {
        return Carrier->Activity_->Executor();
    }

    auto IoTransport::Invocation::operator()()
        -> void
    {
        if (!!Cancellation.cancelled())
        {
            PostResult(Carrier->Activity_->Executor(), std::move(Handler_), {0, {Fault::Code::Canceled}});
            return;
        }
        Carrier->Execute(Input, std::move(Handler_));
    }

    auto IoTransport::AwaitOperation(Initiation Value)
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

    auto IoTransport::AwaitShutdown(Initiation Value)
        -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Result = co_await AwaitOperation(std::move(Value));
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return ControlResult{};
    }

    auto IoTransport::BeginStep(Transport::Detail::IoRequest Input, Completion Handler)
        -> void
    {
        const auto Allocator = Net::get_associated_allocator(Handler);
        Net::dispatch(Activity_->Executor(),
            Net::bind_allocator(Allocator,
                Invocation(weak_from_this().lock(), Input, Ready(std::move(Handler)))));
    }

    auto IoTransport::Begin(Transport::Detail::IoRequest Input, Completion Handler)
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
        // 已在所属工作线程执行器上时直接内联发起底层 I/O（深度受限防递归），省去每层每次 ReadSome/WriteSome 的 PostQueuedCompletionStatus 系统调用。
        static thread_local std::uint32_t InlineBeginDepth = 0U;
        if (Prism::Executor::RunningInThisThread(Activity_->Executor()) && InlineBeginDepth < 8U)
        {
            struct DepthGuard final
            {
                std::uint32_t& Depth;
                ~DepthGuard() noexcept
                {
                    --Depth;
                }
            };
            ++InlineBeginDepth;
            DepthGuard Guard{InlineBeginDepth};
            Invocation(std::move(Self), Input, Ready(std::move(Tracked)))();
            return;
        }
        const auto Allocator = Net::get_associated_allocator(Tracked);
        Net::post(Activity_->Executor(),
            Net::bind_allocator(Allocator, Invocation(std::move(Self), Input, Ready(std::move(Tracked)))));
    }

    auto IoTransport::Reserve(const Transport::Detail::IoRequest& Input, std::shared_ptr<IoTransport> Carrier)
        -> std::expected<Transport::Detail::IoActivity::Operation, Fault::Failure>
    {
        if (std::holds_alternative<Transport::Detail::ShutdownRequest>(Input))
            return Activity_->TryAcquireControl(std::move(Carrier));
        return Activity_->TryAcquire(std::move(Carrier));
    }

    auto IoTransport::Execute(Transport::Detail::IoRequest Input, Completion Handler)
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

    auto IoTransport::ReadSome(std::span<std::byte> Buffer)
        -> Net::awaitable<IoResult>
    {
        return AwaitOperation(Initiation{weak_from_this().lock(),
            Transport::Detail::ReadRequest{Buffer, false}, Activity_->Executor(), false});
    }

    auto IoTransport::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<IoResult>
    {
        return AwaitOperation(Initiation{weak_from_this().lock(),
            Transport::Detail::WriteRequest{Buffer, false}, Activity_->Executor(), false});
    }

    auto IoTransport::ReadExact(std::span<std::byte> Buffer)
        -> Net::awaitable<IoResult>
    {
        return AwaitOperation(Initiation{weak_from_this().lock(),
            Transport::Detail::ReadRequest{Buffer, true}, Activity_->Executor(), false});
    }

    auto IoTransport::WriteExact(std::span<const std::byte> Buffer)
        -> Net::awaitable<IoResult>
    {
        return AwaitOperation(Initiation{weak_from_this().lock(),
            Transport::Detail::WriteRequest{Buffer, true}, Activity_->Executor(), false});
    }

    auto IoTransport::WriteShutdown()
        -> Net::awaitable<ControlResult>
    {
        return AwaitShutdown(Initiation{weak_from_this().lock(), Transport::Detail::ShutdownRequest{},
            Activity_->Executor(), false});
    }

    Transport::IoAdapter::IoAdapter(SharedIoTransport Owner) : Owner_(std::move(Owner))
    {
        if (!Owner_)
        {
            throw std::invalid_argument("carrier stream requires an owner");
        }
    }

    auto Transport::IoAdapter::ReadSome(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Owner_->ReadSome(Buffer);
    }

    auto Transport::IoAdapter::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Owner_->WriteSome(Buffer);
    }

    auto Transport::IoAdapter::ShutdownWrite()
        -> Net::awaitable<ControlResult>
    {
        co_return co_await Owner_->WriteShutdown();
    }

    auto Transport::IoAdapter::Executor() const
        -> Net::any_io_executor
    {
        return Owner_->Executor();
    }
} // namespace Prism
