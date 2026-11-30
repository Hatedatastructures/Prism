/** @file TlsStream.cpp @brief 公开 TLS facade 与私有 engine 的 owning 转发。 */
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/Detail/TlsDataPlane.hpp>
#include <Prism/Transport/Detail/TlsEngine.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <memory>
#include <utility>
#include <vector>

namespace Prism::Transport::Detail
{
    namespace
    {
        /** @brief 复用载体已有的串行域；普通多线程执行器才建立 TLS strand。 */
        [[nodiscard]] auto SerialTlsExecutor(const Net::any_io_executor& Executor) -> Net::any_io_executor
        {
            if (Executor.target<Net::strand<Net::any_io_executor>>())
                return Executor;
            return Net::make_strand(Executor);
        }

        class TlsResultQueue final : public AssociatedCompletion<IoCompletion>
        {
        public:
            explicit TlsResultQueue(TlsResultRequest Request)
                : AssociatedCompletion(std::move(Request.Handler)), Carrier_(std::move(Request.Carrier)),
                  Result_(std::move(Request.Result))
            {
            }

            auto operator()() -> void
            {
                std::move(this->Handler_)(std::move(Result_));
            }

        private:
            std::shared_ptr<TlsStream> Carrier_;
            Prism::IoResult Result_;
        };
    } // namespace

    auto PostTlsResult(TlsResultRequest Request) -> void
    {
        if (!Request.Handler)
            return;
        const auto QueueTarget = Request.QueueExecutor;
        TlsResultQueue Delivery(std::move(Request));
        Net::post(QueueTarget, std::move(Delivery));
    }

    TlsEngine::TlsEngine(Connector Next, Net::ssl::context& Context)
        : Next_(std::move(Next)), Executor_(SerialTlsExecutor(Next_.get_executor())),
          Input_(Next_, Executor_), Core_(Context.native_handle(), Executor_),
          Activity_(std::make_shared<IoActivity>(Executor_, IoActivity::RetirementPolicy::OperationsDrained))
    {
    }

    TlsEngine::~TlsEngine() = default;

    auto TlsEngine::Activity() const noexcept -> std::shared_ptr<Prism::Contract::CarrierActivity>
    {
        return Activity_;
    }

    auto TlsEngine::IsIdle() const noexcept -> bool
    {
        return Activity_->IsIdle();
    }

    auto TlsEngine::get_executor() const noexcept -> executor_type
    {
        return Executor_;
    }

    auto TlsEngine::next_layer() noexcept -> Connector&
    {
        return Next_;
    }

    auto TlsEngine::next_layer() const noexcept -> const Connector&
    {
        return Next_;
    }

    auto TlsEngine::lowest_layer() noexcept -> Prism::Transmission&
    {
        return Next_.lowest_layer();
    }

    auto TlsEngine::native_handle() noexcept -> SSL*
    {
        return Core_.engine_.native_handle();
    }

    auto TlsEngine::ReadSome(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input,
        IoCompletion Handler) -> void
    {
        Initiate<ReadStart, false>(std::move(Carrier), ReadStart{Net::buffer(Input.data(), Input.size())},
            std::move(Handler));
    }

    auto TlsEngine::ReadSomeBound(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input,
        IoCompletion Handler) -> void
    {
        Initiate<ReadStart, true>(std::move(Carrier), ReadStart{Net::buffer(Input.data(), Input.size())},
            std::move(Handler));
    }

    auto TlsEngine::WriteSome(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input,
        IoCompletion Handler) -> void
    {
        Initiate<WriteStart, false>(std::move(Carrier), WriteStart{Net::buffer(Input.data(), Input.size())},
            std::move(Handler));
    }

    auto TlsEngine::WriteSomeBound(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input,
        IoCompletion Handler) -> void
    {
        Initiate<WriteStart, true>(std::move(Carrier), WriteStart{Net::buffer(Input.data(), Input.size())},
            std::move(Handler));
    }

    auto TlsEngine::WriteShutdown(std::shared_ptr<TlsStream> Carrier, IoCompletion Handler) -> void
    {
        Initiate<WriteShutdownStart, false>(std::move(Carrier), WriteShutdownStart{}, std::move(Handler));
    }

    auto TlsEngine::WriteShutdownBound(std::shared_ptr<TlsStream> Carrier, IoCompletion Handler) -> void
    {
        Initiate<WriteShutdownStart, true>(std::move(Carrier), WriteShutdownStart{}, std::move(Handler));
    }

    auto TlsEngine::ReadRelay(std::shared_ptr<TlsStream> Carrier, std::span<std::byte> Input)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Carrier)
            co_return Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}};
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
            co_await Net::dispatch(Executor_, Net::use_awaitable);
        if (DataPlaneActive_)
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        if (Input.empty())
            co_return Prism::IoResult{};
        auto Token = Net::as_tuple(Net::use_awaitable);
        auto [Error, Bytes] =
            co_await Net::async_initiate<decltype(Token), void(boost::system::error_code, std::size_t)>(
                RelayInitiation<ReadStart>{this, ReadStart{Net::buffer(Input.data(), Input.size())},
                    std::move(Carrier)}, Token);
        co_return Prism::IoResult{Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto TlsEngine::WriteRelay(std::shared_ptr<TlsStream> Carrier, std::span<const std::byte> Input)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Carrier)
            co_return Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}};
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
            co_await Net::dispatch(Executor_, Net::use_awaitable);
        if (DataPlaneActive_)
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        if (Input.empty())
            co_return Prism::IoResult{};
        auto Token = Net::as_tuple(Net::use_awaitable);
        auto [Error, Bytes] =
            co_await Net::async_initiate<decltype(Token), void(boost::system::error_code, std::size_t)>(
                RelayInitiation<WriteStart>{this, WriteStart{Net::buffer(Input.data(), Input.size())},
                    std::move(Carrier)},
                Token);
        co_return Prism::IoResult{Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto TlsEngine::WriteShutdownRelay(std::shared_ptr<TlsStream> Carrier)
        -> Net::awaitable<Prism::Transmission::ControlResult>
    {
        if (!Carrier)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
            co_await Net::dispatch(Executor_, Net::use_awaitable);
        if (DataPlaneActive_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        auto Token = Net::as_tuple(Net::use_awaitable);
        auto [Error] = co_await Net::async_initiate<decltype(Token), void(boost::system::error_code)>(
            RelayInitiation<WriteShutdownStart>{this, WriteShutdownStart{}, std::move(Carrier)}, Token);
        if (Error)
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        co_return Prism::Transmission::ControlResult{};
    }

    auto TlsEngine::Handshake(std::shared_ptr<TlsStream> Carrier,
        const Net::ssl::stream_base::handshake_type Side, IoCompletion Handler) -> void
    {
        Initiate<HandshakeStart, true>(std::move(Carrier), HandshakeStart{Side}, std::move(Handler));
    }

    auto TlsEngine::Shutdown(std::shared_ptr<TlsStream> Carrier, IoCompletion Handler) -> void
    {
        Initiate<ShutdownStart, true>(std::move(Carrier), ShutdownStart{}, std::move(Handler));
    }

    auto TlsEngine::TryAcquireDataPlaneDriver() noexcept -> std::optional<DataPlaneDriver>
    {
        const auto* Strand = Executor_.target<Net::strand<Net::any_io_executor>>();
        if (!Strand || !Strand->running_in_this_thread() || DataPlaneActive_ || !Activity_->IsIdle() ||
            RelayActive_.load(std::memory_order_acquire) != 0)
            return std::nullopt;
        auto* Ssl = Core_.engine_.native_handle();
        if (!Ssl || ::SSL_in_init(Ssl) != 0)
            return std::nullopt;
        DataPlaneActive_ = true;
        const auto Pending = Core_.input_;
        return DataPlaneDriver{Core_.engine_, Pending, Input_.HasLeafDiagnostics() ? &Input_ : nullptr,
            {Core_.input_buffer_, Core_.output_buffer_}};
    }

    auto TlsEngine::CommitDataPlaneDriver() noexcept -> void
    {
        Core_.input_ = Net::const_buffer(nullptr, 0);
    }

    auto TlsEngine::TakeDataPlaneLease(Reliable* Leaf) noexcept -> std::unique_ptr<IByteStream>
    {
        return Input_.TakeDuplexLease(Leaf);
    }

    auto TlsEngine::ReleaseDataPlaneDriver() noexcept -> void
    {
        DataPlaneActive_ = false;
    }
} // namespace Prism::Transport::Detail

namespace Prism::Transport
{
    TlsStream::TlsStream(Connector Next, Net::ssl::context& Context)
        : Engine_(std::make_unique<Detail::TlsEngine>(std::move(Next), Context))
    {
    }

    TlsStream::~TlsStream() = default;

    auto TlsStream::ToAsioError(const Prism::Fault::Failure& Failure) -> boost::system::error_code
    {
        return Detail::ToAsioFailure(Failure);
    }

    auto TlsStream::PostAsioResult(executor_type QueueExecutor, Prism::Transmission::Completion Handler,
        Prism::IoResult Result) -> void
    {
        Detail::PostTlsResult({std::move(QueueExecutor), {}, std::move(Handler), std::move(Result)});
    }

    auto TlsStream::Activity() const noexcept -> std::shared_ptr<Prism::Contract::CarrierActivity>
    {
        return Engine_->Activity();
    }

    auto TlsStream::IsIdle() const noexcept -> bool
    {
        return Engine_->IsIdle();
    }

    auto TlsStream::get_executor() const noexcept -> executor_type
    {
        return Engine_->get_executor();
    }

    auto TlsStream::next_layer() noexcept -> Connector&
    {
        return Engine_->next_layer();
    }

    auto TlsStream::next_layer() const noexcept -> const Connector&
    {
        return Engine_->next_layer();
    }

    auto TlsStream::lowest_layer() noexcept -> Prism::Transmission&
    {
        return Engine_->lowest_layer();
    }

    auto TlsStream::native_handle() noexcept -> SSL*
    {
        return Engine_->native_handle();
    }

    auto TlsStream::AcquireDataPlane(std::shared_ptr<Reliable> Leaf, executor_type Executor)
        -> std::unique_ptr<IByteStream>
    {
        return AcquireDataPlaneImpl(std::move(Leaf), std::move(Executor), true);
    }

    auto TlsStream::AcquirePreparedDataPlane(std::shared_ptr<Reliable> Leaf, executor_type Executor)
        -> std::unique_ptr<IByteStream>
    {
        return AcquireDataPlaneImpl(std::move(Leaf), std::move(Executor), false);
    }

    auto TlsStream::AcquireDataPlaneImpl(std::shared_ptr<Reliable> Leaf, executor_type Executor,
        const bool Commit) -> std::unique_ptr<IByteStream>
    {
        if (!Leaf || !Leaf->IsOpen() || Executor != Engine_->get_executor())
            return nullptr;
        auto Driver = Engine_->TryAcquireDataPlaneDriver();
        if (!Driver)
            return nullptr;
        auto Lease = Engine_->TakeDataPlaneLease(Leaf.get());
        if (!Lease)
        {
            Engine_->ReleaseDataPlaneDriver();
            return nullptr;
        }
        try
        {
            Detail::TlsDataPlane::Input Input{Driver->Engine, std::move(Leaf),
                std::span<const std::byte>(
                    static_cast<const std::byte*>(Driver->PendingInput.data()), Driver->PendingInput.size()),
                std::move(Executor), Driver->Diagnostics, std::move(Lease), Driver->Scratch};
            auto Plane = std::make_unique<Detail::TlsDataPlane>(std::move(Input));
            if (Commit)
                Engine_->CommitDataPlaneDriver();
            return Plane;
        }
        catch (...)
        {
            Engine_->ReleaseDataPlaneDriver();
            return nullptr;
        }
    }

    auto TlsStream::CommitPreparedDataPlane() noexcept -> void
    {
        Engine_->CommitDataPlaneDriver();
    }

    auto TlsStream::ReleaseDataPlane() noexcept -> void
    {
        Engine_->ReleaseDataPlaneDriver();
    }

    auto TlsStream::ReadSome(std::span<std::byte> Input, Prism::Transmission::Completion Handler) -> void
    {
        auto Owner = weak_from_this().lock();
        if (!Owner)
        {
            Detail::PostTlsResult(
                {get_executor(), {}, std::move(Handler), {0, {Prism::Fault::Code::InvalidArgument}}});
            return;
        }
        Engine_->ReadSome(std::move(Owner), Input, std::move(Handler));
    }

    auto TlsStream::WriteSome(std::span<const std::byte> Input, Prism::Transmission::Completion Handler)
        -> void
    {
        auto Owner = weak_from_this().lock();
        if (!Owner)
        {
            Detail::PostTlsResult(
                {get_executor(), {}, std::move(Handler), {0, {Prism::Fault::Code::InvalidArgument}}});
            return;
        }
        Engine_->WriteSome(std::move(Owner), Input, std::move(Handler));
    }

    auto TlsStream::WriteShutdown(Prism::Transmission::Completion Handler) -> void
    {
        auto Owner = weak_from_this().lock();
        if (!Owner)
        {
            Detail::PostTlsResult(
                {get_executor(), {}, std::move(Handler), {0, {Prism::Fault::Code::InvalidArgument}}});
            return;
        }
        Engine_->WriteShutdown(std::move(Owner), std::move(Handler));
    }

    auto TlsStream::ReadRelay(std::span<std::byte> Input) -> Net::awaitable<Prism::IoResult>
    {
        return Engine_->ReadRelay(weak_from_this().lock(), Input);
    }

    auto TlsStream::WriteRelay(std::span<const std::byte> Input) -> Net::awaitable<Prism::IoResult>
    {
        return Engine_->WriteRelay(weak_from_this().lock(), Input);
    }

    auto TlsStream::WriteShutdownRelay() -> Net::awaitable<Prism::Transmission::ControlResult>
    {
        return Engine_->WriteShutdownRelay(weak_from_this().lock());
    }

    auto TlsStream::StartReadSome(std::shared_ptr<TlsStream> Owner, std::span<std::byte> Input,
        Prism::Transmission::Completion Handler) -> void
    {
        Engine_->ReadSomeBound(std::move(Owner), Input, std::move(Handler));
    }

    auto TlsStream::StartWriteSome(std::shared_ptr<TlsStream> Owner, std::span<const std::byte> Input,
        Prism::Transmission::Completion Handler) -> void
    {
        Engine_->WriteSomeBound(std::move(Owner), Input, std::move(Handler));
    }

    auto TlsStream::StartWriteShutdown(std::shared_ptr<TlsStream> Owner,
        Prism::Transmission::Completion Handler) -> void
    {
        Engine_->WriteShutdownBound(std::move(Owner), std::move(Handler));
    }

    auto TlsStream::StartHandshake(std::shared_ptr<TlsStream> Owner,
        const Net::ssl::stream_base::handshake_type Side, Prism::Transmission::Completion Handler) -> void
    {
        Engine_->Handshake(std::move(Owner), Side, std::move(Handler));
    }

    auto TlsStream::StartShutdown(std::shared_ptr<TlsStream> Owner, Prism::Transmission::Completion Handler)
        -> void
    {
        Engine_->Shutdown(std::move(Owner), std::move(Handler));
    }
} // namespace Prism::Transport
