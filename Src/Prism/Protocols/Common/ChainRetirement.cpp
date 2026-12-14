/**
 * @file ChainRetirement.cpp
 * @brief 传输链统一关闭、逐层 Activity 排空与失败实物回收实现。
 */
#include <Prism/Protocols/Common/ChainRetirement.hpp>

#include <Prism/Infra/Executor/IoContextOwner.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <cstddef>
#include <exception>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Protocol::Common
{
    namespace Net = boost::asio;

    namespace
    {
        [[nodiscard]] auto FailureFromException(const std::exception_ptr Exception) noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                if (Exception)
                    std::rethrow_exception(Exception);
            }
            catch (const boost::system::system_error& Error)
            {
                const auto Native = static_cast<std::error_code>(Error.code());
                return {Prism::Fault::ToCode(Native), Native};
            }
            catch (const std::system_error& Error)
            {
                return {Prism::Fault::ToCode(Error.code()), Error.code()};
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError};
            }
            return {Prism::Fault::Code::IoError};
        }

        auto PublishFatal(const Net::any_io_executor& Executor, const std::exception_ptr Exception) noexcept
            -> void
        {
            try
            {
                if (const auto Owner = Prism::Executor::IoContextOwner::Find(Executor); Owner && Owner->Fatal)
                    Owner->Fatal->Publish(Exception);
            }
            catch (...)
            {
            }
        }

        [[nodiscard]] auto FailureFromExecutorException(const Net::any_io_executor& Executor,
            const std::exception_ptr Exception) noexcept
            -> Prism::Fault::Failure
        {
            PublishFatal(Executor, Exception);
            return FailureFromException(Exception);
        }

        auto PreserveFailure(Prism::Fault::Failure& Primary, const Prism::Fault::Failure& Next) noexcept
            -> void
        {
            if (!Primary.Failed())
                Primary = Next;
            else if (!Primary.Native && Next.Native)
                Primary.Native = Next.Native;
        }

        [[nodiscard]] auto ActivityAt(const SharedIoTransport& Transport, std::size_t Index,
            bool& Found) noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction>
        {
            auto* Layer = Transport.get();
            while (Layer && Index != 0)
            {
                Layer = Layer->NextLayer();
                --Index;
            }
            Found = Layer != nullptr;
            if (!Layer)
                return {};
            return Layer->Activity();
        }
    } // namespace

    struct ChainRetirement::PinnedRequest final
    {
        SharedIoTransport Transport;
        Prism::Fault::Failure Primary;
        std::exception_ptr FirstException;
    };

    struct ChainRetirement::Delivery final
    {
        std::shared_ptr<ChainRetirement> Owner;
        bool Invoked{false};

        explicit Delivery(std::shared_ptr<ChainRetirement> Value) : Owner(std::move(Value))
        {
        }

        Delivery(Delivery&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
        {
        }

        ~Delivery()
        {
            if (Owner && !Invoked)
            {
                Owner->Record({Prism::Fault::Code::Blocked});
                Owner->Scheduled_.store(false, std::memory_order_release);
            }
        }

        auto operator()()
            -> void
        {
            Invoked = true;
            Owner->StartRetry();
        }
    };

    struct ChainRetirement::Completion final
    {
        std::shared_ptr<ChainRetirement> Owner;
        bool Invoked{false};

        explicit Completion(std::shared_ptr<ChainRetirement> Value) : Owner(std::move(Value))
        {
        }

        Completion(Completion&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
        {
        }

        ~Completion()
        {
            if (Owner && !Invoked)
            {
                Owner->Record({Prism::Fault::Code::Blocked});
                Owner->Scheduled_.store(false, std::memory_order_release);
            }
        }

        auto operator()(std::exception_ptr Exception, std::expected<void, Prism::Fault::Failure> Result)
            -> void
        {
            Invoked = true;
            if (Exception)
                Owner->Record(FailureFromExecutorException(Owner->Reclaimer_->Executor(), Exception));
            else if (!Result && !Owner->Retired_.load(std::memory_order_acquire))
                Owner->Record(Result.error());
            Owner->Scheduled_.store(false, std::memory_order_release);
            if (Owner->Retired_.load(std::memory_order_acquire))
                Owner->Storage_->Collect();
        }
    };

    ChainRetirement::ChainRetirement(SharedIoTransport Transport)
        : Transport_(std::move(Transport)),
          Storage_(Prism::Executor::IoContextOwner::Storage(Transport_->Executor())),
          Reclaimer_(Prism::Executor::ExecutorReaper::Create(Transport_->Executor()))
    {
        for (auto* Layer = Transport_.get(); Layer; Layer = Layer->NextLayer())
            Activities_.push_back(Layer->Activity());
    }

    auto ChainRetirement::RetireAndDrain(SharedIoTransport Transport)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Transport)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});

        const auto Executor = Transport->Executor();
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        std::shared_ptr<ChainRetirement> Owner;
        std::optional<Prism::Fault::Failure> ConstructionFailure;
        std::exception_ptr ConstructionException;
        try
        {
            Owner = std::shared_ptr<ChainRetirement>(new ChainRetirement(Transport));
        }
        catch (...)
        {
            ConstructionException = std::current_exception();
            ConstructionFailure = FailureFromException(ConstructionException);
        }
        if (!Owner)
        {
            struct PinnedRetireRunner final
            {
                [[nodiscard]] static auto Run(PinnedRequest Request)
                    -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
                {
                    co_await Net::this_coro::throw_if_cancelled(false);
                    co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                    auto Capture = [&Request](const std::exception_ptr Exc) noexcept
                    {
                        if (!Request.FirstException)
                            Request.FirstException = Exc;
                        PreserveFailure(Request.Primary, FailureFromException(Exc));
                    };
                    try
                    {
                        if (const auto Cancel = Request.Transport->Cancel(); !Cancel)
                            PreserveFailure(Request.Primary, Cancel.error());
                    }
                    catch (...)
                    {
                        Capture(std::current_exception());
                    }
                    try
                    {
                        if (const auto Close = Request.Transport->Close(); !Close)
                            PreserveFailure(Request.Primary, Close.error());
                    }
                    catch (...)
                    {
                        Capture(std::current_exception());
                    }
                    for (std::size_t Index = 0;; ++Index)
                    {
                        bool Found = false;
                        const auto Activity = ActivityAt(Request.Transport, Index, Found);
                        if (!Found)
                            break;
                        if (!Activity)
                        {
                            PreserveFailure(Request.Primary, {Prism::Fault::Code::InvalidArgument});
                            break;
                        }
                        try
                        {
                            if (const auto Drained = co_await Activity->Drain(); !Drained)
                                PreserveFailure(Request.Primary, Drained.error());
                        }
                        catch (...)
                        {
                            Capture(std::current_exception());
                        }
                    }
                    if (Request.FirstException)
                        PublishFatal(Request.Transport->Executor(), Request.FirstException);
                    co_return std::unexpected(Request.Primary);
                }
            };
            try
            {
                co_return co_await Net::co_spawn(
                    Executor, PinnedRetireRunner::Run(PinnedRequest{std::move(Transport), *ConstructionFailure,
                                  ConstructionException}),
                    Net::use_awaitable);
            }
            catch (...)
            {
                const auto SpawnFailure = FailureFromExecutorException(Executor, std::current_exception());
                if (!ConstructionFailure->Native && SpawnFailure.Native)
                    ConstructionFailure->Native = SpawnFailure.Native;
                co_return std::unexpected(*ConstructionFailure);
            }
        }

        Owner->Storage_->Retain(Owner);
        std::expected<void, Prism::Fault::Failure> Result;
        try
        {
            Result = co_await Net::co_spawn(Owner->Reclaimer_->Executor(), Owner->RetireOnExecutor(),
                Net::use_awaitable);
        }
        catch (...)
        {
            const auto Failure = FailureFromExecutorException(Executor, std::current_exception());
            Owner->Record(Failure);
            Owner->Hold();
            co_return std::unexpected(Failure);
        }
        if (!Owner->Retired_.load(std::memory_order_acquire))
        {
            if (!Result)
                Owner->Record(Result.error());
            Owner->Hold();
        }
        Owner->Storage_->Collect();
        co_return Result;
    }

    auto ChainRetirement::RequestRetirement()
        -> void
    {
        if (Retired_.load(std::memory_order_acquire) || Scheduled_.exchange(true, std::memory_order_acq_rel))
            return;
        try
        {
            if (auto Result = Reclaimer_->Post(Delivery(shared_from_this())); !Result)
            {
                Scheduled_.store(false, std::memory_order_release);
                Record(Result.error());
            }
        }
        catch (...)
        {
            Scheduled_.store(false, std::memory_order_release);
            Record(FailureFromExecutorException(Reclaimer_->Executor(), std::current_exception()));
        }
    }

    auto ChainRetirement::IsRetired() const noexcept
        -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    auto ChainRetirement::IsDispatchUnavailable() const noexcept
        -> bool
    {
        return !Reclaimer_->CanDispatch();
    }

    auto ChainRetirement::RetireOnExecutor()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        std::expected<void, Prism::Fault::Failure> FirstFailure;
        std::exception_ptr FirstException;
        std::expected<void, Prism::Fault::Failure> Cancel;
        try
        {
            Cancel = Transport_->Cancel();
        }
        catch (...)
        {
            FirstException = std::current_exception();
            Cancel = std::unexpected(FailureFromException(FirstException));
        }
        if (!Cancel)
            FirstFailure = std::unexpected(Cancel.error());

        std::expected<void, Prism::Fault::Failure> Close;
        try
        {
            Close = Transport_->Close();
        }
        catch (...)
        {
            const auto Exception = std::current_exception();
            if (!FirstException)
                FirstException = Exception;
            Close = std::unexpected(FailureFromException(Exception));
        }
        if (!Close && FirstFailure)
            FirstFailure = std::unexpected(Close.error());

        bool AllDrained = true;
        for (const auto& Activity : Activities_)
        {
            std::expected<void, Prism::Fault::Failure> Drained;
            try
            {
                Drained = co_await Activity->Drain();
            }
            catch (...)
            {
                const auto Exception = std::current_exception();
                if (!FirstException)
                    FirstException = Exception;
                Drained = std::unexpected(FailureFromException(Exception));
            }
            if (!Drained)
            {
                AllDrained = false;
                if (FirstFailure)
                    FirstFailure = std::unexpected(Drained.error());
            }
        }

        if (Close && AllDrained)
        {
            Retired_.store(true, std::memory_order_release);
            Transport_.reset();
            Activities_.clear();
        }
        if (FirstException)
            PublishFatal(Reclaimer_->Executor(), FirstException);
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ChainRetirement::StartRetry()
        -> void
    {
        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(Reclaimer_->Executor(), RetireOnExecutor(), Completion(std::move(Self)));
        }
        catch (...)
        {
            Record(FailureFromExecutorException(Reclaimer_->Executor(), std::current_exception()));
            Scheduled_.store(false, std::memory_order_release);
        }
    }

    auto ChainRetirement::Record(const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        static_cast<void>(Failure_.TrySet(Failure));
        Storage_->Retain(shared_from_this());
    }

    auto ChainRetirement::Hold() noexcept
        -> void
    {
        Storage_->Retain(shared_from_this());
        RequestRetirement();
    }
} // namespace Prism::Protocol::Common
