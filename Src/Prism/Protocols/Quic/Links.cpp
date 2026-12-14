/**
 * @file Links.cpp
 * @brief QUIC stream/datagram IoTransport 适配器实现。
 */
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Quic/PacketLink.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <new>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace Prism::Quic::Detail
{
    /** @brief 汇合 adapter 前门与单流 provider 的真实退休回执。 */
    class AdaptAct final : public Prism::Contract::TransportAction,
                           public std::enable_shared_from_this<AdaptAct>
    {
        /** @brief 持有两个活动回执的共享状态。 */
        struct State;

    public:
        /**
         * @brief 汇合 adapter 和单流 provider 的活动回执。
         * @param Parent adapter 前门的活动回执，不能为空。
         * @param Provider 单流 provider 的活动回执，不能为空。
         * @throws std::invalid_argument 任一回执为空。
         */
        AdaptAct(std::shared_ptr<Prism::Contract::TransportAction> Parent,
            std::shared_ptr<Prism::Contract::TransportAction> Provider);

        /** @brief 释放组合活动的共享状态。 */
        ~AdaptAct() override;

        /** @brief 封止 adapter 前门的活动预约。 */
        auto Seal() noexcept
            -> void override;

        /**
         * @brief 获取 adapter 前门的执行器。
         * @return 前门活动回执使用的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override;

        /**
         * @brief 查询两个活动回执的退休状态。
         * @return 两者均已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 依次等待 adapter 与 provider 活动排空。
         * @return 两者均退休时成功；活动失败或尚未退休时返回错误。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    private:
        /**
         * @brief 校验并持有两个活动回执。
         * @param Parent adapter 前门回执。
         * @param Provider 单流 provider 回执。
         * @return 持有两个回执的共享状态。
         * @throws std::invalid_argument 任一回执为空。
         */
        [[nodiscard]] static auto MakeState(std::shared_ptr<Prism::Contract::TransportAction> Parent,
            std::shared_ptr<Prism::Contract::TransportAction> Provider)
            -> std::shared_ptr<State>;

        /**
         * @brief 保活状态并等待两个活动回执排空。
         * @param Owner 按值持有的组合活动状态。
         * @return 等待结束；成功表示两者已退休，失败返回排空错误。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 组合活动的共享状态。 */
        std::shared_ptr<State> State_;
    };

    /** @brief 保存适配器及底层提供者的活动句柄。 */
    struct AdaptAct::State final
    {
        State(std::shared_ptr<Prism::Contract::TransportAction> ParentValue,
            std::shared_ptr<Prism::Contract::TransportAction> ProviderValue)
            : Parent(std::move(ParentValue)), Provider(std::move(ProviderValue))
        {
        }

        std::shared_ptr<Prism::Contract::TransportAction> Parent;
        std::shared_ptr<Prism::Contract::TransportAction> Provider;
    };

    AdaptAct::AdaptAct(std::shared_ptr<Prism::Contract::TransportAction> Parent,
        std::shared_ptr<Prism::Contract::TransportAction> Provider)
        : State_(MakeState(std::move(Parent), std::move(Provider)))
    {
    }

    AdaptAct::~AdaptAct() = default;

    auto AdaptAct::Seal() noexcept
        -> void
    {
        State_->Parent->Seal();
    }

    [[nodiscard]] auto AdaptAct::Executor() const
        -> boost::asio::any_io_executor
    {
        return State_->Parent->Executor();
    }

    [[nodiscard]] auto AdaptAct::IsRetired() const noexcept
        -> bool
    {
        return State_->Parent->IsRetired() && State_->Provider->IsRetired();
    }

    [[nodiscard]] auto AdaptAct::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return DrainState(State_);
    }

    [[nodiscard]] auto AdaptAct::MakeState(std::shared_ptr<Prism::Contract::TransportAction> Parent,
        std::shared_ptr<Prism::Contract::TransportAction> Provider)
        -> std::shared_ptr<State>
    {
        if (!Parent || !Provider)
        {
            throw std::invalid_argument("QUIC stream activity requires both real owners");
        }
        return std::make_shared<State>(std::move(Parent), std::move(Provider));
    }

    [[nodiscard]] auto AdaptAct::DrainState(std::shared_ptr<State> Owner)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        const auto Parent = co_await Owner->Parent->Drain();
        const auto Provider = co_await Owner->Provider->Drain();
        if (!Parent)
        {
            co_return std::unexpected(Parent.error());
        }
        if (!Provider)
        {
            co_return std::unexpected(Provider.error());
        }
        if (!Owner->Parent->IsRetired() || !Owner->Provider->IsRetired())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Quic::Detail

namespace Prism::Quic
{
    namespace
    {
        [[nodiscard]] auto ShutdownException(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure
        {
            return Prism::Fault::FromException(std::move(Error), Prism::Fault::Code::IoError,
                Prism::Fault::Code::IoError);
        }
    } // namespace

    /** @brief 连接 co_spawn 的提交结果与真实 FIN 回执，仅发布一次完成。 */
    struct StreamLink::ShutdownSubmission final
    {
        static constexpr std::uint8_t Started = 1U;
        static constexpr std::uint8_t Finished = 2U;
        static constexpr std::uint8_t Submitted = 4U;
        static constexpr std::uint8_t SubmitFailed = 8U;
        static constexpr std::uint8_t Delivered = 16U;

        ShutdownSubmission(Net::any_io_executor Executor, Completion& Value) noexcept
            : Queue(std::move(Executor)), Handler(std::move(Value))
        {
        }

        [[nodiscard]] auto Invoke() noexcept
            -> bool
        {
            auto Current = State.load(std::memory_order_acquire);
            for (;;)
            {
                if ((Current & (Started | SubmitFailed)) != 0U)
                    return false;
                if (State.compare_exchange_weak(Current, static_cast<std::uint8_t>(Current | Started),
                        std::memory_order_acq_rel, std::memory_order_acquire))
                    return true;
            }
        }

        auto Complete(Prism::IoResult Value)
            -> void
        {
            Result = std::move(Value);
            State.fetch_or(Finished, std::memory_order_acq_rel);
            Deliver();
        }

        auto Submit(const Prism::Fault::Failure Failure = {})
            -> void
        {
            if (Failure.Failed())
                SubmissionFailure = Failure;
            auto Current = State.load(std::memory_order_acquire);
            for (;;)
            {
                auto Next = static_cast<std::uint8_t>(Current | Submitted);
                if (Failure.Failed())
                {
                    Next = static_cast<std::uint8_t>(Next | SubmitFailed);
                    if ((Current & Started) == 0U)
                        Next = static_cast<std::uint8_t>(Next | Finished);
                }
                if (State.compare_exchange_weak(Current, Next, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                    break;
            }
            Deliver();
        }

        auto CoroutineReturned(std::exception_ptr Error) noexcept
            -> void
        {
            if (!Error)
                return;
            const auto Current = State.load(std::memory_order_acquire);
            if ((Current & Finished) != 0U || ((Current & Started) == 0U && !Invoke()))
                return;
            try
            {
                Complete({0U, ShutdownException(std::move(Error))});
            }
            catch (...)
            {
            }
        }

        auto Deliver()
            -> void
        {
            auto Current = State.load(std::memory_order_acquire);
            for (;;)
            {
                if ((Current & (Submitted | Finished)) != (Submitted | Finished) ||
                    (Current & Delivered) != 0U)
                    return;
                if (State.compare_exchange_weak(Current, static_cast<std::uint8_t>(Current | Delivered),
                        std::memory_order_acq_rel, std::memory_order_acquire))
                    break;
            }
            auto Value = [&]() -> Prism::IoResult
            {
                if ((Current & SubmitFailed) != 0U)
                {
                    return {0U, SubmissionFailure};
                }
                return Result;
            }();
            Prism::IoTransport::PostResult(Queue, std::move(Handler), std::move(Value));
        }

        Net::any_io_executor Queue;
        Completion Handler;
        std::atomic<std::uint8_t> State{0U};
        Prism::IoResult Result{};
        Prism::Fault::Failure SubmissionFailure{};
    };

    auto StreamLink::StartWriteShutdown(Completion Handler)
        -> void
    {
        std::shared_ptr<StreamLink> Value;
        std::shared_ptr<ShutdownSubmission> Submission;
        try
        {
            Value = Owner();
            Submission = std::allocate_shared<ShutdownSubmission>(Handler.get_allocator(), Ex_, Handler);
        }
        catch (...)
        {
            Prism::IoTransport::PostResult(Ex_, std::move(Handler),
                {0U, ShutdownException(std::current_exception())});
            return;
        }
        try
        {
            Net::co_spawn(Ex_, CompleteWriteShutdown(std::move(Value), Submission),
                [Submission](std::exception_ptr Error) { Submission->CoroutineReturned(std::move(Error)); });
        }
        catch (...)
        {
            Submission->Submit(ShutdownException(std::current_exception()));
            return;
        }
        Submission->Submit();
    }

    [[nodiscard]] auto StreamLink::ResolveExecutor(const Net::any_io_executor& Executor,
        const SharedStreamProvider& Provider)
        -> Net::any_io_executor
    {
        if (Provider)
        {
            const auto ProviderExecutor = Provider->Executor();
            if (ProviderExecutor)
                return ProviderExecutor;
        }
        if (Executor)
            return Executor;
        throw std::invalid_argument("StreamLink requires an executor");
    }

    StreamLink::StreamLink(Net::any_io_executor Executor, SharedStreamProvider Provider,
        std::optional<Prism::Fault::Failure> InitialReadTerminal)
        : Prism::IoTransport(ResolveExecutor(Executor, Provider)), Ex_(ResolveExecutor(Executor, Provider)),
          Provider_(std::move(Provider)), Activity_(MakeActivity(Prism::IoTransport::Activity(), Provider_)),
          InitialReadTerminal_(std::move(InitialReadTerminal))
    {
    }

    [[nodiscard]] auto StreamLink::MakeActivity(std::shared_ptr<Prism::Contract::TransportAction> Parent,
        const SharedStreamProvider& Provider)
        -> std::shared_ptr<Detail::AdaptAct>
    {
        if (!Provider)
        {
            throw std::invalid_argument("QUIC stream adapter requires a provider");
        }
        const auto ProviderActivity = Provider->Activity();
        if (!ProviderActivity)
        {
            throw std::invalid_argument("QUIC stream provider requires an activity owner");
        }
        return std::make_shared<Detail::AdaptAct>(std::move(Parent), ProviderActivity);
    }

    [[nodiscard]] auto StreamLink::ReadPartial(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if (InitialReadTerminal_)
        {
            if (Buffer.empty())
                co_return Prism::IoResult{0, {}};
            co_return Prism::IoResult{0, *InitialReadTerminal_};
        }
        if (!Provider_)
        {
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(std::make_error_code(std::errc::bad_file_descriptor))};
        }
        std::error_code ErrorCode;
        const auto Read = co_await Provider_->Read(Buffer, ErrorCode);
        if (Read > Buffer.size())
        {
            co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::BadLength))};
        }
        if (ErrorCode)
        {
            co_return Prism::IoResult{Read, Prism::Fault::FromNative(ErrorCode)};
        }
        co_return Prism::IoResult{Read, {}};
    }

    [[nodiscard]] auto StreamLink::WritePartial(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Provider_)
        {
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(std::make_error_code(std::errc::bad_file_descriptor))};
        }
        std::error_code ErrorCode;
        const auto Written = co_await Provider_->Write(Buffer, ErrorCode);
        if (Written > Buffer.size())
        {
            co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::BadLength))};
        }
        if (ErrorCode)
        {
            co_return Prism::IoResult{Written, Prism::Fault::FromNative(ErrorCode)};
        }
        co_return Prism::IoResult{Written, {}};
    }

    [[nodiscard]] auto StreamLink::CompleteWriteShutdown(std::shared_ptr<StreamLink> Owner,
        std::shared_ptr<ShutdownSubmission> Submission)
        -> Net::awaitable<void>
    {
        if (!Submission->Invoke())
            co_return;
        Prism::IoResult Result;
        if (!Owner->Provider_)
        {
            Result.Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::bad_file_descriptor));
        }
        else
        {
            try
            {
                const auto Shutdown = co_await Owner->Provider_->ShutdownWrite();
                if (!Shutdown)
                {
                    Result.Failure = Shutdown.error();
                }
            }
            catch (...)
            {
                Result.Failure = ShutdownException(std::current_exception());
            }
        }
        Submission->Complete(std::move(Result));
    }

    [[nodiscard]] auto DgramLink::RequireProviderExecutor(const SharedDatagramProvider& Provider)
        -> Net::any_io_executor
    {
        if (!Provider || !Provider->Executor())
            throw std::invalid_argument("DgramLink requires a provider executor");
        return Provider->Executor();
    }

    [[nodiscard]] auto DgramLink::ReadPartial(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Provider_)
        {
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(std::make_error_code(std::errc::bad_file_descriptor))};
        }
        std::error_code ErrorCode;
        const auto Received = co_await Provider_->Receive(Buffer, ErrorCode);
        if (Received > Buffer.size())
        {
            co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::BadLength))};
        }
        if (ErrorCode)
        {
            co_return Prism::IoResult{Received, Prism::Fault::FromNative(ErrorCode)};
        }
        co_return Prism::IoResult{Received, {}};
    }

    [[nodiscard]] auto DgramLink::WritePartial(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Provider_)
        {
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(std::make_error_code(std::errc::bad_file_descriptor))};
        }
        std::error_code ErrorCode;
        const auto Written = co_await Provider_->Send(Buffer, ErrorCode);
        if (Written > Buffer.size())
        {
            co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::BadLength))};
        }
        if (ErrorCode)
        {
            co_return Prism::IoResult{Written, Prism::Fault::FromNative(ErrorCode)};
        }
        if (Written != Buffer.size())
        {
            co_return Prism::IoResult{Written, Prism::Fault::FromNative(make_error_code(Error::IoError))};
        }
        co_return Prism::IoResult{Written, {}};
    }

} // namespace Prism::Quic
