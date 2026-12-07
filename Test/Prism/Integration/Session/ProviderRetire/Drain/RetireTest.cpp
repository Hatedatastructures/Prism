/**
 * @file RetireTest.cpp
 * @brief 验证 provider 关闭会释放 Runtime Finalize 所等待的入站 view。
 */
#include <Prism/Contracts/Transport/MuxRootTicket.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/Owner.hpp>
#include <Prism/Protocols/Proxy/Vless/Session.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Network/TransportDomain.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <utility>

#include "../Coord/MuxProbe.hpp"

namespace Prism::Testing
{

    /** @brief 为 provider 退休测试提供固定代次标识。 */
    class ProviderRetirementTestGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return {};
        }
    };

    /** @brief 持有 provider 退休测试的代次、预约状态和执行器。 */
    struct ProviderRetirementTestMaterial final
    {
        Prism::Foundation::GenerationPin Generation;
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        Net::any_io_executor Executor;
    };

    using ProviderRetirementTestBinding = Prism::Protocols::ProviderLife<ProviderRetirementTestMaterial>;

    /** @brief 协调首轮与重试排空并记录调用和退休状态。 */
    struct ProviderRetirementRetryGate final
    {
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        explicit ProviderRetirementRetryGate(Net::any_io_executor Executor)
            : FirstDrainEntered(Executor, 1U), ReleaseFirstDrain(Executor, 1U),
              SecondDrainEntered(std::move(Executor), 1U)
        {
        }

        Signal FirstDrainEntered;
        Signal ReleaseFirstDrain;
        Signal SecondDrainEntered;
        std::atomic<std::size_t> DrainCalls{0U};
        std::atomic<bool> Retired{false};
    };

    /** @brief 首次 drain 等待释放后返回配置错误，后续 drain 标记退休。 */
    class ProviderRetirementRetryActivity final : public Prism::Contract::TransportAction
    {
    public:
        explicit ProviderRetirementRetryActivity(std::shared_ptr<ProviderRetirementRetryGate> Gate,
            const Prism::Fault::Code FirstFailure = Prism::Fault::Code::Canceled)
            : Gate_(std::move(Gate)), FirstFailure_(FirstFailure)
        {
        }

        auto Seal() noexcept
            -> void override
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Gate_->FirstDrainEntered.get_executor();
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Gate_->Retired.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            const auto Call = Gate_->DrainCalls.fetch_add(1U, std::memory_order_acq_rel) + 1U;
            if (Call == 1U)
            {
                (void)Gate_->FirstDrainEntered.try_send(boost::system::error_code{});
                boost::system::error_code Error;
                co_await Gate_->ReleaseFirstDrain.async_receive(
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                }
                co_return std::unexpected(Prism::Fault::Failure{FirstFailure_});
            }
            Gate_->Retired.store(true, std::memory_order_release);
            (void)Gate_->SecondDrainEntered.try_send(boost::system::error_code{});
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        std::shared_ptr<ProviderRetirementRetryGate> Gate_;
        Prism::Fault::Code FirstFailure_;
    };

    /** @brief 同一 owner 已退休时仍报告的取消不应变成永久 drain failure。 */
    class ProviderRetirementCanceledRetiredActivity final : public Prism::Contract::TransportAction
    {
    public:
        explicit ProviderRetirementCanceledRetiredActivity(Net::any_io_executor Executor)
            : Executor_(std::move(Executor))
        {
        }

        auto Seal() noexcept
            -> void override
        {
            Retired_.store(true, std::memory_order_release);
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }

    private:
        Net::any_io_executor Executor_;
        std::atomic<bool> Retired_{false};
    };

    /** @brief 真实退休回执仍保留的 inbound I/O drain 错误。 */
    class ProviderRetirementIoErrorActivity final : public Prism::Contract::TransportAction
    {
    public:
        explicit ProviderRetirementIoErrorActivity(Net::any_io_executor Executor)
            : Executor_(std::move(Executor))
        {
        }

        auto Seal() noexcept
            -> void override
        {
            Sealed_.store(true, std::memory_order_release);
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Sealed_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }

    private:
        Net::any_io_executor Executor_;
        std::atomic<bool> Sealed_{false};
    };

    [[nodiscard]] auto ResolveActivity(std::shared_ptr<Prism::Contract::TransportAction>& Activity,
        const Net::any_io_executor& Executor)
        -> std::shared_ptr<Prism::Contract::TransportAction>
    {
        if (Activity)
        {
            return std::move(Activity);
        }
        return std::make_shared<ProviderRetirementIoErrorActivity>(Executor);
    }

    /** @brief 把固定 inbound carrier activity 注入 provider ticket 测试。 */
    class ProviderRetirementTestTransmission final : public Prism::IoTransport
    {
    public:
        explicit ProviderRetirementTestTransmission(Net::any_io_executor Executor,
            std::shared_ptr<Prism::Contract::TransportAction> Activity = {})
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)),
              Activity_(ResolveActivity(Activity, Executor_))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0U, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0U, {Prism::Fault::Code::Eof}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            Activity_->Seal();
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<Prism::Contract::TransportAction> Activity_;
        bool Closed_{false};
    };

    /** @brief 提供记录取消、关闭的测试数据报会话。 */
    class ProviderRetirementDatagramProbe final : public Prism::Contract::DatagramSession
    {
    public:
        explicit ProviderRetirementDatagramProbe(std::shared_ptr<Prism::Contract::TransportAction> Activity)
            : Activity_(std::move(Activity))
        {
        }

        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        auto Cancel() noexcept
            -> void override
        {
            ++CancelCalls_;
        }

        auto Close() noexcept
            -> void override
        {
            ++CloseCalls_;
        }

        [[nodiscard]] auto CancelCalls() const noexcept
            -> std::size_t
        {
            return CancelCalls_;
        }

        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t
        {
            return CloseCalls_;
        }

    private:
        std::shared_ptr<Prism::Contract::TransportAction> Activity_;
        std::size_t CancelCalls_{0U};
        std::size_t CloseCalls_{0U};
    };

    /** @brief 持有排空重试的预约、同步门和期限状态。 */
    struct ProviderRetirementRetryScenario final
    {
        using Ticket = ProviderRetirementTestBinding::Ticket;

        std::shared_ptr<Ticket> Owner;
        std::shared_ptr<ProviderRetirementRetryGate> Gate;
        std::shared_ptr<Net::steady_timer> Deadline;
        bool TimedOut{false};
    };

    /**
     * @brief 期限到达时向重试场景的三个等待通道发送超时错误。
     * @param State 借用的场景状态句柄，须保持有效直至协程结束。
     * @return 等待定时器并在未取消时发送超时通知的异步任务。
     */
    [[nodiscard]] auto TimeoutProviderRetirementRetry(
        const std::shared_ptr<ProviderRetirementRetryScenario>& State)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await State->Deadline->async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
        {
            (void)State->Gate->FirstDrainEntered.try_send(boost::asio::error::timed_out);
            (void)State->Gate->ReleaseFirstDrain.try_send(boost::asio::error::timed_out);
            (void)State->Gate->SecondDrainEntered.try_send(boost::asio::error::timed_out);
        }
    }

    /**
     * @brief 等待首次排空后请求重试，并观察第二次排空。
     * @param State 借用的场景状态句柄，须保持有效至本协程和分离的期限任务结束。
     * @return 等待重试观察或超时的异步任务。
     */
    [[nodiscard]] auto RunProviderRetirementRetry(
        const std::shared_ptr<ProviderRetirementRetryScenario>& State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::co_spawn(Executor, TimeoutProviderRetirementRetry(State), Net::detached);
        boost::system::error_code Error;
        co_await State->Gate->FirstDrainEntered.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            State->TimedOut = true;
            co_return;
        }
        State->Owner->RequestRetirement();
        (void)State->Gate->ReleaseFirstDrain.try_send(boost::system::error_code{});
        co_await State->Gate->SecondDrainEntered.async_receive(
            Net::redirect_error(Net::use_awaitable, Error));
        State->TimedOut = static_cast<bool>(Error);
        State->Deadline->cancel();
        co_await Net::post(Executor, Net::use_awaitable);
    }

    /** @brief 记录接入尝试完成前后的退休与排空结果。 */
    struct ProviderRetirementAttemptState final
    {
        using Attempt = ProviderRetirementTestBinding::AcceptAttempt;

        std::optional<Attempt> Value;
        std::shared_ptr<ProviderRetirementTestBinding::Ticket> Ticket;
        bool RetiredBeforeComplete{false};
        bool DrainFailedBeforeComplete{false};
        bool DrainBeforeComplete{false};
        bool DrainSucceeded{false};
    };

    [[nodiscard]] auto CompleteAttemptAfterYield(const std::shared_ptr<ProviderRetirementAttemptState>& State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        co_await Net::post(Executor, Net::use_awaitable);
        State->RetiredBeforeComplete = State->Ticket->IsRetired();
        State->DrainFailedBeforeComplete = State->Ticket->DrainFailure().Failed();
        if (State->DrainBeforeComplete)
        {
            const auto Drained = co_await State->Ticket->Drain();
            State->DrainSucceeded = Drained.has_value();
        }
        State->Value->Complete();
    }

    static auto RunProviderRetirementScenario(const bool CloseBeforeComplete,
        const bool AbandonMuxRoot = false)
        -> void
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Material = std::make_shared<const ProviderRetirementTestMaterial>(ProviderRetirementTestMaterial{
            std::make_shared<ProviderRetirementTestGeneration>(), UseState, Executor});
        Prism::Protocols::ProviderLife<ProviderRetirementTestMaterial> Binding(Material);
        Prism::Runtime::ActTrans Active;
        auto Transport = std::make_shared<Prism::MockTrans>(Executor);
        const auto Domain = Prism::Runtime::TransportDomain::Create(Executor, Transport->Activity());
        ASSERT_TRUE(Domain);

        Prism::SharedIoTransport RootTransport = Transport;
        auto Inbound = Active.StoreInbound(std::move(Transport), *Domain);
        ASSERT_TRUE(Inbound);
        auto Attempt = Binding.Begin(std::move(*Inbound));
        ASSERT_TRUE(Attempt);
        auto State = std::make_shared<ProviderRetirementAttemptState>();
        State->Ticket = Attempt->Owner();
        State->Value.emplace(std::move(*Attempt));
        const auto Ticket = State->Ticket;
        ASSERT_EQ(UseState->Outstanding(), 1U);
        if (AbandonMuxRoot)
        {
            Prism::Contract::ProtocolDataPlane Plane;
            Plane.Root = Prism::Contract::MuxRootDataPlane{RootTransport, {}};
            auto Prepared = Prism::Contract::MuxRootTicket::Prepare(
                std::static_pointer_cast<Prism::Contract::MuxRootCreateOwner>(Ticket), UseState,
                std::move(Plane));
            ASSERT_TRUE(Prepared);
            std::optional<Prism::Contract::MuxRootTicket> Request;
            Request.emplace(std::move(*Prepared));
            Request.reset();
        }

        std::optional<std::expected<void, Prism::Fault::Failure>> ActiveResult;
        std::exception_ptr ActiveException;
        std::exception_ptr CompletionException;
        if (CloseBeforeComplete)
        {
            if (!AbandonMuxRoot)
                Binding.Close();
            if (AbandonMuxRoot)
            {
                State->DrainBeforeComplete = true;
                State->Value->FinishProtocol();
            }
            else
                State->Value->FinishProtocol();
            Net::co_spawn(Context->Io, CompleteAttemptAfterYield(State),
                [&CompletionException](std::exception_ptr Error) { CompletionException = std::move(Error); });
        }
        else
        {
            State->Value->FinishProtocol();
            State->Value->Complete();
            Binding.Close();
        }
        EXPECT_FALSE(Ticket->IsRetired());

        Net::co_spawn(Context->Io, Active.Finalize(),
            [&ActiveResult, &ActiveException](std::exception_ptr Error, auto Result)
            {
                ActiveException = std::move(Error);
                ActiveResult.emplace(std::move(Result));
            });
        Context->Io.run();

        EXPECT_FALSE(CompletionException);
        if (CloseBeforeComplete)
            EXPECT_FALSE(State->RetiredBeforeComplete);
        if (CloseBeforeComplete)
            EXPECT_FALSE(State->DrainFailedBeforeComplete);
        if (AbandonMuxRoot)
            EXPECT_TRUE(State->DrainSucceeded);
        ASSERT_FALSE(ActiveException);
        ASSERT_TRUE(ActiveResult.has_value());
        ASSERT_TRUE(*ActiveResult);
        EXPECT_TRUE(Ticket->IsRetired());
        EXPECT_EQ(UseState->Outstanding(), 0U);

        Context->Io.restart();
        bool ProviderDrainCompleted = false;
        bool ProviderDrainSucceeded = false;
        std::exception_ptr ProviderException;
        Net::co_spawn(Context->Io, Binding.Drain(),
            [&ProviderDrainCompleted, &ProviderDrainSucceeded, &ProviderException](std::exception_ptr Error,
                auto Result)
            {
                ProviderException = std::move(Error);
                ProviderDrainSucceeded = Result.has_value();
                ProviderDrainCompleted = true;
            });
        Context->Io.run();

        EXPECT_FALSE(ProviderException);
        EXPECT_TRUE(ProviderDrainCompleted);
        EXPECT_TRUE(ProviderDrainSucceeded);
        EXPECT_TRUE(Binding.IsRetired());
    }

    TEST(ProviderSessionRetirement, ProviderCloseBeforeAttemptCompleteReleasesPinnedInbound)
    {
        RunProviderRetirementScenario(true);
    }

    TEST(ProviderSessionRetirement, AttemptCompleteBeforeProviderCloseReleasesPinnedInbound)
    {
        RunProviderRetirementScenario(false, false);
    }

    TEST(ProviderSessionRetirement, AbandonedMuxRootWaitsForAttemptCompletion)
    {
        RunProviderRetirementScenario(true, true);
    }

    TEST(ProviderSessionRetirement, NormalOwnerRetirementClosesMuxWithoutCancelingIt)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Material = std::make_shared<const ProviderRetirementTestMaterial>(ProviderRetirementTestMaterial{
            std::make_shared<ProviderRetirementTestGeneration>(), UseState, Executor});
        ProviderRetirementTestBinding Binding(Material);
        auto Transport = std::make_shared<Prism::MockTrans>(Executor);
        auto Attempt = Binding.Begin(Transport);
        ASSERT_TRUE(Attempt);
        auto Ticket = Attempt->Owner();
        auto Mux = std::make_shared<MuxProbe>(Transport);
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::MuxRootDataPlane{Transport, Mux};
        const auto Published = Ticket->Publish(Plane);
        ASSERT_TRUE(Published);
        Attempt->FinishProtocol();
        Attempt->Complete();

        std::optional<std::expected<void, Prism::Fault::Failure>> DrainResult;
        std::exception_ptr DrainException;
        Net::co_spawn(Context->Io, Ticket->Drain(),
            [&DrainResult, &DrainException](std::exception_ptr Error, auto Result)
            {
                DrainException = std::move(Error);
                DrainResult.emplace(std::move(Result));
            });
        Context->Io.run();

        EXPECT_FALSE(DrainException);
        ASSERT_TRUE(DrainResult.has_value());
        EXPECT_TRUE(*DrainResult);
        EXPECT_TRUE(Ticket->IsRetired());
        EXPECT_EQ(UseState->Outstanding(), 0U);
        EXPECT_EQ(Mux->CancelCalls(), 0U);
        EXPECT_GE(Mux->CloseCalls(), 1U);
        EXPECT_FALSE(Transport->IsCancelled());
        EXPECT_TRUE(Transport->IsClosed());
    }

    TEST(ProviderSessionRetirement, CoalescedRetryReleasesInboundAfterWouldBlock)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Material = std::make_shared<const ProviderRetirementTestMaterial>(ProviderRetirementTestMaterial{
            std::make_shared<ProviderRetirementTestGeneration>(), UseState, Executor});
        ProviderRetirementTestBinding Binding(Material);
        auto Transport = std::make_shared<Prism::MockTrans>(Executor);
        std::weak_ptr<Prism::MockTrans> WeakTransport = Transport;
        auto Attempt = Binding.Begin(Transport);
        ASSERT_TRUE(Attempt);
        auto Ticket = Attempt->Owner();

        auto Gate = std::make_shared<ProviderRetirementRetryGate>(Executor);
        auto Activity =
            std::make_shared<ProviderRetirementRetryActivity>(Gate, Prism::Fault::Code::WouldBlock);
        auto Datagram = std::make_shared<ProviderRetirementDatagramProbe>(Activity);
        auto RootTransport = std::make_shared<Prism::Vless::Conn<>>(Transport,
            std::array<std::uint8_t, Prism::Vless::UuidLen>{});
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::DatagramDataPlane{RootTransport, Datagram};
        ASSERT_TRUE(Ticket->Publish(Plane));
        Plane = {};
        RootTransport.reset();
        Attempt->FinishProtocol();
        Attempt->Complete();
        Binding.Close();

        auto Scenario = std::make_shared<ProviderRetirementRetryScenario>();
        Scenario->Owner = Ticket;
        Scenario->Gate = Gate;
        Scenario->Deadline = std::make_shared<Net::steady_timer>(Executor);
        Scenario->Deadline->expires_after(std::chrono::seconds(2));
        std::exception_ptr Exception;
        Net::co_spawn(Context->Io, RunProviderRetirementRetry(Scenario),
            [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        Context->Io.run();

        EXPECT_FALSE(Exception);
        EXPECT_FALSE(Scenario->TimedOut);
        EXPECT_EQ(Gate->DrainCalls.load(std::memory_order_acquire), 2U);
        EXPECT_TRUE(Ticket->IsRetired());
        EXPECT_TRUE(Ticket->DrainFailure().Succeeded());
        EXPECT_EQ(Datagram->CancelCalls(), 0U);
        EXPECT_GE(Datagram->CloseCalls(), 1U);
        EXPECT_FALSE(Transport->IsCancelled());
        EXPECT_TRUE(Transport->IsClosed());
        Transport.reset();
        EXPECT_TRUE(WeakTransport.expired());
        EXPECT_EQ(UseState->Outstanding(), 0U);

        Context->Io.restart();
        std::optional<Prism::Protocols::ProviderRetirementResult> BindingDrain;
        std::exception_ptr BindingException;
        Net::co_spawn(Context->Io, Binding.Drain(),
            [&BindingDrain, &BindingException](std::exception_ptr Error, auto Result)
            {
                BindingException = std::move(Error);
                BindingDrain.emplace(std::move(Result));
            });
        Context->Io.run();
        EXPECT_FALSE(BindingException);
        ASSERT_TRUE(BindingDrain.has_value());
        EXPECT_TRUE(*BindingDrain);
        EXPECT_TRUE(Binding.IsRetired());
    }

    TEST(ProviderSessionRetirement, AcceptsCanceledRootDrainAfterItsOwnRetirement)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Material = std::make_shared<const ProviderRetirementTestMaterial>(ProviderRetirementTestMaterial{
            std::make_shared<ProviderRetirementTestGeneration>(), UseState, Executor});
        ProviderRetirementTestBinding Binding(Material);
        auto Transport = std::make_shared<Prism::MockTrans>(Executor);
        auto Attempt = Binding.Begin(Transport);
        ASSERT_TRUE(Attempt);
        auto Ticket = Attempt->Owner();
        auto Activity = std::make_shared<ProviderRetirementCanceledRetiredActivity>(Executor);
        auto Datagram = std::make_shared<ProviderRetirementDatagramProbe>(Activity);
        auto RootTransport = std::make_shared<Prism::Vless::Conn<>>(Transport,
            std::array<std::uint8_t, Prism::Vless::UuidLen>{});
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::DatagramDataPlane{RootTransport, Datagram};
        ASSERT_TRUE(Ticket->Publish(Plane));
        Plane = {};
        RootTransport.reset();
        Attempt->FinishProtocol();
        Attempt->Complete();
        Binding.Close();

        std::optional<Prism::Protocols::ProviderRetirementResult> DrainResult;
        std::exception_ptr DrainException;
        Net::co_spawn(Context->Io, Ticket->Drain(),
            [&DrainResult, &DrainException](std::exception_ptr Error, auto Result)
            {
                DrainException = std::move(Error);
                DrainResult.emplace(std::move(Result));
            });
        Context->Io.run();

        EXPECT_FALSE(DrainException);
        ASSERT_TRUE(DrainResult.has_value());
        EXPECT_TRUE(*DrainResult);
        EXPECT_TRUE(Ticket->IsRetired());
        EXPECT_TRUE(Ticket->DrainFailure().Succeeded());
        EXPECT_EQ(Datagram->CancelCalls(), 0U);
        EXPECT_GE(Datagram->CloseCalls(), 1U);
        EXPECT_EQ(UseState->Outstanding(), 0U);
    }

    TEST(ProviderSessionRetirement, RetryableRootCancellationDoesNotHideInboundIoError)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Material = std::make_shared<const ProviderRetirementTestMaterial>(ProviderRetirementTestMaterial{
            std::make_shared<ProviderRetirementTestGeneration>(), UseState, Executor});
        ProviderRetirementTestBinding Binding(Material);
        auto Transport = std::make_shared<ProviderRetirementTestTransmission>(Executor);
        auto Attempt = Binding.Begin(Transport);
        ASSERT_TRUE(Attempt);
        auto Ticket = Attempt->Owner();
        auto Gate = std::make_shared<ProviderRetirementRetryGate>(Executor);
        auto Activity = std::make_shared<ProviderRetirementRetryActivity>(Gate);
        auto Datagram = std::make_shared<ProviderRetirementDatagramProbe>(Activity);
        auto RootTransport = std::make_shared<Prism::Vless::Conn<>>(Transport,
            std::array<std::uint8_t, Prism::Vless::UuidLen>{});
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::DatagramDataPlane{RootTransport, Datagram};
        ASSERT_TRUE(Ticket->Publish(Plane));
        Plane = {};
        RootTransport.reset();
        Attempt->FinishProtocol();
        Attempt->Complete();
        Binding.Close();

        auto Scenario = std::make_shared<ProviderRetirementRetryScenario>();
        Scenario->Owner = Ticket;
        Scenario->Gate = Gate;
        Scenario->Deadline = std::make_shared<Net::steady_timer>(Executor);
        Scenario->Deadline->expires_after(std::chrono::seconds(2));
        std::exception_ptr RetryException;
        Net::co_spawn(Context->Io, RunProviderRetirementRetry(Scenario),
            [&RetryException](std::exception_ptr Error) { RetryException = std::move(Error); });
        Context->Io.run();

        EXPECT_FALSE(RetryException);
        EXPECT_FALSE(Scenario->TimedOut);
        EXPECT_GE(Gate->DrainCalls.load(std::memory_order_acquire), 2U);
        EXPECT_TRUE(Ticket->IsRetired());
        EXPECT_EQ(Ticket->DrainFailure().Code, Prism::Fault::Code::IoError);

        Context->Io.restart();
        std::optional<Prism::Protocols::ProviderRetirementResult> BindingDrain;
        std::exception_ptr BindingException;
        Net::co_spawn(Context->Io, Binding.Drain(),
            [&BindingDrain, &BindingException](std::exception_ptr Error, auto Result)
            {
                BindingException = std::move(Error);
                BindingDrain.emplace(std::move(Result));
            });
        Context->Io.run();
        EXPECT_FALSE(BindingException);
        ASSERT_TRUE(BindingDrain.has_value());
        ASSERT_FALSE(*BindingDrain);
        EXPECT_EQ(BindingDrain->error().Code, Prism::Fault::Code::IoError);
        EXPECT_TRUE(Binding.IsRetired());
    }

    TEST(ProviderSessionRetirement, CanceledCloseCommandDoesNotFailAfterPhysicalRetirement)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Material = std::make_shared<const ProviderRetirementTestMaterial>(ProviderRetirementTestMaterial{
            std::make_shared<ProviderRetirementTestGeneration>(), UseState, Executor});
        auto Activity = std::make_shared<ProviderRetirementCanceledRetiredActivity>(Executor);
        auto Transport = std::make_shared<ProviderRetirementTestTransmission>(Executor, Activity);
        Prism::Protocols::SessionResult Resources(Transport);
        Activity->Seal();
        EXPECT_TRUE(Resources.IsRetired(nullptr));

        auto Ticket = std::make_shared<ProviderRetirementTestBinding::Ticket>(Transport, Material,
            Prism::Foundation::GenerationUseLease{});
        Ticket->RecordDrainAttemptFailure(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        EXPECT_TRUE(Ticket->DrainFailure().Succeeded());
        Ticket->RecordDrainAttemptFailure(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        EXPECT_EQ(Ticket->DrainFailure().Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(UseState->Outstanding(), 0U);
    }

} // namespace Prism::Testing
