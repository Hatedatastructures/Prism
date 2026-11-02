/** @file RetirementBudgetTest.cpp @brief 验证多路复用子流物理退休后归还配额。 */
#include <TestSupport/Fixtures/MuxRoot.hpp>
#include <Prism/Protocols/Mux/Root/Child.hpp>
#include <Prism/Protocols/Mux/Root/Session.hpp>
#include <Prism/Protocols/Mux/Root/State.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <gtest/gtest.h>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>

namespace
{
    namespace F = Prism::Testing::MuxRoot;
    namespace Net = boost::asio;
    using Mode = Prism::Mux::Mode;
    using Yamux = Prism::Mux::Yamux::Client<>;

    class PartialEnvelopeFailure : public Prism::Transmission
    {
    public:
        PartialEnvelopeFailure(Net::any_io_executor Executor, Prism::Fault::Failure Failure)
            : Prism::Transmission(Executor), Executor_(std::move(Executor)), Failure_(Failure) {}

        auto Executor() const -> ExecutorType override { return Executor_; }
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            if (Reads_++ == 0)
            {
                Buffer.front() = std::byte{0};
                Prism::Transmission::PostResult(
                    Executor_, std::move(Handler), Prism::IoResult{1U, {}});
                return;
            }
            Prism::Transmission::PostResult(
                Executor_, std::move(Handler), Prism::IoResult{0U, Failure_});
        }
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(
                Executor_, std::move(Handler), Prism::IoResult{Buffer.size(), {}});
        }
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler), Prism::IoResult{});
        }
        auto OnClose() -> ControlResult override { return {}; }
        auto OnCancel() -> ControlResult override { return {}; }
        std::size_t Reads_{0};

    private:
        Net::any_io_executor Executor_;
        Prism::Fault::Failure Failure_;
    };

    class RetiredFailureActivity final : public Prism::Contract::CarrierActivity
    {
    public:
        RetiredFailureActivity(Net::any_io_executor Executor,
            std::shared_ptr<std::atomic_bool> Closed, Prism::Fault::Failure Failure)
            : Executor_(std::move(Executor)), Closed_(std::move(Closed)), Failure_(Failure) {}

        auto Seal() noexcept -> void override { Sealed_.store(true, std::memory_order_release); }
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override { return Executor_; }
        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            return Sealed_.load(std::memory_order_acquire) &&
                Closed_->load(std::memory_order_acquire);
        }
        [[nodiscard]] auto DrainFailed() const noexcept -> bool
        {
            return DrainFailed_.load(std::memory_order_acquire);
        }
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_await Net::post(Executor_, Net::use_awaitable);
            if (!IsRetired())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            DrainFailed_.store(true, std::memory_order_release);
            co_return std::unexpected(Failure_);
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<std::atomic_bool> Closed_;
        Prism::Fault::Failure Failure_;
        std::atomic_bool Sealed_{false};
        std::atomic_bool DrainFailed_{false};
    };

    class RetiredFailureTransmission final : public PartialEnvelopeFailure
    {
    public:
        RetiredFailureTransmission(Net::any_io_executor Executor,
            Prism::Fault::Failure ReadFailure, Prism::Fault::Failure DrainFailure)
            : PartialEnvelopeFailure(Executor, ReadFailure), Closed_(std::make_shared<std::atomic_bool>(false)),
              Activity_(std::make_shared<RetiredFailureActivity>(
                  std::move(Executor), Closed_, DrainFailure)) {}

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrierActivity> override { return Activity_; }
        auto OnClose() -> ControlResult override
        {
            Closed_->store(true, std::memory_order_release);
            return {};
        }
        [[nodiscard]] auto DrainFailed() const noexcept -> bool { return Activity_->DrainFailed(); }

    private:
        std::shared_ptr<std::atomic_bool> Closed_;
        std::shared_ptr<RetiredFailureActivity> Activity_;
    };

    struct RetiredFailureBudgetResult final
    {
        bool ActivityRetired{false};
        bool DrainFailed{false};
        bool FinishFailurePreserved{false};
        bool SlotReused{false};
    };

    auto RunLazyRetirementSlots(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        auto [ClientRaw, InboundRaw] = Prism::MakeMemoryPair(Executor);
        auto Client = std::make_shared<Prism::MemoryStream>(std::move(ClientRaw));
        auto Inbound = std::make_shared<Prism::MemoryStream>(std::move(InboundRaw));
        Prism::Mux::RootOptions Options{.Wire = Mode::H2Mux, .MaxStreams = 3U};
        auto Root = std::make_shared<Prism::Mux::Detail::RootState>(Inbound, std::move(Options));
        EXPECT_TRUE(Root->ChildRetirementSlots.empty());
        const auto First = Root->ReserveChildRetirementSlot();
        const auto Second = Root->ReserveChildRetirementSlot();
        const auto Third = Root->ReserveChildRetirementSlot();
        EXPECT_TRUE(First);
        EXPECT_TRUE(Second);
        EXPECT_TRUE(Third);
        EXPECT_EQ(Root->ChildRetirementSlots.size(), 3U);
        EXPECT_FALSE(Root->ReserveChildRetirementSlot());
        if (Second) Root->ReleaseChildRetirementSlot(*Second);
        const auto Reused = Root->ReserveChildRetirementSlot();
        EXPECT_EQ(Reused, Second);
        if (First) Root->ReleaseChildRetirementSlot(*First);
        if (Reused) Root->ReleaseChildRetirementSlot(*Reused);
        if (Third) Root->ReleaseChildRetirementSlot(*Third);
        EXPECT_FALSE(Root->HasOutstandingChildRetirement());

        Root->RequestCancel();
        Root->Children->Seal();
        Root->Loops->Seal();
        EXPECT_TRUE(co_await Root->Children->Drain());
        EXPECT_TRUE(co_await Root->Loops->Drain());
        EXPECT_TRUE(co_await Root->Lifetime.Drain());
        const auto Engine = co_await Prism::Mux::Detail::DrainRootEngine(Root);
        const auto Carrier = co_await Prism::Mux::Detail::DrainRootCarrier(Root, Engine.H2Retired);
        EXPECT_TRUE(Carrier.Retired);
        if (Carrier.Retired) EXPECT_TRUE(Root->ReleaseResources());
        (void)Client->Close();
    }

    auto RunRetiredFailureBudgetCase(Net::any_io_executor Executor)
        -> Net::awaitable<RetiredFailureBudgetResult>
    {
        auto [RootClientRaw, RootInboundRaw] = Prism::MakeMemoryPair(Executor);
        auto RootClient = std::make_shared<Prism::MemoryStream>(std::move(RootClientRaw));
        auto RootInbound = std::make_shared<Prism::MemoryStream>(std::move(RootInboundRaw));
        Prism::Mux::RootOptions Options{.Wire = Mode::H2Mux, .MaxStreams = 1U};
        auto Root = std::make_shared<Prism::Mux::Detail::RootState>(RootInbound, std::move(Options));
        const auto FinishNative = std::make_error_code(std::errc::connection_aborted);
        const auto FinishFailure = Prism::Fault::FromNative(FinishNative);
        const auto ActivityFailure = Prism::Fault::FromNative(
            std::make_error_code(std::errc::connection_reset));
        auto Transport = std::make_shared<RetiredFailureTransmission>(Executor,
            Prism::Fault::Failure{Prism::Fault::Code::Canceled}, ActivityFailure);
        auto Child = std::make_shared<Prism::Mux::Detail::ChildState>();
        Child->Inbound = Transport;
        Child->NormalCloseCancellation.store(true, std::memory_order_release);
        Child->Finish = [FinishFailure]()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        { co_return std::unexpected(FinishFailure); };
        Root->Stopping.store(true, std::memory_order_release);

        RetiredFailureBudgetResult Result;
        if (Prism::Mux::Detail::StartChild(Root, Child))
        {
            (void)co_await Root->Children->Drain();
            const auto TerminalFailure = Root->TerminalFailure.Load();
            Result.FinishFailurePreserved = TerminalFailure.Code == FinishFailure.Code &&
                TerminalFailure.Native == FinishNative;
            Result.ActivityRetired = Transport->Activity()->IsRetired();
            Result.DrainFailed = Transport->DrainFailed();
            const auto Slot = Root->ReserveChildRetirementSlot();
            Result.SlotReused = Slot.has_value();
            if (Slot) Root->ReleaseChildRetirementSlot(*Slot);
        }

        Root->RequestCancel();
        Root->Loops->Seal();
        (void)co_await Root->Loops->Drain();
        (void)co_await Root->Lifetime.Drain();
        const auto Engine = co_await Prism::Mux::Detail::DrainRootEngine(Root);
        const auto Carrier = co_await Prism::Mux::Detail::DrainRootCarrier(Root, Engine.H2Retired);
        if (Carrier.Retired) (void)Root->ReleaseResources();
        (void)RootClient->Close();
        co_return Result;
    }
}

TEST(MuxService, RetirementSlotsGrowOnDemandAndReuseCapacity)
{
    Net::io_context Io;
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunLazyRetirementSlots(Io.get_executor()),
        [&](std::exception_ptr Failure) { Exception = std::move(Failure); });
    Io.run();
    EXPECT_FALSE(Exception);
}

TEST(MuxService, H2MuxReusesRetirementSlotAfterPhysicalFinishError)
{
    Net::io_context Io;
    std::optional<RetiredFailureBudgetResult> Result;
    std::exception_ptr Exception;
    Net::co_spawn(Io, RunRetiredFailureBudgetCase(Io.get_executor()),
        [&](std::exception_ptr Failure, RetiredFailureBudgetResult Value)
        {
            Exception = std::move(Failure);
            Result = std::move(Value);
        });
    Io.run();
    ASSERT_FALSE(Exception);
    ASSERT_TRUE(Result);
    EXPECT_TRUE(Result->ActivityRetired);
    EXPECT_TRUE(Result->DrainFailed);
    EXPECT_TRUE(Result->FinishFailurePreserved);
    EXPECT_TRUE(Result->SlotReused);
}

TEST(MuxService, YamuxReusesRetirementBudgetAfterIdleTimeout)
{
    F::Scenario(Mode::Yamux, [](auto S) -> Net::awaitable<void>
    {
        const auto P = co_await F::Start(S);
        const auto C = co_await F::Connect<Yamux>(P, Mode::Yamux);
        const auto First = co_await F::RoundTrip(S, C);
        EXPECT_TRUE(First);
        if (!First) co_return;
        EXPECT_TRUE(co_await F::Wait(S->Reported));

        const auto Second = co_await F::RoundTrip(S, C);
        EXPECT_TRUE(Second);
        if (!Second) co_return;
        EXPECT_TRUE(co_await F::Wait(S->Reported));

        const auto Third = co_await F::RoundTrip(S, C);
        EXPECT_TRUE(Third);
        co_await F::Close(C);
        EXPECT_TRUE(co_await F::Wait(P->Done));
        EXPECT_EQ(S->Dials, 3U);
        EXPECT_EQ(S->Reports.size(), 3U);
        co_await F::Finish(S);
    }, F::ScenarioOptions{.MaxStreams = 2U, .IdleTimeout = std::chrono::milliseconds(50)});
}
