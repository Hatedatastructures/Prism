/** @file SvcTest.cpp @brief 正式协议 owner 的真实 wire、子流与冷 binding 生命周期。 */
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Mux/Root/Child.hpp>
#include <Prism/Protocols/Transport/Mux/Root/Session.hpp>
#include <Prism/Protocols/Transport/Mux/Root/State.hpp>
#include <Prism/Protocols/Transport/Mux/SingMux/ServerStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <barrier>
#include <exception>
#include <optional>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MuxRoot.hpp>
#include <TestSupport/Fixtures/Wire/StreamFact.hpp>
#include <thread>

#include "../Cause/FailWire.hpp"
#include "SvcFail.hpp"

namespace
{
    auto RunOccupiedParentTaskIdentity(std::shared_ptr<F::State> S)
        -> Net::awaitable<void>;

    auto RunCancelOneRoot(std::shared_ptr<F::State> S)
        -> Net::awaitable<void>;

    auto RunRetirementBudgetCase(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        auto [RootClientRaw, RootInboundRaw] = Prism::MakeMemoryPair(Executor);
        auto RootClient = std::make_shared<Prism::MemStream>(std::move(RootClientRaw));
        auto RootInbound = std::make_shared<Prism::MemStream>(std::move(RootInboundRaw));
        Prism::Mux::RootOpts Options{.Wire = Mode::H2Mux, .MaxStreams = 1U};
        auto Root = std::make_shared<Prism::Mux::Detail::RootState>(RootInbound, std::move(Options));
        auto Retained = std::make_shared<Prism::Mux::Detail::ChildState>();
        Retained->Root = Root;
        Retained->RetirementSlot = Root->ReserveChildRetirementSlot();
        EXPECT_TRUE(Retained->RetirementSlot);
        if (!Retained->RetirementSlot)
            co_return;
        const auto RetainedSlot = *Retained->RetirementSlot;
        const std::weak_ptr<Prism::Mux::Detail::ChildState> WeakRetained = Retained;
        Root->RetainChildUntilRootRetired(std::move(Retained));

        auto [ChildClientRaw, ChildInboundRaw] = Prism::MakeMemoryPair(Executor);
        auto ChildClient = std::make_shared<Prism::MemStream>(std::move(ChildClientRaw));
        auto Child = std::make_shared<Prism::Mux::Detail::ChildState>();
        Child->Inbound = std::make_shared<Prism::MemStream>(std::move(ChildInboundRaw));
        bool Rejected = false;
        Child->Reject = [&Rejected] { Rejected = true; };
        const auto Started = Prism::Mux::Detail::StartChild(Root, Child);
        EXPECT_TRUE(Started);
        if (!Started)
            co_return;
        EXPECT_FALSE(Child->Admitted);
        EXPECT_FALSE(Child->RetirementSlot);
        EXPECT_FALSE(Root->ReserveChildRetirementSlot());

        const auto Children = co_await Root->Children->Drain();
        EXPECT_TRUE(Children);
        EXPECT_TRUE(Rejected);
        EXPECT_EQ(Root->Children->Stats().Active, 0U);
        Root->RequestCancel();
        Root->Loops->Seal();
        EXPECT_TRUE(co_await Root->Loops->Drain());
        EXPECT_TRUE(co_await Root->Lifetime.Drain());
        const auto Engine = co_await Prism::Mux::Detail::DrainRootEngine(Root);
        const auto Carrier = co_await Prism::Mux::Detail::DrainRootCarrier(Root, Engine.H2Retired);
        EXPECT_TRUE(Carrier.Retired);
        Root->ReleaseChildRetirementSlot(RetainedSlot);
        EXPECT_TRUE(Root->ReleaseResources());
        EXPECT_TRUE(Root->ResourcesRetired.load());
        EXPECT_TRUE(WeakRetained.expired());
        (void)RootClient->Close();
        (void)ChildClient->Close();
    }

    auto RunCreatedRoot(std::shared_ptr<Prism::Mux::RootBind> Binding, Prism::SharedIoTransport Inbound,
        std::shared_ptr<Prism::Foundation::GenerationUseState> RequestUseState)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto Created = co_await F::CreateRoot(std::move(Binding), std::move(Inbound));
        if (!Created)
            co_return std::unexpected(Created.error());
        auto Session = std::move(Created->Session);
        auto Plane = std::move(Created->Plane);
        if (auto* Mux = Plane.Mux())
            Mux->Session.reset();
        Prism::Contract::MuxRootRequest Request{.GenerationUseState = std::move(RequestUseState)};
        co_return co_await Session->Run(std::move(Request));
    }

    TEST(MuxService, SmuxAcceptsAndOwnsOneChildStream)
    {
        F::Scenario(Mode::Smux, [](auto S) -> Net::awaitable<void> { co_await One<Smux>(S, Mode::Smux); });
    }

    TEST(MuxService, YamuxAcceptsAndOwnsOneChildStream)
    {
        F::Scenario(Mode::Yamux, [](auto S) -> Net::awaitable<void> { co_await One<Yamux>(S, Mode::Yamux); });
    }

    TEST(MuxService, AcceptsSingMuxProtocolEnvelope)
    {
        F::Scenario(Mode::Auto, [](auto S) -> Net::awaitable<void> { co_await One<Yamux>(S, Mode::Yamux); });
    }

    TEST(MuxService, RootSessionRetainsNativeEnvelopeFailureAfterPartialPrefix)
    {
        Net::io_context Io;
        const auto Native = std::make_error_code(std::errc::connection_reset);
        auto Raw = std::make_shared<FailWire>(Io.get_executor(), Prism::Fault::FromNative(Native));
        using ResultType = std::expected<void, Prism::Fault::Failure>;
        std::optional<ResultType> Result;
        std::exception_ptr Exception;
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Fixture = std::make_shared<F::State>(Io.get_executor());
        auto Binding = std::make_shared<Prism::Mux::RootBind>(
            Prism::Mux::RootOpts{.Services = {.Egress = std::make_shared<F::Egress>(Fixture)},
                .GenerationUseState = UseState});
        Net::co_spawn(Io, RunCreatedRoot(Binding, Raw, UseState),
            [&](std::exception_ptr Error, ResultType Value)
            {
                Exception = Error;
                Result = std::move(Value);
            });
        Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Result.has_value());
        ASSERT_FALSE(*Result);
        EXPECT_EQ(Result->error().Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Result->error().Native, Native);
        EXPECT_EQ(Raw->Reads_, 2U);
        EXPECT_EQ(UseState->Outstanding(), 0U);
    }

    TEST(MuxService, ChildControlRetainsNativeFailureAndStillAttemptsClose)
    {
        Net::io_context Io;
        const auto Native = std::make_error_code(std::errc::connection_reset);
        auto Transport =
            std::make_shared<ChildControlFailure>(Io.get_executor(), Prism::Fault::FromNative(Native));
        auto Child = std::make_shared<Prism::Mux::Detail::ChildState>();
        Child->Inbound = Transport;
        Child->ControlFailure = std::make_shared<Prism::Fault::FailState>();
        Child->Reset = [Native]() -> std::expected<void, Prism::Fault::Failure>
        { return std::unexpected(Prism::Fault::FromNative(Native)); };
        auto State = std::make_shared<ChildControlScenario>();
        State->Transport = Transport;
        State->Child = Child;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunChildControlFailure(State),
            [&](std::exception_ptr Failure) { Exception = std::move(Failure); });
        Io.run();
        ASSERT_FALSE(Exception);
        const auto Failure = Child->ControlFailure->Load();
        EXPECT_EQ(Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Failure.Native, Native);
        EXPECT_EQ(Transport->CancelCalls_, 1U);
        EXPECT_EQ(Transport->CloseCalls_, 1U);
        EXPECT_TRUE(State->ControlDispatchBarrierPassed);
        EXPECT_FALSE(State->RetiredBeforePhysicalClose);
        EXPECT_TRUE(State->PhysicalCloseConfirmed);
        EXPECT_EQ(State->DrainFailure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(State->DrainFailure.Native, Native);
        EXPECT_TRUE(State->RetiredAfterPhysicalClose);
    }

    TEST(MuxService, ChildRetirementCapacityRejectsBeforeAdmission)
    {
        Net::io_context Io;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunRetirementBudgetCase(Io.get_executor()),
            [&](std::exception_ptr Failure) { Exception = std::move(Failure); });
        Io.run();
        EXPECT_FALSE(Exception);
    }

    TEST(MuxService, RootRejectsDifferentGenerationStateBeforeReadingWire)
    {
        Net::io_context Io;
        auto OptionState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto RequestState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Raw =
            std::make_shared<FailWire>(Io.get_executor(), Prism::Fault::Failure{Prism::Fault::Code::IoError});
        auto Fixture = std::make_shared<F::State>(Io.get_executor());
        auto Binding = std::make_shared<Prism::Mux::RootBind>(
            Prism::Mux::RootOpts{.Services = {.Egress = std::make_shared<F::Egress>(Fixture)},
                .GenerationUseState = OptionState});
        using ResultType = std::expected<void, Prism::Fault::Failure>;
        std::optional<ResultType> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunCreatedRoot(Binding, Raw, RequestState),
            [&](std::exception_ptr Failure, ResultType Value)
            {
                Exception = std::move(Failure);
                Result = std::move(Value);
            });
        Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Result);
        ASSERT_FALSE(*Result);
        EXPECT_EQ(Result->error().Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_EQ(Raw->Reads_, 0U);
        EXPECT_EQ(OptionState->Outstanding(), 0U);
        EXPECT_EQ(RequestState->Outstanding(), 0U);
    }

    TEST(MuxService, RootRejectsClosedGenerationWithoutStartingProtocol)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        auto& Io = Context->Io;
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        ASSERT_TRUE(UseState->CloseAdmissionIfUnused());
        auto Raw =
            std::make_shared<FailWire>(Io.get_executor(), Prism::Fault::Failure{Prism::Fault::Code::IoError});
        auto Fixture = std::make_shared<F::State>(Io.get_executor());
        auto Binding = std::make_shared<Prism::Mux::RootBind>(
            Prism::Mux::RootOpts{.Services = {.Egress = std::make_shared<F::Egress>(Fixture)},
                .GenerationUseState = UseState});
        using ResultType = std::expected<void, Prism::Fault::Failure>;
        std::optional<ResultType> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunCreatedRoot(Binding, Raw, UseState),
            [&](std::exception_ptr Failure, ResultType Value)
            {
                Exception = std::move(Failure);
                Result = std::move(Value);
            });
        Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Result);
        ASSERT_FALSE(*Result);
        EXPECT_EQ(Result->error().Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(Raw->Reads_, 0U);
        EXPECT_EQ(UseState->Outstanding(), 0U);
        EXPECT_TRUE(F::RetryRetained(Io, Storage));
    }

    /** @brief 记录物理资源排空重试的次数和失败。 */
    struct PhysicalDrainRetryResult final
    {
        Prism::Fault::Failure CreateFailure;
        Prism::Fault::Failure RunFailure;
        Prism::Fault::Failure DrainFailure;
        std::size_t FirstAttempt{0};
        std::size_t FinalAttempts{0};
        std::size_t UsesAfterRun{0};
        std::size_t UsesAfterDrain{0};
        bool HeldAfterRun{false};
        bool RetiredAfterDrain{false};
        bool WeakRootAliveAfterRun{false};
        bool WeakRootExpiredAfterDrain{false};
        bool ClosedAdmissionAfterDrain{false};
    };

    auto RunPhysicalDrainRetry(Net::any_io_executor Executor)
        -> Net::awaitable<PhysicalDrainRetryResult>
    {
        PhysicalDrainRetryResult Result;
        auto Fixture = std::make_shared<F::State>(Executor);
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Binding = std::make_shared<Prism::Mux::RootBind>(
            Prism::Mux::RootOpts{.Services = {.Egress = std::make_shared<F::Egress>(Fixture)},
                .GenerationUseState = UseState});
        const auto Native = std::make_error_code(std::errc::connection_reset);
        auto Raw =
            std::make_shared<RetryablePartialEnvelopeFailure>(Executor, Prism::Fault::FromNative(Native));
        auto Created = co_await F::CreateRoot(Binding, Raw);
        if (!Created)
        {
            Result.CreateFailure = Created.error();
            co_return Result;
        }
        auto Root = std::move(Created->Session);
        const std::weak_ptr<Prism::Mux::Detail::RootSession> WeakRoot =
            std::static_pointer_cast<Prism::Mux::Detail::RootSession>(Root);
        auto Plane = std::move(Created->Plane);
        if (auto* Mux = Plane.Mux())
            Mux->Session.reset();
        Prism::Contract::MuxRootRequest Request{.GenerationUseState = UseState};
        const auto RunResult = co_await Root->Run(std::move(Request));
        if (RunResult)
            co_return Result;
        Result.RunFailure = RunResult.error();
        Result.UsesAfterRun = UseState->Outstanding();
        Result.FirstAttempt = Raw->Activity_->Attempts_.load();
        Result.HeldAfterRun = !Binding->IsRetired();
        Root.reset();
        Result.WeakRootAliveAfterRun = !WeakRoot.expired();

        Binding->Close();
        const auto DrainResult = co_await Binding->Drain();
        if (!DrainResult)
            Result.DrainFailure = DrainResult.error();
        Result.FinalAttempts = Raw->Activity_->Attempts_.load();
        Result.UsesAfterDrain = UseState->Outstanding();
        Result.RetiredAfterDrain = Binding->IsRetired();
        Result.WeakRootExpiredAfterDrain = WeakRoot.expired();
        Result.ClosedAdmissionAfterDrain = UseState->CloseAdmissionIfUnused();
        co_return Result;
    }

    TEST(MuxService, FailedPhysicalDrainRetainsRootGenerationForSameOwnerRetry)
    {
        Net::io_context Io;
        std::optional<PhysicalDrainRetryResult> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunPhysicalDrainRetry(Io.get_executor()),
            [&](std::exception_ptr Failure, PhysicalDrainRetryResult Value)
            {
                Exception = std::move(Failure);
                Result = std::move(Value);
            });
        Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Result);
        EXPECT_FALSE(Result->CreateFailure.Failed());
        EXPECT_EQ(Result->RunFailure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Result->DrainFailure.Native, std::make_error_code(std::errc::connection_reset));
        EXPECT_EQ(Result->UsesAfterRun, 1U);
        EXPECT_EQ(Result->FirstAttempt, 1U);
        EXPECT_TRUE(Result->HeldAfterRun);
        EXPECT_TRUE(Result->WeakRootAliveAfterRun);
        EXPECT_EQ(Result->UsesAfterDrain, 0U);
        EXPECT_EQ(Result->FinalAttempts, 2U);
        EXPECT_TRUE(Result->RetiredAfterDrain);
        EXPECT_TRUE(Result->WeakRootExpiredAfterDrain);
        EXPECT_TRUE(Result->ClosedAdmissionAfterDrain);
    }

    TEST(MuxService, FactoryRejectsWireDifferentFromColdBinding)
    {
        F::Scenario(Mode::Yamux,
            [](auto S) -> Net::awaitable<void>
            {
                const auto P = co_await F::Start(S);
                const auto C = co_await F::Connect<Smux>(P, Mode::Smux);
                EXPECT_TRUE(co_await F::Wait(P->Done));
                EXPECT_FALSE(P->Status);
                if (!P->Status)
                    EXPECT_EQ(P->Status.error().Code, F::Code::NotSupported);
                EXPECT_EQ(S->Dials, 0U);
                EXPECT_TRUE(S->Reports.empty());
                co_await F::Close(C);
                co_await F::Finish(S);
            });
    }

    TEST(MuxService, RejectsMissingStreamHandler)
    {
        Net::io_context Io;
        auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Io.get_executor());
        auto Raw = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Binding = std::make_shared<Prism::Mux::RootBind>(
            Prism::Mux::RootOpts{.Wire = Mode::Smux, .GenerationUseState = UseState});
        using CreateResult = std::expected<Prism::Mux::RootCreateResult, Prism::Fault::Failure>;
        std::optional<CreateResult> Created;
        std::exception_ptr Exception;
        Net::co_spawn(Io, F::CreateRoot(Binding, Raw),
            [&](std::exception_ptr Failure, CreateResult Value)
            {
                Exception = std::move(Failure);
                Created = std::move(Value);
            });
        Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Created);
        ASSERT_FALSE(*Created);
        EXPECT_EQ(Created->error().Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Raw->Activity()->IsRetired());
        EXPECT_EQ(UseState->Outstanding(), 0U);

        Binding->Close();
        std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
        Net::co_spawn(Io, Binding->Drain(),
            [&](std::exception_ptr Failure, std::expected<void, Prism::Fault::Failure> Value)
            {
                Exception = std::move(Failure);
                Drained = std::move(Value);
            });
        Io.restart();
        Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Drained);
        EXPECT_TRUE(*Drained);
        EXPECT_TRUE(Binding->IsRetired());
        EXPECT_TRUE(UseState->CloseAdmissionIfUnused());
        (void)ClientRaw.Close();
    }

    /** @brief 记录未启动根会话的创建、排空和租约状态。 */
    struct UnstartedRootResult final
    {
        Prism::Fault::Failure CreateFailure;
        Prism::Fault::Failure DrainFailure;
        std::size_t UsesAfterDrain{0};
        bool HeldBeforeDrain{false};
        bool RetiredAfterDrain{false};
        bool RootExpiredAfterDrain{false};
        bool ClosedAdmissionAfterDrain{false};
    };

    /** @brief 记录单次创建、重复拒绝和排空结果。 */
    struct SingleCreateResult final
    {
        bool Prepared{false}, Created{false}, DuplicateRejected{false};
        bool DrainSucceeded{false}, RetiredAfterDrain{false}, RootExpiredAfterDrain{false};
        std::size_t UsesAfterCreate{0}, UsesAfterDuplicate{0}, UsesAfterDrain{0};
    };

    auto RunSingleCreate(Net::any_io_executor Executor)
        -> Net::awaitable<SingleCreateResult>
    {
        SingleCreateResult Result;
        auto Fixture = std::make_shared<F::State>(Executor);
        auto UseState = Fixture->UseState;
        auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Executor);
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
        auto Prepared = co_await F::PrepareCreate(Inbound, UseState);
        if (!Prepared)
            co_return Result;
        if (!Prepared->Request)
            co_return Result;
        Result.Prepared = true;
        Prism::Mux::RootOpts Options{.Wire = Mode::Smux,
            .Services = {.Egress = std::make_shared<F::Egress>(Fixture)},
            .GenerationUseState = UseState};
        auto Created = Prism::Mux::Detail::RootSession::Create(*Prepared->Request, Options);
        if (!Created)
            co_return Result;
        Result.Created = true;
        auto Root = std::move(*Created);
        const std::weak_ptr<Prism::Mux::Detail::RootSession> WeakRoot = Root;
        Result.UsesAfterCreate = UseState->Outstanding();
        auto Duplicate = Prism::Mux::Detail::RootSession::Create(*Prepared->Request, Options);
        Result.DuplicateRejected =
            !Duplicate && Duplicate.error().Code == Prism::Fault::Code::InvalidArgument;
        Result.UsesAfterDuplicate = UseState->Outstanding();
        auto Plane = Prepared->Request->TakePlane();
        Prepared->Request->Transfer();
        Root->Close();
        const auto Drain = co_await Root->Drain();
        Result.DrainSucceeded = static_cast<bool>(Drain);
        Result.RetiredAfterDrain = Root->IsRetired();
        Result.UsesAfterDrain = UseState->Outstanding();
        Root.reset();
        if (auto* Mux = Plane.Mux())
            Mux->Session.reset();
        Plane = {};
        Inbound.reset();
        Result.RootExpiredAfterDrain = WeakRoot.expired();
        (void)ClientRaw.Close();
        co_return Result;
    }

    auto RunUnstartedRootLifecycle(Net::any_io_executor Executor)
        -> Net::awaitable<UnstartedRootResult>
    {
        UnstartedRootResult Result;
        auto Fixture = std::make_shared<F::State>(Executor);
        auto Binding = std::make_shared<Prism::Mux::RootBind>(Prism::Mux::RootOpts{.Wire = Mode::Smux,
            .Services = {.Egress = std::make_shared<F::Egress>(Fixture)},
            .GenerationUseState = Fixture->UseState});
        auto [ClientRaw, ServerRaw] = Prism::MakeMemoryPair(Executor);
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(ServerRaw));
        auto Created = co_await F::CreateRoot(Binding, Inbound);
        if (!Created)
        {
            Result.CreateFailure = Created.error();
            co_return Result;
        }
        auto Root = std::move(Created->Session);
        const std::weak_ptr<Prism::Mux::Detail::RootSession> WeakRoot =
            std::static_pointer_cast<Prism::Mux::Detail::RootSession>(Root);
        auto Plane = std::move(Created->Plane);
        if (auto* Mux = Plane.Mux())
            Mux->Session.reset();
        Root.reset();
        Result.HeldBeforeDrain = !WeakRoot.expired() && !Binding->IsRetired();
        Binding->Close();
        const auto Drained = co_await Binding->Drain();
        if (!Drained)
            Result.DrainFailure = Drained.error();
        Result.RetiredAfterDrain = Binding->IsRetired();
        Result.RootExpiredAfterDrain = WeakRoot.expired();
        Result.UsesAfterDrain = Fixture->UseState->Outstanding();
        Result.ClosedAdmissionAfterDrain = Fixture->UseState->CloseAdmissionIfUnused();
        (void)ClientRaw.Close();
        co_return Result;
    }

    TEST(MuxService, UnstartedRootStaysOwnedUntilCarrierActivityDrains)
    {
        Net::io_context Io;
        std::optional<UnstartedRootResult> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunUnstartedRootLifecycle(Io.get_executor()),
            [&](std::exception_ptr Failure, UnstartedRootResult Value)
            {
                Exception = std::move(Failure);
                Result = std::move(Value);
            });
        Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Result);
        EXPECT_FALSE(Result->CreateFailure.Failed());
        EXPECT_FALSE(Result->DrainFailure.Failed());
        EXPECT_TRUE(Result->HeldBeforeDrain);
        EXPECT_TRUE(Result->RetiredAfterDrain);
        EXPECT_TRUE(Result->RootExpiredAfterDrain);
        EXPECT_EQ(Result->UsesAfterDrain, 0U);
        EXPECT_TRUE(Result->ClosedAdmissionAfterDrain);
    }

    TEST(MuxService, RootCreateRequestCannotReplaceItsSessionOrLease)
    {
        Net::io_context Io;
        std::optional<SingleCreateResult> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Io, RunSingleCreate(Io.get_executor()),
            [&](std::exception_ptr Failure, SingleCreateResult Value)
            {
                Exception = std::move(Failure);
                Result = std::move(Value);
            });
        Io.run();
        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Result);
        EXPECT_TRUE(Result->Prepared);
        EXPECT_TRUE(Result->Created);
        EXPECT_TRUE(Result->DuplicateRejected);
        EXPECT_TRUE(Result->DrainSucceeded);
        EXPECT_EQ(Result->UsesAfterCreate, 1U);
        EXPECT_EQ(Result->UsesAfterDuplicate, 1U);
        EXPECT_TRUE(Result->RetiredAfterDrain);
        EXPECT_EQ(Result->UsesAfterDrain, 0U);
        EXPECT_TRUE(Result->RootExpiredAfterDrain);
    }

    TEST(MuxService, ConcurrentRegisterAndCloseRetainEveryAdmissionUntilRetired)
    {
        F::ConcurrentRegistryScenario Scenario;
        F::PrepareConcurrentRegistryRoots(Scenario);
        ASSERT_FALSE(Scenario.PrepareFailureA);
        ASSERT_FALSE(Scenario.PrepareFailureB);
        ASSERT_TRUE(Scenario.PreparedA);
        ASSERT_TRUE(*Scenario.PreparedA);
        ASSERT_TRUE(Scenario.PreparedB);
        ASSERT_TRUE(*Scenario.PreparedB);
        ASSERT_FALSE(Scenario.PrepareFailureAnchor);
        ASSERT_TRUE(Scenario.PreparedAnchor);
        ASSERT_TRUE(*Scenario.PreparedAnchor);
        ASSERT_TRUE(Scenario.AnchorCreated && *Scenario.AnchorCreated);

        // 准备阶段已排空这两个外部 io_context；保持其可投递，才能让被关闭 registry 拒绝的
        // admission owner 将关闭/退休请求排入原 executor，随后由 DrainConcurrentRoots 驱动。
        Scenario.IoA.restart();
        Scenario.IoB.restart();
        F::RegisterConcurrentRootsAndClose(Scenario);
        ASSERT_FALSE(Scenario.CreateFailureA);
        ASSERT_FALSE(Scenario.CreateFailureB);
        ASSERT_TRUE(Scenario.CreatedA);
        ASSERT_TRUE(Scenario.CreatedB);
        EXPECT_TRUE(Scenario.NotRetiredAtSeal);
        if (!*Scenario.CreatedA)
            EXPECT_EQ(Scenario.CreatedA->error().Code, Prism::Fault::Code::Canceled);
        if (!*Scenario.CreatedB)
            EXPECT_EQ(Scenario.CreatedB->error().Code, Prism::Fault::Code::Canceled);

        F::DrainConcurrentRoots(Scenario);
        ASSERT_FALSE(Scenario.DrainException);
        ASSERT_TRUE(Scenario.Drained);
        EXPECT_TRUE(Scenario.Binding->IsRetired());
        EXPECT_TRUE(Scenario.InboundA->Activity()->IsRetired());
        EXPECT_TRUE(Scenario.InboundB->Activity()->IsRetired());
        EXPECT_EQ(Scenario.UseState->Outstanding(), 0U);
        EXPECT_TRUE(Scenario.UseState->CloseAdmissionIfUnused());
        if (Scenario.RegisteredA)
            EXPECT_TRUE(Scenario.WeakA.expired());
        if (Scenario.RegisteredB)
            EXPECT_TRUE(Scenario.WeakB.expired());
        EXPECT_TRUE(Scenario.WeakAnchor.expired());
        (void)Scenario.ClientA->Close();
        (void)Scenario.ClientB->Close();
        (void)Scenario.AnchorClient->Close();
    }

    TEST(MuxService, SmuxStartsWithOccupiedParentTaskIdentity)
    {
        F::Scenario(Mode::Smux, RunOccupiedParentTaskIdentity);
    }

    TEST(MuxService, CancelingOneRootDoesNotStopSiblingStreams)
    {
        F::Scenario(Mode::Smux, RunCancelOneRoot);
    }

    TEST(MuxService, RejectedStreamStartClosesRootSession)
    {
        F::Scenario(Mode::Smux,
            [](auto S) -> Net::awaitable<void>
            {
                const auto P = co_await F::Start(S);
                const auto C = co_await F::Connect<Smux>(P, Mode::Smux);
                S->Binding->Close();
                EXPECT_TRUE(co_await F::Wait(P->Done));
                EXPECT_FALSE(P->Status);
                if (!P->Status)
                    EXPECT_EQ(P->Status.error().Code, F::Code::Canceled);
                EXPECT_FALSE(P->Server->IsOpen());
                EXPECT_EQ(S->Dials, 0U);
                EXPECT_TRUE(S->Reports.empty());
                const auto Rejected = co_await F::CreateRoot(S->Binding, P->Server);
                EXPECT_FALSE(Rejected);
                co_await F::Close(C);
                co_await F::Finish(S);
            });
    }

    auto Stop(std::shared_ptr<F::State> S, bool IdleSibling)
        -> Net::awaitable<void>
    {
        const auto A = co_await F::Start(S);
        const auto CA = co_await F::Connect<Smux>(A, Mode::Smux);
        auto Stream = co_await F::RoundTrip(S, CA);
        std::shared_ptr<F::Peer> B;
        std::shared_ptr<Smux> CB;
        if (IdleSibling)
        {
            B = co_await F::Start(S);
            CB = co_await F::Connect<Smux>(B, Mode::Smux);
            EXPECT_FALSE(B->Returned);
        }
        EXPECT_FALSE(A->Returned);
        EXPECT_EQ(S->Dials, 1U);
        S->Binding->Close();
        S->Binding->Close();
        const auto Drain = co_await S->Binding->Drain();
        EXPECT_FALSE(Drain);
        if (!Drain)
            EXPECT_EQ(Drain.error().Code, F::Code::Canceled);
        EXPECT_TRUE(S->Binding->IsRetired());
        EXPECT_TRUE(A->Returned);
        EXPECT_FALSE(A->Status);
        if (!A->Status)
            EXPECT_EQ(A->Status.error().Code, F::Code::Canceled);
        if (B)
        {
            EXPECT_TRUE(B->Returned);
            EXPECT_FALSE(B->Status);
            if (!B->Status)
                EXPECT_EQ(B->Status.error().Code, F::Code::Canceled);
        }
        EXPECT_EQ(S->Reports.size(), 1U);
        EXPECT_TRUE(A->WeakRoot.expired());
        if (B)
            EXPECT_TRUE(B->WeakRoot.expired());
        co_await F::Close(CA);
        if (CB)
            co_await F::Close(CB);
        co_await F::Finish(S);
    }

    auto RunOccupiedParentTaskIdentity(std::shared_ptr<F::State> S)
        -> Net::awaitable<void>
    {
        auto Scope = std::make_shared<Prism::Lifecycle::TaskRegistry>(S->Executor);
        auto Released = std::make_shared<F::Signal>(S->Executor, 1);
        Prism::Lifecycle::TaskRequest Request{.Context = {.SessionId = Prism::SessionId{941},
                                                  .WorkerId = Prism::WorkerId{23},
                                                  .Generation = Prism::GenerationId{7}},
            .StartOnSubmit = true};
        Request.Cancel = [Released] { (void)Released->try_send(boost::system::error_code{}); };
        const auto Blocker = [Released]() -> Net::awaitable<void>
        { co_await Released->async_receive(Net::use_awaitable); };
        const auto Task = Scope->SpawnTracked(std::move(Request), Blocker());
        EXPECT_TRUE(Task);
        Prism::Contract::RequestMetadata Metadata;
        Metadata.TaskIdentity = Task->Identity();
        const auto P = co_await F::Start(S, Metadata);
        const auto C = co_await F::Connect<Smux>(P, Mode::Smux);
        auto Stream = co_await F::RoundTrip(S, C);
        Stream->Close();
        EXPECT_TRUE(co_await F::Wait(S->Reported));
        EXPECT_EQ(S->Reports.size(), 1U);
        if (S->Reports.empty())
            co_return;
        const auto Actual = S->Reports[0].Identity;
        EXPECT_EQ(Actual.SessionId, Metadata.TaskIdentity.SessionId);
        EXPECT_EQ(Actual.WorkerId, Metadata.TaskIdentity.WorkerId);
        EXPECT_EQ(Actual.Generation, Metadata.TaskIdentity.Generation);
        EXPECT_NE(Actual.TaskId, Metadata.TaskIdentity.TaskId);
        EXPECT_TRUE(Actual.TaskId);
        EXPECT_TRUE(Actual.StreamId);
        co_await F::Close(C);
        EXPECT_TRUE(co_await F::Wait(P->Done));
        (void)Scope->Cancel();
        EXPECT_TRUE(co_await Scope->Drain());
        EXPECT_EQ(Scope->Stats().Active, 0U);
        EXPECT_FALSE(Scope->IsDrainBlocked());
        co_await F::Finish(S);
    }

    auto RunCancelOneRoot(std::shared_ptr<F::State> S)
        -> Net::awaitable<void>
    {
        const auto A = co_await F::Start(S), B = co_await F::Start(S);
        const auto CA = co_await F::Connect<Smux>(A, Mode::Smux),
                   CB = co_await F::Connect<Smux>(B, Mode::Smux);
        auto First = co_await F::RoundTrip(S, CA);
        auto Other = co_await F::RoundTrip(S, CB);
        A->Root->Cancel();
        EXPECT_TRUE(co_await F::Wait(A->Done));
        EXPECT_TRUE(A->WeakRoot.expired());
        EXPECT_FALSE(A->Status);
        if (!A->Status)
            EXPECT_EQ(A->Status.error().Code, F::Code::Canceled);
        EXPECT_TRUE(co_await F::RoundTrip(S, CB));
        EXPECT_TRUE(co_await F::RoundTrip(S, CB));
        EXPECT_FALSE(B->Returned);
        co_await F::Close(CA);
        co_await F::Close(CB);
        EXPECT_TRUE(co_await F::Wait(B->Done));
        EXPECT_TRUE(B->Status);
        EXPECT_EQ(S->Dials, 4U);
        EXPECT_EQ(S->Reports.size(), 4U);
        co_await F::Finish(S);
    }

    auto RunConcurrentDrainWaiters(std::shared_ptr<F::State> S)
        -> Net::awaitable<void>
    {
        const auto Peer = co_await F::Start(S);
        const auto Client = co_await F::Connect<Smux>(Peer, Mode::Smux);
        EXPECT_TRUE(co_await F::RoundTrip(S, Client));
        EXPECT_FALSE(Peer->Returned);
        S->Binding->Close();
        using Net::experimental::awaitable_operators::operator&&;
        const auto [First, Second] = co_await (S->Binding->Drain() && S->Binding->Drain());
        EXPECT_TRUE(S->Binding->IsRetired());
        EXPECT_TRUE(!First && First.error().Code == F::Code::Canceled);
        EXPECT_TRUE(!Second && Second.error().Code == F::Code::Canceled);
        EXPECT_TRUE(co_await F::Wait(Peer->Done));
        EXPECT_TRUE(!Peer->Status && Peer->Status.error().Code == F::Code::Canceled);
        EXPECT_TRUE(Peer->WeakRoot.expired());
        co_await F::Close(Client);
        co_await F::Finish(S);
    }

    TEST(MuxService, StopWakesIdleRootsAndDrainsChildren)
    {
        F::Scenario(Mode::Smux, [](auto S) -> Net::awaitable<void> { co_await Stop(S, true); });
    }

    TEST(MuxService, StopOwnsControlForNoControlRun)
    {
        F::Scenario(Mode::Smux, [](auto S) -> Net::awaitable<void> { co_await Stop(S, false); });
    }

    TEST(MuxService, ConcurrentDrainWaitersPinOneRootUntilRunReturns)
    {
        F::Scenario(Mode::Smux, RunConcurrentDrainWaiters);
    }
} // namespace
