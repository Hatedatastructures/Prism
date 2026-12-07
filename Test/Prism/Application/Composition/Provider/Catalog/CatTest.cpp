/** @file CatTest.cpp @brief 实际实例、冻结、单次绑定、移动和关闭后拒绝。 */
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Application/Composition/Provider/BoundCatalog.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Contracts/Transport/Catalog.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/use_future.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/RecogWire.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <thread>

#include "CatFix.hpp"
#include "CatOwner.hpp"

namespace
{
    namespace P = Prism::Composition::Provider;
    using E = Prism::Contract::ProviderError;

    /** @brief 驱动一次公开 catalog Drain 并收集其 typed 结果。 */
    auto DrainBoundCatalog(P::BoundCatalog& Catalog, boost::asio::io_context& Io)
        -> std::expected<void, Prism::Fault::Failure>
    {
        auto Completion = boost::asio::co_spawn(Io, Catalog.Drain(), boost::asio::use_future);
        Io.run();
        Io.restart();
        return Completion.get();
    }

    TEST(BoundCatalogDrainPolicy, RequiresOwnerReceiptForRetiredCancellationAndBlockedAttempts)
    {
        using Code = Prism::Fault::Code;
        using Failure = Prism::Fault::Failure;
        using Retirement = P::PhysicalRetirementState;
        boost::asio::io_context Io;

        P::BoundCatalog RetryCatalog;
        auto RetryOwner = std::make_shared<CatOwner>();
        ASSERT_TRUE(RetryCatalog.AdoptCarrierOwner("retry", RetryOwner));
        RetryOwner->FailNext(Failure{Code::Canceled}, false);
        const auto CanceledAttempt = DrainBoundCatalog(RetryCatalog, Io);
        ASSERT_FALSE(CanceledAttempt);
        EXPECT_EQ(CanceledAttempt.error().Code, Code::Canceled);
        EXPECT_FALSE(RetryCatalog.DrainFailure());
        const auto PendingReceipt = RetryCatalog.PhysicalRetirement();
        ASSERT_EQ(PendingReceipt.Owners.size(), 1U);
        EXPECT_EQ(PendingReceipt.Owners.front().State, Retirement::Active);
        EXPECT_FALSE(PendingReceipt.Complete());
        EXPECT_EQ(RetryOwner->DrainCalls(), 1U);

        const auto RetriedAttempt = DrainBoundCatalog(RetryCatalog, Io);
        ASSERT_TRUE(RetriedAttempt);
        EXPECT_FALSE(RetryCatalog.DrainFailure());
        const auto RetryReceipt = RetryCatalog.PhysicalRetirement();
        ASSERT_EQ(RetryReceipt.Owners.size(), 1U);
        EXPECT_EQ(RetryReceipt.Owners.front().State, Retirement::Retired);
        EXPECT_TRUE(RetryReceipt.Complete());
        EXPECT_EQ(RetryOwner->DrainCalls(), 2U);
        EXPECT_EQ(RetryOwner->CloseCalls(), 2U);

        P::BoundCatalog RetiredCancellationCatalog;
        auto RetiredCancellationOwner = std::make_shared<CatOwner>();
        ASSERT_TRUE(RetiredCancellationCatalog.AdoptCarrierOwner("retired-cancel", RetiredCancellationOwner));
        RetiredCancellationOwner->RetireBeforeDrain();
        RetiredCancellationOwner->FailNext(Failure{Code::Canceled}, false);
        const auto RetiredCancellation = DrainBoundCatalog(RetiredCancellationCatalog, Io);
        ASSERT_FALSE(RetiredCancellation);
        EXPECT_EQ(RetiredCancellation.error().Code, Code::Canceled);
        const auto RetiredCancellationFailure = RetiredCancellationCatalog.DrainFailure();
        ASSERT_TRUE(RetiredCancellationFailure);
        EXPECT_EQ(RetiredCancellationFailure->Code, Code::Canceled);
        EXPECT_TRUE(RetiredCancellationCatalog.PhysicalRetirement().Complete());
        const auto RetiredCancellationRetry = DrainBoundCatalog(RetiredCancellationCatalog, Io);
        ASSERT_FALSE(RetiredCancellationRetry);
        EXPECT_EQ(RetiredCancellationRetry.error().Code, Code::Canceled);

        P::BoundCatalog BlockedCatalog;
        auto BlockedOwner = std::make_shared<CatOwner>();
        ASSERT_TRUE(BlockedCatalog.AdoptCarrierOwner("blocked", BlockedOwner));
        BlockedOwner->FailNext(Failure{Code::Blocked}, false);
        const auto BlockedAttempt = DrainBoundCatalog(BlockedCatalog, Io);
        ASSERT_FALSE(BlockedAttempt);
        EXPECT_EQ(BlockedAttempt.error().Code, Code::Blocked);
        ASSERT_TRUE(BlockedCatalog.DrainFailure());
        EXPECT_EQ(BlockedCatalog.DrainFailure()->Code, Code::Blocked);
        EXPECT_FALSE(BlockedCatalog.PhysicalRetirement().Complete());
        const auto BlockedRetry = DrainBoundCatalog(BlockedCatalog, Io);
        ASSERT_FALSE(BlockedRetry);
        EXPECT_EQ(BlockedRetry.error().Code, Code::Blocked);
        EXPECT_EQ(BlockedCatalog.DrainFailure()->Code, Code::Blocked);
        EXPECT_TRUE(BlockedCatalog.PhysicalRetirement().Complete());
        EXPECT_EQ(BlockedOwner->DrainCalls(), 2U);

        P::BoundCatalog IoErrorCatalog;
        auto IoErrorOwner = std::make_shared<CatOwner>();
        ASSERT_TRUE(IoErrorCatalog.AdoptCarrierOwner("io-error", IoErrorOwner));
        const auto IoError = Failure{Code::IoError, std::make_error_code(std::errc::io_error)};
        IoErrorOwner->FailNext(IoError, false);
        const auto IoErrorAttempt = DrainBoundCatalog(IoErrorCatalog, Io);
        ASSERT_FALSE(IoErrorAttempt);
        EXPECT_EQ(IoErrorAttempt.error().Code, Code::IoError);
        EXPECT_EQ(IoErrorAttempt.error().Native, IoError.Native);
        ASSERT_TRUE(IoErrorCatalog.DrainFailure());
        EXPECT_EQ(IoErrorCatalog.DrainFailure()->Code, Code::IoError);
        EXPECT_EQ(IoErrorCatalog.DrainFailure()->Native, IoError.Native);
        const auto IoErrorRetry = DrainBoundCatalog(IoErrorCatalog, Io);
        ASSERT_FALSE(IoErrorRetry);
        EXPECT_EQ(IoErrorRetry.error().Code, Code::IoError);
        EXPECT_TRUE(IoErrorCatalog.PhysicalRetirement().Complete());
    }

    TEST(ProviderCatalogContract, RejectsMissingAndDuplicateKeys)
    {
        ProviderTesting::CatFix Fixture;
        auto Input = Fixture.Input();
        Input.Instances.push_back(Input.Instances[0]);
        auto Prepared = P::ProviderCatalog::Prepare(std::move(Input), Fixture.Services());
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, E::DuplicateInstance);
        Input = Fixture.Input("");
        auto Missing = P::ProviderCatalog::Prepare(std::move(Input), Fixture.Services());
        EXPECT_FALSE(Missing);
    }

    TEST(ProviderCatalogContract, ValidatesRequiredCapabilitiesBeforePrepare)
    {
        ProviderTesting::CatFix Fixture;
        auto Input = Fixture.Input();
        Input.Instances[0].Udp = true;
        auto Prepared = P::ProviderCatalog::Prepare(std::move(Input), Fixture.Services());
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, E::MissingResolver);
    }

    TEST(ProviderCatalogContract, PrepareRequiresValidationAndPropagatesTypedFailure)
    {
        ProviderTesting::CatFix Fixture;
        auto Input = Fixture.Input();
        Input.Instances[0].Authentication.Credentials = {};
        auto Prepared = P::ProviderCatalog::Prepare(std::move(Input), Fixture.Services());
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Instance, "socks-instance");
        EXPECT_EQ(Prepared.error().Path, "Authentication");
    }

    TEST(ProviderCatalogContract, LocksRegistrationAfterPrepareAndFreezesOnlyOnce)
    {
        ProviderTesting::CatFix Fixture;
        auto Prepared = P::ProviderCatalog::Prepare(Fixture.Input(), Fixture.Services());
        ASSERT_TRUE(Prepared);
        auto Frozen = Prepared->Freeze();
        ASSERT_TRUE(Frozen);
        auto Twice = Prepared->Freeze();
        ASSERT_FALSE(Twice);
        EXPECT_EQ(Twice.error().Code, E::AlreadyFrozen);
        auto Bound = Frozen->Bind({});
        ASSERT_TRUE(Bound);
        Bound->Close();
        Fixture.Io.run();
    }

    TEST(ProviderCatalogContract, BindsFrozenCatalogWithTypedServicesAndClosesOwnerOnce)
    {
        ProviderTesting::CatFix Fixture;
        auto Input = Fixture.Input();
        const auto UseState = Input.UseState;
        auto Prepared = P::ProviderCatalog::Prepare(std::move(Input), Fixture.Services());
        ASSERT_TRUE(Prepared);
        auto Frozen = Prepared->Freeze();
        ASSERT_TRUE(Frozen);
        auto Bound = Frozen->Bind({});
        ASSERT_TRUE(Bound);
        EXPECT_EQ(Bound->UseState(), UseState);
        auto Factory = Bound->Find("socks-instance")->Stream();
        Bound->Close();
        Bound->Close();
        bool Rejected = false, Drained = false;
        auto [Client, Server] = Prism::MakeMemoryPair(Fixture.Io.get_executor());
        auto Run = [&]() -> boost::asio::awaitable<void>
        {
            auto Inbound = std::make_shared<Prism::MemStream>(std::move(Server));
            auto Result = co_await Factory->Accept(MakeStreamAcceptInput(std::move(Inbound)));
            Rejected = !Result;
            Drained = static_cast<bool>(co_await Bound->Drain());
        };
        boost::asio::co_spawn(Fixture.Io, Run(), [](std::exception_ptr Error) { EXPECT_FALSE(Error); });
        Fixture.Io.run();
        EXPECT_TRUE(Rejected);
        EXPECT_TRUE(Drained);
    }

    TEST(ProviderCatalogContract, PreparedCatalogSharesOneBindGateWithFrozenCatalog)
    {
        ProviderTesting::CatFix Fixture;
        auto Prepared = P::ProviderCatalog::Prepare(Fixture.Input(), Fixture.Services());
        ASSERT_TRUE(Prepared);
        auto Frozen = Prepared->Freeze();
        ASSERT_TRUE(Frozen);
        P::FrozenCatalog Moved(std::move(*Frozen));
        auto Invalid = Frozen->Bind({});
        ASSERT_FALSE(Invalid);
        EXPECT_EQ(Invalid.error().Code, E::AlreadyBound);
        auto Bound = Moved.Bind({});
        ASSERT_TRUE(Bound);
        auto Twice = Moved.Bind({});
        ASSERT_FALSE(Twice);
        EXPECT_EQ(Twice.error().Code, E::AlreadyBound);
        Bound->Close();
        Fixture.Io.run();
    }

    TEST(ProviderCatalogContract, ConvertsBindFailureToTypedErrorAndConsumesBindOnce)
    {
        ProviderTesting::CatFix Fixture;
        auto Prepared = P::ProviderCatalog::Prepare(Fixture.Input(), Fixture.Services());
        ASSERT_TRUE(Prepared);
        auto Frozen = Prepared->Freeze();
        ASSERT_TRUE(Frozen);
        std::stop_source Stop;
        Stop.request_stop();
        auto Failed = Frozen->Bind(Stop.get_token());
        ASSERT_FALSE(Failed);
        EXPECT_EQ(Failed.error().Code, E::Cancelled);
        auto Twice = Frozen->Bind({});
        ASSERT_FALSE(Twice);
        EXPECT_EQ(Twice.error().Code, E::AlreadyBound);
    }

    TEST(ProviderCatalogContract, PreservesMultipleConfiguredInstancesOfSameProtocol)
    {
        ProviderTesting::CatFix Fixture;
        auto Input = Fixture.Input();
        auto Second = Input.Instances[0];
        Second.Protocol.Id = "second";
        Input.Instances.push_back(std::move(Second));
        auto Prepared = P::ProviderCatalog::Prepare(std::move(Input), Fixture.Services());
        ASSERT_TRUE(Prepared);
        auto Frozen = Prepared->Freeze();
        ASSERT_TRUE(Frozen);
        auto Bound = Frozen->Bind({});
        ASSERT_TRUE(Bound);
        EXPECT_EQ(Bound->Entries().size(), 2);
        EXPECT_NE(Bound->Find("socks-instance")->Stream(), Bound->Find("second")->Stream());
        Bound->Close();
        Fixture.Io.run();
    }
} // namespace
