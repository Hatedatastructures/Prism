/** @file RetireTest.cpp @brief TLS 传输适配器的会话退休和失败路径测试。 */
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/multiple_exceptions.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "LiveTls.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace H6a = Prism::Test::H6aProductionAdapter;

    enum class CorrectnessFailurePoint
    {
        AfterPrepare,
        AfterTransfer,
        PeerClosed,
        PostRejected,
        PendingReservation,
        RootCancellation
    };

    /** @brief 记录注入失败后根载体是否真实退休。 */
    struct CorrectnessFailureProbe final
    {
        CorrectnessFailurePoint Point{CorrectnessFailurePoint::AfterPrepare};
        std::shared_ptr<Prism::Contract::CarrAct> Activity;
        std::exception_ptr Failure;
        std::exception_ptr Original;
        bool Finished{false};
        bool TimedOut{false};
        bool Retired{false};
        std::shared_ptr<H6a::ProductionSession> Session;
    };

    /** @brief 保存正确性场景的运行所有者、测试分支和失败探针。 */
    struct CorrectnessRequest final
    {
        std::shared_ptr<H6a::RunOwner> Owner;
        H6a::ArmKind Arm{H6a::ArmKind::AsioFacade};
        std::shared_ptr<CorrectnessFailureProbe> FailureProbe;
    };

} // namespace

namespace Prism::Test::H6aProductionAdapter
{
    auto ProductionSession::Finish()
        -> Net::awaitable<void>
    {
        if (Retirement_.Stage == RetirementStage::Released)
        {
            if (Retirement_.CleanupFailure)
                std::rethrow_exception(Retirement_.CleanupFailure);
            co_return;
        }
        if (Retirement_.Stage == RetirementStage::RetainedFailure)
            std::rethrow_exception(Retirement_.CleanupFailure);
        if (Finishing_)
            throw std::runtime_error("H6a retirement already in progress");
        Finishing_ = true;
        Stopping_ = true;
        const auto Start = std::chrono::steady_clock::now();
        try
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            if (Retirement_.FirstFailure)
                RequestCancellation();
            if (Operations_ != 0)
                throw std::runtime_error("H6a operations have not joined");
            Retirement_.OperationsJoined = true;
            Retirement_.Stage = RetirementStage::OperationsJoined;
            if (RejectUnwindForTest)
                throw std::runtime_error("H6a injected unwind post rejection");
            co_await Net::post(Executor_, Net::use_awaitable);
            Retirement_.Stage = RetirementStage::Unwound;
            // 接管的数据面持有 direct token 至析构；先销毁流，再判定叶操作已退出。
            Attached_.reset();
            Retirement_.DirectActive = ServerCarrier_->HasActiveDirectOperation();
            if (Retirement_.DirectActive)
                throw std::runtime_error("H6a direct operation still active after unwind");
            if (EncryptedOwner_)
            {
                auto Stream = EncryptedOwner_->StreamOwner();
                const auto Activity = Stream->Activity();
                auto* Io = dynamic_cast<Transport::Detail::IoActivity*>(Activity.get());
                if (!Io || !(co_await Io->WaitReturned()) || !Stream->IsIdle())
                    throw std::runtime_error("H6a TLS operations not retired");
            }
            if (AttachedSession_)
            {
                Prism::IoCarrier::ControlResult Result =
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                if (!BlockReservationForTest)
                {
                    if (AttachedCommitted_)
                    {
                        Result = co_await AttachedSession_->FinishTransferred();
                    }
                    else
                    {
                        Result = AttachedSession_->Finish();
                    }
                }
                if (!Result)
                {
                    Retirement_.ReservationFailure = Result.error();
                    Retirement_.CleanupFailure =
                        std::make_exception_ptr(std::runtime_error("H6a reservation return failed"));
                }
                Retirement_.PendingReservation = AttachedSession_->HasPendingRetirement();
                if (Retirement_.PendingReservation)
                    throw std::runtime_error("H6a reservation still pending; outer drain forbidden");
            }
            Retirement_.Stage = RetirementStage::ReservationsReturned;
            std::shared_ptr<Prism::IoCarrier> Root;
            if (Encrypted_)
            {
                Root = Encrypted_;
            }
            else
            {
                Root = std::static_pointer_cast<Prism::IoCarrier>(ServerCarrier_);
            }
            const auto RootActivity = Root->Activity();
            const auto CarrierActivity = ServerCarrier_->Activity();
            std::shared_ptr<Prism::Contract::CarrAct> TlsActivity;
            if (EncryptedOwner_)
            {
                TlsActivity = EncryptedOwner_->StreamOwner()->Activity();
            }
            ++Retirement_.OuterDrains;
            const auto Receipt = co_await Prism::Testing::CloseFixture(Root);
            const bool HasRetirement = Receipt.Succeeded() && RootActivity && RootActivity->IsRetired() &&
                CarrierActivity && CarrierActivity->IsRetired() && (!TlsActivity || TlsActivity->IsRetired());
            if (!HasRetirement)
                throw std::runtime_error("H6a carrier close/drain retirement unproved");
            boost::system::error_code Error;
            Client_->next_layer().close(Error);
            if (Error)
                throw boost::system::system_error(Error);
            Retirement_.Stage = RetirementStage::CarriersRetired;
        }
        catch (...)
        {
            RecordFailure(Retirement_.CleanupFailure, std::current_exception());
            Retirement_.Stage = RetirementStage::RetainedFailure;
            Finishing_ = false;
            std::rethrow_exception(Retirement_.CleanupFailure);
        }
        AttachedSession_.reset();
        Encrypted_.reset();
        EncryptedOwner_.reset();
        Client_.reset();
        ServerCarrier_.reset();
        Lifetime_.reset();
        CloseNs_ = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - Start)
                .count());
        Finishing_ = false;
        Retirement_.Stage = RetirementStage::Released;
        ++Retirement_.Releases;
        if (Retirement_.CleanupFailure)
            std::rethrow_exception(Retirement_.CleanupFailure);
    }

    auto ProductionSession::RootActivity() const noexcept
        -> std::shared_ptr<Prism::Contract::CarrAct>
    {
        if (Encrypted_)
        {
            return Encrypted_->Activity();
        }
        return nullptr;
    }

    auto ProductionSession::CloseClientForTest() noexcept
        -> boost::system::error_code
    {
        if (!Client_)
            return Net::error::bad_descriptor;
        boost::system::error_code Error;
        Client_->next_layer().close(Error);
        return Error;
    }

} // namespace Prism::Test::H6aProductionAdapter

namespace
{
    /**
     * @brief 驱动 TLS 会话场景并重复等待其退休。
     * @param Request 共享持有的运行 owner、适配器类型及可选失败探针。
     * @return 等待场景和清理结束；保留并重新抛出场景首个异常。
     */
    [[nodiscard]] auto RunCorrectness(CorrectnessRequest Request)
        -> Net::awaitable<void>
    {
        auto Session = Request.Owner->AddSession(Request.Arm);
        if (Request.FailureProbe)
            Request.FailureProbe->Session = Session;
        std::exception_ptr Failure;
        try
        {
            co_await Session->Handshake();
            co_await Session->PrepareArm();
            if (Request.FailureProbe)
            {
                Request.FailureProbe->Activity = Session->RootActivity();
                Session->RejectUnwindForTest =
                    Request.FailureProbe->Point == CorrectnessFailurePoint::PostRejected;
                Session->BlockReservationForTest =
                    Request.FailureProbe->Point == CorrectnessFailurePoint::PendingReservation;
                if (Session->RejectUnwindForTest || Session->BlockReservationForTest)
                    throw std::runtime_error("H6a injected primary failure");
                if (Request.FailureProbe->Point == CorrectnessFailurePoint::AfterPrepare)
                    throw std::runtime_error("H6a injected post-commit failure");
                if (Request.FailureProbe->Point == CorrectnessFailurePoint::PeerClosed)
                {
                    const auto Error = Session->CloseClientForTest();
                    if (Error)
                        throw std::runtime_error("H6a test client close failed: " + Error.message());
                }
            }
            co_await Session->CorrectnessPass();
            if (Request.FailureProbe)
            {
                if (Request.FailureProbe->Point == CorrectnessFailurePoint::AfterTransfer)
                    throw std::runtime_error("H6a injected post-transfer failure");
            }
            co_await Session->Settle();
        }
        catch (...)
        {
            Failure = std::current_exception();
            Session->PreserveFailure(Failure);
            if (Request.FailureProbe)
                Request.FailureProbe->Original = Failure;
        }
        try
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Session->Finish();
            co_await Session->Finish();
        }
        catch (...)
        {
            if (!Failure)
                throw;
            std::rethrow_exception(Failure);
        }
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 注入指定失败并检查退休或保留结果。
     * @param Point 决定故障发生阶段及预期结果的测试枚举。
     */
    auto ExpectInjectedFailureRetires(CorrectnessFailurePoint Point)
        -> void
    {
        auto Owner = H6a::RunOwner::Create();
        auto Probe = std::make_shared<CorrectnessFailureProbe>();
        Probe->Point = Point;
        Owner->Results = Probe;
        Owner->Limit = std::chrono::seconds(5);
        Owner->Start(RunCorrectness({Owner, H6a::ArmKind::AttachedPreview, Probe}),
                     [Probe](std::exception_ptr Error)
                     {
                         Probe->Failure = Error;
                         Probe->Finished = true;
                         Probe->Retired = Probe->Activity && Probe->Activity->IsRetired();
                     });
        if (Point == CorrectnessFailurePoint::RootCancellation)
            Owner->RequestRetirement();
        Owner->Run();
        Probe->TimedOut = Owner->Result.TimedOut;
        const bool IsRetainedCase = Point == CorrectnessFailurePoint::PostRejected ||
            Point == CorrectnessFailurePoint::PendingReservation;
        if (IsRetainedCase)
        {
            ASSERT_TRUE(Probe->Finished);
            EXPECT_FALSE(Probe->TimedOut);
            EXPECT_FALSE(Owner->IsRetired());
            ASSERT_TRUE(Probe->Session);
            const auto& Receipt = Probe->Session->Retirement();
            EXPECT_EQ(Receipt.Stage, H6a::RetirementStage::RetainedFailure);
            EXPECT_EQ(Receipt.OuterDrains, 0U);
            EXPECT_EQ(Receipt.Releases, 0U);
            EXPECT_EQ(Receipt.FirstFailure, Probe->Original);
            EXPECT_EQ(Probe->Failure, Probe->Original);
            EXPECT_TRUE(Receipt.CleanupFailure);
            if (Point == CorrectnessFailurePoint::PendingReservation)
                EXPECT_TRUE(Receipt.PendingReservation);
            return;
        }
        EXPECT_TRUE(Owner->IsRetired());
        ASSERT_FALSE(Probe->TimedOut);
        ASSERT_TRUE(Probe->Finished);
        if (Point != CorrectnessFailurePoint::RootCancellation)
            EXPECT_TRUE(Probe->Activity && Probe->Retired);
        ASSERT_TRUE(Probe->Failure);
        EXPECT_TRUE(Probe->Failure == Probe->Original);
        EXPECT_EQ(Probe->Session->Retirement().Releases, 1U);
        if (Point == CorrectnessFailurePoint::RootCancellation)
        {
            EXPECT_EQ(Probe->Session->Retirement().Stage, H6a::RetirementStage::Released);
            EXPECT_FALSE(Probe->Session->Retirement().DirectActive);
            EXPECT_FALSE(Probe->Session->Retirement().PendingReservation);
            EXPECT_TRUE(Probe->Session->Retirement().OperationsJoined);
            return;
        }
        if (Point == CorrectnessFailurePoint::PeerClosed)
        {
            try
            {
                std::rethrow_exception(Probe->Failure);
            }
            catch (const Net::multiple_exceptions& Error)
            {
                EXPECT_TRUE(Error.first_exception());
                return;
            }
        }
        const char* Expected = "H6a injected post-transfer failure";
        if (Point == CorrectnessFailurePoint::AfterPrepare)
            Expected = "H6a injected post-commit failure";
        EXPECT_EQ(H6a::ExceptionText(Probe->Failure), Expected);
    }

} // namespace

TEST(TlsSessionRetirement, AttachedPreviewRetiresAfterTransfer)
{
    auto Owner = H6a::RunOwner::Create();
    auto Probe = std::make_shared<CorrectnessFailureProbe>();
    Owner->Results = Probe;
    Owner->Start(RunCorrectness({Owner, H6a::ArmKind::AttachedPreview}),
                 [Probe](std::exception_ptr Error)
                 {
                     Probe->Failure = Error;
                     Probe->Finished = true;
                 });
    Owner->Run();
    ASSERT_TRUE(Owner->IsRetired());
    ASSERT_FALSE(Owner->Result.TimedOut);
    ASSERT_TRUE(Probe->Finished);
    if (Probe->Failure)
        std::rethrow_exception(Probe->Failure);
}

TEST(TlsSessionRetirement, AttachedPreviewRetiresAfterInjectedFailure)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::AfterPrepare);
}

TEST(TlsSessionRetirement, AttachedPreviewRetiresAfterTransferFailure)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::AfterTransfer);
}

TEST(TlsSessionRetirement, AttachedPreviewRetiresAfterPeerClose)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::PeerClosed);
}

TEST(TlsSessionRetirement, PostRejectionRetainsOwnerAndFirstException)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::PostRejected);
}

TEST(TlsSessionRetirement, RootCancellationJoinsBeforeRelease)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::RootCancellation);
}

TEST(TlsSessionRetirement, PendingReservationNeverEntersOuterDrain)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::PendingReservation);
}

TEST(TlsSessionRetirement, StoppedExecutorIsRetainedNotReleased)
{
    auto Owner = H6a::RunOwner::Create();
    const std::weak_ptr<H6a::RunOwner> Weak = Owner;
    Owner->Context->Io.stop();
    Owner->RequestRetirement();
    Owner->RequestRetirement();
    Owner->Run();
    EXPECT_FALSE(Owner->IsRetired());
    EXPECT_TRUE(Owner->IsDispatchUnavailable());
    EXPECT_EQ(Owner->Result.Stage, H6a::RetirementStage::RetainedFailure);
    Owner.reset();
    EXPECT_FALSE(Weak.expired());
}

TEST(TlsSessionRetirement, AllAdaptersTransferAndRetire)
{
    for (const auto Arm :
         {H6a::ArmKind::AsioFacade, H6a::ArmKind::RelayPreview, H6a::ArmKind::AttachedPreview})
    {
        auto Owner = H6a::RunOwner::Create();
        auto Probe = std::make_shared<CorrectnessFailureProbe>();
        Owner->Results = Probe;
        Owner->Start(RunCorrectness({Owner, Arm}),
                     [Probe](std::exception_ptr Error)
                     {
                         Probe->Failure = Error;
                         Probe->Finished = true;
                     });
        Owner->Run();
        ASSERT_TRUE(Owner->IsRetired());
        ASSERT_FALSE(Owner->Result.TimedOut);
        ASSERT_TRUE(Probe->Finished);
        if (Probe->Failure)
            std::rethrow_exception(Probe->Failure);
    }
}
