/** @file H6aProductionAdapterTest.cpp @brief T76a production TLS adapter screen。 */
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

#include "H6aProductionAdapterSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace H6a = Prism::Test::H6aProductionAdapter;
    namespace Raw = H6a::Raw;
    namespace Cost = Prism::Test::TlsPathCost;

    constexpr std::string_view BuiltTestSha{H6A_TEST_SHA256};
    constexpr std::string_view BuiltSupportSha{H6A_SUPPORT_SHA256};
    constexpr std::string_view BuiltRetirementSha{H6A_RETIREMENT_SHA256};
    constexpr std::string_view BuiltTlsSupportSha{H6A_TLS_SUPPORT_SHA256};
    constexpr std::string_view BuiltFacadeSupportSha{H6A_FACADE_SUPPORT_SHA256};
    constexpr std::string_view BuiltRawSupportSha{H6A_RAW_ASIO_SUPPORT_SHA256};
    constexpr std::string_view BuiltTlsInputSha{H6A_TLS_INPUT_SHA256};
    constexpr std::string_view BuiltTlsEngineSha{H6A_TLS_ENGINE_SHA256};
    constexpr std::string_view BuiltTlsStreamSha{H6A_TLS_STREAM_SHA256};
    constexpr std::string_view BuiltRelaySessionSha{H6A_RELAY_SESSION_SHA256};
    constexpr std::string_view BuiltNativeTlsSha{H6A_NATIVE_TLS_SHA256};
    constexpr std::string_view BuiltCmakeSha{H6A_CMAKE_SHA256};
    constexpr auto SuiteDeadline = std::chrono::seconds(1700);

    struct SuiteState final
    {
        std::vector<H6a::Sample> Samples;
        std::array<H6a::BlockRecord, H6a::Blocks> Blocks{};
        std::array<H6a::WitnessEvidence, 3> Witnesses{};
        bool Finished{false};
        bool TimedOut{false};
        bool CorrectnessPassed{false};
        bool Completed{false};
        std::string Failure;
    };

    struct SuiteRunRequest final
    {
        std::shared_ptr<SuiteState> State;
        std::shared_ptr<H6a::RunOwner> Owner;
        std::vector<H6a::ArmKind> Order;
        std::filesystem::path Output;
    };

    struct SampleRequest final
    {
        std::shared_ptr<SuiteState> State;
        std::shared_ptr<H6a::RunOwner> Owner;
        H6a::ArmKind Arm{H6a::ArmKind::AsioFacade};
        std::size_t BlockId{0};
        std::size_t Position{0};
        std::size_t Repeat{0};
        std::size_t SessionId{0};
    };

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
        std::shared_ptr<Prism::Contract::CarrierActivity> Activity;
        std::exception_ptr Failure;
        std::exception_ptr Original;
        bool Finished{false};
        bool TimedOut{false};
        bool Retired{false};
        std::shared_ptr<H6a::ProductionSession> Session;
    };

    struct CorrectnessRequest final
    {
        std::shared_ptr<H6a::RunOwner> Owner;
        H6a::ArmKind Arm{H6a::ArmKind::AsioFacade};
        std::shared_ptr<CorrectnessFailureProbe> FailureProbe;
    };

} // namespace

namespace Prism::Test::H6aProductionAdapter
{
    auto ProductionSession::Finish() -> Net::awaitable<void>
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
                Prism::Transmission::ControlResult Result =
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                if (!BlockReservationForTest)
                    Result = AttachedCommitted_ ? co_await AttachedSession_->FinishTransferred()
                                                : AttachedSession_->Finish();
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
            const auto Root =
                Encrypted_ ? Encrypted_ : std::static_pointer_cast<Prism::Transmission>(ServerCarrier_);
            const auto RootActivity = Root->Activity();
            const auto CarrierActivity = ServerCarrier_->Activity();
            const auto TlsActivity = EncryptedOwner_ ? EncryptedOwner_->StreamOwner()->Activity() : nullptr;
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

    auto ProductionSession::RootActivity() const noexcept -> std::shared_ptr<Prism::Contract::CarrierActivity>
    {
        return Encrypted_ ? Encrypted_->Activity() : nullptr;
    }

    auto ProductionSession::CloseClientForTest() noexcept -> boost::system::error_code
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
    [[nodiscard]] auto CheckFile(const std::filesystem::path& Path, const std::string_view Expected,
        const char* Label) -> std::string
    {
        const auto Actual = Raw::FileSha256(Path);
        if (Actual != Expected)
            return std::string{Label} + " identity drift";
        return {};
    }

    /** @brief 确认 raw TLS 两端仍使用生产 leaf 的 TCP_NODELAY 与 OS 默认缓冲区。 */
    [[nodiscard]] auto HasProductionSocketOptions(const std::string& Text) -> bool
    {
        return Text.find("production-tls-leaf") != std::string::npos &&
            Text.find("TCP_NODELAY=1/1") != std::string::npos &&
            Text.find("buffers=OS-default") != std::string::npos;
    }

    [[nodiscard]] auto CheckIdentity() -> std::string
    {
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        for (const auto& Check : {std::pair<std::string_view, std::string_view>{H6a::TestPath, BuiltTestSha},
                 std::pair<std::string_view, std::string_view>{H6a::SupportPath, BuiltSupportSha},
                 std::pair<std::string_view, std::string_view>{
                     "Test/Prism/Transport/Tls/H6aRetirementSupport.hpp", BuiltRetirementSha},
                 std::pair<std::string_view, std::string_view>{
                     "Test/Prism/Transport/Tls/TlsPathCostSupport.hpp", BuiltTlsSupportSha},
                 std::pair<std::string_view, std::string_view>{
                     "Test/Prism/Transport/Tls/TlsPathCostFacadeSupport.hpp", BuiltFacadeSupportSha},
                 std::pair<std::string_view, std::string_view>{
                     "Test/Prism/Transport/Tls/TlsPathCostRawAsioSupport.hpp", BuiltRawSupportSha},
                 std::pair<std::string_view, std::string_view>{"Src/Prism/Transport/Detail/TlsInput.hpp",
                     BuiltTlsInputSha},
                 std::pair<std::string_view, std::string_view>{"Src/Prism/Transport/Detail/TlsEngine.hpp",
                     BuiltTlsEngineSha},
                 std::pair<std::string_view, std::string_view>{"Src/Prism/Transport/TlsStream.cpp",
                     BuiltTlsStreamSha},
                 std::pair<std::string_view, std::string_view>{"Src/Prism/Transport/RelaySession.cpp",
                     BuiltRelaySessionSha},
                 std::pair<std::string_view, std::string_view>{"Src/Prism/Transport/NativeTls.cpp",
                     BuiltNativeTlsSha},
                 std::pair<std::string_view, std::string_view>{"Test/Prism/Transport/CMakeLists.txt",
                     BuiltCmakeSha}})
        {
            const auto Failure = CheckFile(Repository / std::string{Check.first}, Check.second, "H6a");
            if (!Failure.empty())
                return Failure;
        }
        return {};
    }

    [[nodiscard]] auto RunSample(SampleRequest Request) -> Net::awaitable<H6a::Sample>
    {
        auto Sample = H6a::MakeSampleIdentity(
            {Request.Arm, Request.BlockId, Request.Position, Request.Repeat, Request.SessionId});
        std::shared_ptr<H6a::ProductionSession> Session;
        std::exception_ptr SetupFailure;
        try
        {
            Session = Request.Owner->AddSession(Request.Arm);
            co_await Session->Handshake();
            co_await Session->PrepareArm();
            co_await Session->Warmup();
            Session->Counters = {};
            auto& Counters = Session->Counters;
            const auto Observation = co_await Session->Measure(Counters);
            Sample.WallNs = Observation.WallNs;
            Sample.CpuNs = Observation.CpuNs;
            Sample.RequestBytes = Session->RequestBytes();
            Sample.HandshakeNs = Session->HandshakeNs();
            Sample.WarmupNs = Session->WarmupNs();
            Sample.Bytes = Counters.Bytes;
            Sample.LogicalChunks = Counters.LogicalChunks;
            Sample.WriteAttempts = Counters.WriteAttempts;
            Sample.WritePartials = Counters.WritePartials;
            Sample.ReadAttempts = Counters.ReadAttempts;
            Sample.ReadPartials = Counters.ReadPartials;
            Sample.PreviewPresent = Session->PreviewPresent();
            Sample.HasTls = Session->HasTls();
            Sample.AttachedCommitted = Session->AttachedCommitted();
            Sample.TlsVersion = Session->Metadata().Version;
            Sample.Cipher = Session->Metadata().Cipher;
            Sample.PeerVerified = Session->Metadata().PeerVerified;
            Sample.TlsSessionReused = Session->TlsSessionReused();
            Sample.SocketOptions = Session->SocketOptions();
            co_await Session->Settle();
            Sample.Settled = true;
        }
        catch (...)
        {
            SetupFailure = std::current_exception();
            if (Session)
                Session->PreserveFailure(SetupFailure);
        }
        if (Session)
        {
            try
            {
                co_await Net::this_coro::throw_if_cancelled(false);
                co_await Session->Finish();
                Sample.CloseNs = Session->CloseNs();
            }
            catch (...)
            {
                Sample.CloseNs = Session->CloseNs();
                if (!SetupFailure)
                    SetupFailure = std::current_exception();
                if (Session)
                    Session->PreserveFailure(SetupFailure);
            }
        }
        if (SetupFailure)
            Sample.Failure = H6a::ExceptionText(SetupFailure);
        const auto ExpectedWriteRequests =
            Sample.RequestBytes == 0 ? std::size_t{0} : Sample.Bytes / Sample.RequestBytes;
        const auto HasExactWriteSlice = Sample.RequestBytes > 0 && Sample.Bytes % Sample.RequestBytes == 0;
        const auto HasExpectedWriteAttempts =
            HasExactWriteSlice && Sample.WriteAttempts == ExpectedWriteRequests + Sample.WritePartials;
        Sample.Valid = !SetupFailure && Sample.Bytes == H6a::PayloadBytes &&
            Sample.LogicalChunks == H6a::PayloadBytes / H6a::LogicalBlockBytes &&
            Sample.RequestBytes ==
                (Sample.Kind == H6a::ArmKind::AsioFacade ? H6a::LogicalBlockBytes
                                                         : H6a::ProductionRequestBytes) &&
            Sample.CpuNs > 0 && Sample.WallNs > 0 && Sample.HandshakeNs > 0 && Sample.WarmupNs > 0 &&
            Sample.CloseNs > 0 && Sample.Settled && Sample.PreviewPresent && Sample.HasTls &&
            Sample.PeerVerified && !Sample.TlsSessionReused &&
            std::string_view{Sample.TlsVersion} == Cost::ExpectedVersion &&
            std::string_view{Sample.Cipher} == Cost::ExpectedCipher &&
            Sample.AttachedCommitted == (Sample.Kind == H6a::ArmKind::AttachedPreview) && Sample.ShapeMixed &&
            Sample.ClientInProcess && HasProductionSocketOptions(Sample.SocketOptions) &&
            HasExpectedWriteAttempts && Sample.ReadAttempts == Sample.LogicalChunks + Sample.ReadPartials;
        Sample.Completed = Sample.Valid && Sample.Failure.empty();
        co_return Sample;
    }

    [[nodiscard]] auto RunCorrectness(CorrectnessRequest Request) -> Net::awaitable<void>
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

    [[nodiscard]] auto RunWitnesses(SuiteRunRequest Request) -> Net::awaitable<void>
    {
        for (const auto Arm :
            {H6a::ArmKind::AsioFacade, H6a::ArmKind::RelayPreview, H6a::ArmKind::AttachedPreview})
        {
            const auto Path = Request.Output / ("witness-" + std::string{H6a::ArmName(Arm)} + ".jsonl");
            auto Witness = co_await H6a::RunWitness({Request.Owner, Arm, Path});
            Request.State->Witnesses[static_cast<std::size_t>(Arm)] = Witness;
            if (!Witness.Diagnostic.Confirmed)
            {
                Request.State->Failure =
                    "witness failed for " + Witness.Arm + ": " + Witness.Diagnostic.Detail;
                co_return;
            }
        }
    }

    [[nodiscard]] auto RunSuite(SuiteRunRequest Request) -> Net::awaitable<void>
    {
        auto& State = *Request.State;
        try
        {
            co_await RunWitnesses(Request);
            if (!State.Failure.empty())
                co_return;
            if (!H6a::ClearDiagnosticEnvironment())
            {
                State.Failure = "diagnostic environment was not clear before measured samples";
                co_return;
            }
            for (std::size_t Block = 0; Block < H6a::Blocks; ++Block)
            {
                std::array<std::size_t, 3> Repeats{};
                for (std::size_t Position = 0; Position < H6a::PositionsPerBlock; ++Position)
                {
                    const auto Arm = Request.Order[Block * H6a::PositionsPerBlock + Position];
                    const auto Repeat = Repeats[static_cast<std::size_t>(Arm)]++;
                    auto Sample = co_await RunSample({Request.State, Request.Owner, Arm, Block, Position,
                        Repeat, Block * H6a::PositionsPerBlock + Position + 1U});
                    State.Samples.push_back(Sample);
                    if (!Sample.Valid)
                    {
                        State.Failure = "sample failed: " + Sample.Failure;
                        break;
                    }
                }
                auto& Record = State.Blocks[Block];
                Record.BlockId = Block;
                for (const auto& Sample : State.Samples)
                    if (Sample.BlockId == Block)
                    {
                        ++Record.SampleCount;
                        if (Sample.Valid)
                            ++Record.ValidSamples;
                    }
                Record.Completed = Record.SampleCount == H6a::PositionsPerBlock &&
                    Record.ValidSamples == H6a::PositionsPerBlock;
                if (!Record.Completed)
                    State.Failure = "block " + std::to_string(Block) + " incomplete";
                if (!State.Failure.empty())
                    break;
            }
            if (!State.Failure.empty())
                co_return;
            for (const auto Arm :
                {H6a::ArmKind::AsioFacade, H6a::ArmKind::RelayPreview, H6a::ArmKind::AttachedPreview})
                co_await RunCorrectness({Request.Owner, Arm});
            State.CorrectnessPassed = true;
            State.Completed = State.Samples.size() == H6a::MeasuredSamples;
        }
        catch (...)
        {
            State.Failure = H6a::ExceptionText(std::current_exception());
        }
    }

    auto ValidateResults(const H6a::SuiteIdentity& Identity, const SuiteState& State) -> void
    {
        EXPECT_TRUE(State.Finished);
        EXPECT_FALSE(State.TimedOut);
        EXPECT_TRUE(Identity.IdentityPreflightOk);
        EXPECT_TRUE(Identity.IdentityPostflightOk);
        EXPECT_TRUE(State.Failure.empty()) << State.Failure;
        EXPECT_TRUE(State.Completed);
        EXPECT_TRUE(State.CorrectnessPassed);
        EXPECT_EQ(State.Samples.size(), H6a::MeasuredSamples);
        for (const auto& Witness : State.Witnesses)
        {
            EXPECT_TRUE(Witness.Diagnostic.Confirmed) << Witness.Diagnostic.Detail;
            EXPECT_TRUE(Witness.PreviewPresent);
            EXPECT_TRUE(Witness.HasTls);
        }
        for (const auto& Sample : State.Samples)
        {
            EXPECT_TRUE(Sample.Valid) << Sample.Arm << "/" << Sample.Failure;
            EXPECT_EQ(Sample.Bytes, H6a::PayloadBytes);
            EXPECT_EQ(Sample.LogicalChunks, H6a::PayloadBytes / H6a::LogicalBlockBytes);
            EXPECT_TRUE(Sample.HasTls);
            EXPECT_TRUE(Sample.ClientInProcess);
            EXPECT_TRUE(Sample.PreviewPresent);
            EXPECT_TRUE(Sample.Settled);
        }
        for (const auto& Block : State.Blocks)
        {
            EXPECT_TRUE(Block.Completed) << Block.BlockId;
            EXPECT_EQ(Block.ValidSamples, H6a::PositionsPerBlock);
        }
    }

    auto ExpectInjectedFailureRetires(CorrectnessFailurePoint Point) -> void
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

TEST(H6aProductionAdapterPerf, AttachedPreviewRetiresAfterTransfer)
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
TEST(H6aProductionAdapterPerf, AttachedPreviewRetiresAfterInjectedFailure)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::AfterPrepare);
}
TEST(H6aProductionAdapterPerf, AttachedPreviewRetiresAfterTransferFailure)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::AfterTransfer);
}

TEST(H6aProductionAdapterPerf, AttachedPreviewRetiresAfterPeerClose)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::PeerClosed);
}

TEST(H6aProductionAdapterPerf, PostRejectionRetainsOwnerAndFirstException)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::PostRejected);
}

TEST(H6aProductionAdapterPerf, RootCancellationJoinsBeforeRelease)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::RootCancellation);
}

TEST(H6aProductionAdapterPerf, PendingReservationNeverEntersOuterDrain)
{
    ExpectInjectedFailureRetires(CorrectnessFailurePoint::PendingReservation);
}

TEST(H6aProductionAdapterPerf, StoppedExecutorIsRetainedNotReleased)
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

TEST(H6aProductionAdapterPerf, DirectWitnessAllAdapters)
{
    ASSERT_TRUE(H6a::ClearDiagnosticEnvironment());
    const auto IdentityFailure = CheckIdentity();
    ASSERT_TRUE(IdentityFailure.empty()) << IdentityFailure;
    const auto ExeSha = Raw::FileSha256(Raw::ExecutablePath());
    auto Output = H6a::OutputDirectory();
    Output += ".witness-" + std::to_string(Raw::ProcessId());
    ASSERT_NO_THROW(Raw::EnsureFreshOutputDirectory(Output));
    auto Owner = H6a::RunOwner::Create();
    auto State = std::make_shared<SuiteState>();
    Owner->Results = State;
    Owner->Start(RunWitnesses({State, Owner, {}, Output}),
        [State](std::exception_ptr Error)
        {
            if (Error)
                State->Failure = H6a::ExceptionText(Error);
            State->Finished = true;
        });
    Owner->Run();
    ASSERT_TRUE(Owner->IsRetired());
    ASSERT_FALSE(Owner->Result.TimedOut);
    ASSERT_TRUE(State->Finished);
    ASSERT_TRUE(State->Failure.empty()) << State->Failure;
    EXPECT_TRUE(CheckIdentity().empty());
    EXPECT_EQ(ExeSha, Raw::FileSha256(Raw::ExecutablePath()));
    EXPECT_TRUE(H6a::ClearDiagnosticEnvironment());
    for (const auto& Witness : State->Witnesses)
    {
        EXPECT_TRUE(Witness.Diagnostic.Confirmed) << Witness.Arm << ": " << Witness.Diagnostic.Detail;
        EXPECT_TRUE(Witness.PreviewPresent);
        EXPECT_TRUE(Witness.HasTls);
    }
}

TEST(H6aProductionAdapterPerf, SameUpgradeNativeTlsRootThreeServerAdapters)
{
    ASSERT_TRUE(H6a::ClearDiagnosticEnvironment());
    std::filesystem::path Output;
    try
    {
        Output = H6a::OutputDirectory();
        Output += ".run-" + std::to_string(Raw::ProcessId()) + "-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        Raw::EnsureFreshOutputDirectory(Output);
    }
    catch (const std::exception& Error)
    {
        FAIL() << Error.what();
        return;
    }

    const auto Order = H6a::BuildOrder();
    H6a::SuiteIdentity Identity;
    Identity.OutputDirFresh = true;
    Identity.SourceSha = std::string{BuiltTestSha};
    Identity.SupportSha = std::string{BuiltSupportSha};
    Identity.RetirementSha = std::string{BuiltRetirementSha};
    Identity.TlsSupportSha = std::string{BuiltTlsSupportSha};
    Identity.FacadeSupportSha = std::string{BuiltFacadeSupportSha};
    Identity.RawSupportSha = std::string{BuiltRawSupportSha};
    Identity.TlsInputSha = std::string{BuiltTlsInputSha};
    Identity.TlsEngineSha = std::string{BuiltTlsEngineSha};
    Identity.TlsStreamSha = std::string{BuiltTlsStreamSha};
    Identity.RelaySessionSha = std::string{BuiltRelaySessionSha};
    Identity.NativeTlsSha = std::string{BuiltNativeTlsSha};
    Identity.CmakeSha = std::string{BuiltCmakeSha};
    Identity.ExeSha = Raw::FileSha256(Raw::ExecutablePath());
    Identity.Pid = Raw::ProcessId();
    Identity.Order = H6a::OrderText(Order);
    Identity.Blocks = H6a::Blocks;
    Identity.SamplesPerArm = H6a::SamplesPerArm;

    H6a::JsonlOutput Jsonl(Output);
    const auto IdentityFailure = CheckIdentity();
    Identity.IdentityPreflightOk = IdentityFailure.empty();
    if (!IdentityFailure.empty())
    {
        Jsonl.WriteSuite(Identity);
        Jsonl.WriteFailure(Identity, IdentityFailure);
        Jsonl.Flush();
        FAIL() << IdentityFailure;
        return;
    }
    auto Owner = H6a::RunOwner::Create();
    auto State = std::make_shared<SuiteState>();
    Owner->Results = State;
    Owner->Limit = SuiteDeadline;
    Owner->Start(RunSuite({State, Owner, Order, Output}),
        [State](std::exception_ptr Error)
        {
            if (Error && State->Failure.empty())
                State->Failure = H6a::ExceptionText(Error);
            State->Finished = true;
        });
    Owner->Run();
    State->TimedOut = Owner->Result.TimedOut;
    if (!Owner->IsRetired() && State->Failure.empty())
        State->Failure = "H6a retirement unproved; complete owner retained";
    if (State->TimedOut && State->Failure.empty())
        State->Failure = "H6a suite timed out";
    if (!State->Finished && State->Failure.empty())
        State->Failure = "H6a suite did not finish";
    if (State->Failure.empty() && (!State->Completed || !State->CorrectnessPassed))
        State->Failure = "H6a suite is incomplete";

    auto PostflightFailure = CheckIdentity();
    try
    {
        Identity.ExePostSha = Raw::FileSha256(Raw::ExecutablePath());
        if (Identity.ExePostSha != Identity.ExeSha)
            PostflightFailure = PostflightFailure.empty()
                ? "H6a executable identity drift"
                : PostflightFailure + "; H6a executable identity drift";
    }
    catch (const std::exception& Error)
    {
        PostflightFailure = PostflightFailure.empty()
            ? std::string{"H6a executable postflight hash failed: "} + Error.what()
            : PostflightFailure + "; H6a executable postflight hash failed";
    }
    Identity.IdentityPostflightOk = PostflightFailure.empty();
    Identity.Completed = State->Completed;
    Identity.Finished = State->Finished;
    Identity.TimedOut = State->TimedOut;
    Identity.CorrectnessPassed = State->CorrectnessPassed;
    if (!PostflightFailure.empty() && State->Failure.empty())
        State->Failure = PostflightFailure;

    Jsonl.WriteSuite(Identity);
    for (const auto& Witness : State->Witnesses)
        Jsonl.WriteWitness(Witness);
    for (const auto& Block : State->Blocks)
        Jsonl.WriteBlock(Block);
    for (const auto& Sample : State->Samples)
        Jsonl.WriteSample(Sample);
    if (!State->Failure.empty())
        Jsonl.WriteFailure(Identity, State->Failure);
    Jsonl.Flush();

    ValidateResults(Identity, *State);
}
