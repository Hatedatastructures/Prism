#include <TestSupport/Prism/Ingress/ProtocolIngress.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
/**
 * @file Configured.cpp
 * @brief Configured 模式真实协议 wire 回归
 */

#include <Prism/Application/Composition/Recognition/CandidateFactory.hpp>
#include <Prism/Application/Composition/Recognition/ProfileBuilder.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Protocols/Proxy/Vless/Vless.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>
#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>
#include <Prism/Runtime/Recognition/Profile/Types.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <TestSupport/Fixtures/Runtime/RecogWire.hpp>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/Ss2022Wire.hpp>
#include <vector>

#include "../../../../Runtime/Recognition/Mixed/ModeHelp.hpp"

namespace
{

    namespace Core = Prism::Recognition;
    namespace Composition = Prism::Composition::Recognition;

    /** @brief 记录探测长度并提供缺失或过期边界提示。 */
    struct BoundaryPrepare final
    {
        /** @brief 共享保存每次准备时观察到的字节数。 */
        std::shared_ptr<std::vector<std::size_t>> Sizes;
        /** @brief 数据不足时返回的边界提示。 */
        std::optional<std::size_t> Hint;

        /**
         * @brief 根据当前探测长度返回准备结果。
         * @param Context 本次准备上下文，调用期间借用。
         * @return 少于五字节时请求更多数据，否则返回 Accepted。
         */
        auto operator()(const Core::PrepareContext& Context) const
            -> Core::PrepareResult
        {
            Sizes->push_back(Context.Snapshot.Size());
            Core::PrepareResult Result;
            Result.Candidate = Context.Candidate;
            if (Context.Snapshot.Size() < 5U)
            {
                Result.NeedMore = true;
                Result.RequiredBytes = Hint;
            }
            else
            {
                Result.Status = Core::RecognitionStatus::Accepted;
            }
            return Result;
        }
    };

    /** @brief 保存配置识别所需的 profile、输入和回放接收位置。 */
    struct RecognitionRequest
    {
        Core::SharedProfile Profile;
        std::vector<std::byte> Wire;
        std::size_t Chunk{1};
        std::vector<std::byte>* Replayed{nullptr};
    };

    /** @brief 持有一次配置识别运行的请求和内存流。 */
    struct RecognitionRunRequest final
    {
        RecognitionRequest Request;
        std::shared_ptr<Prism::MemStream> Source;
        std::shared_ptr<Prism::MemStream> Inbound;
        Core::RecognizeResult& Result;
    };

    auto RunRecognitionPipeline(RecognitionRunRequest Request)
        -> Net::awaitable<void>
    {
        auto Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Core::Pipeline Pipeline(Request.Request.Profile, std::move(Bytes));
        Request.Result = co_await Pipeline.Recognize(Request.Inbound);
        if (!Request.Result.transport)
        {
            co_return;
        }
        std::array<std::byte, 4096> ReplayBuffer{};
        while (true)
        {
            const auto Read = co_await Request.Result.transport->ReadSome(std::span<std::byte>(ReplayBuffer));
            if (Read.Bytes > ReplayBuffer.size())
            {
                break;
            }
            if (Request.Request.Replayed && Read.Bytes != 0)
            {
                Request.Request.Replayed->insert(Request.Request.Replayed->end(), ReplayBuffer.begin(),
                    ReplayBuffer.begin() + static_cast<std::ptrdiff_t>(Read.Bytes));
            }
            if (Read.Failure.Failed() || Read.Bytes == 0)
            {
                break;
            }
        }
        Request.Result.transport.reset();
    }

    auto RunRecognitionOperation(Net::io_context& Io, RecognitionRunRequest Request)
        -> Net::awaitable<void>
    {
        Net::steady_timer PipelineDone(Io);
        PipelineDone.expires_after(std::chrono::seconds(10));
        std::exception_ptr PipelineFailure;
        bool PipelineExited{false};
        Net::co_spawn(Io, RunRecognitionPipeline(Request),
            [&PipelineDone, &PipelineFailure, &PipelineExited](std::exception_ptr Error)
            {
                PipelineFailure = std::move(Error);
                PipelineExited = true;
                try
                {
                    (void)PipelineDone.cancel();
                }
                catch (...)
                {
                }
            });
        bool WireWritten{true};
        for (std::size_t Offset = 0; Offset < Request.Request.Wire.size(); Offset += Request.Request.Chunk)
        {
            const auto Size = (std::min)(Request.Request.Chunk, Request.Request.Wire.size() - Offset);
            std::size_t ChunkOffset = 0;
            while (ChunkOffset < Size)
            {
                const auto Remaining = Size - ChunkOffset;
                const auto Written = co_await Request.Source->WriteSome(std::span<const std::byte>(
                    Request.Request.Wire.data() + Offset + ChunkOffset, Remaining));
                if (Written.Failure.Failed() || Written.Bytes == 0 || Written.Bytes > Remaining)
                {
                    WireWritten = false;
                    break;
                }
                ChunkOffset += Written.Bytes;
            }
            if (!WireWritten)
            {
                break;
            }
        }
        if (WireWritten)
        {
            WireWritten = (co_await Request.Source->WriteShutdown()).has_value();
        }
        if (!WireWritten)
        {
            (void)Request.Source->Close();
        }
        if (!PipelineExited)
        {
            boost::system::error_code WaitError;
            co_await PipelineDone.async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
        }
        if (!PipelineExited)
        {
            ADD_FAILURE() << "configured recognition did not finish before the fixture watchdog";
            (void)Request.Source->Close();
            (void)Request.Inbound->Close();
            Io.stop();
            co_return;
        }
        if (PipelineFailure)
        {
            std::rethrow_exception(PipelineFailure);
        }
        (void)Request.Source->Close();
    }

    auto RunNaturalCoro(Net::io_context& Io, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation), [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    auto RunRecognition(RecognitionRequest Request)
        -> Core::RecognizeResult
    {
        Net::io_context Io;
        auto [Writer, Reader] = Prism::MakeMemoryPair(Io.get_executor());
        auto Source = std::make_shared<Prism::MemStream>(std::move(Writer));
        auto Inbound = std::make_shared<Prism::MemStream>(std::move(Reader));
        Core::RecognizeResult Result;
        const auto Scenario = RecognitionRunRequest{std::move(Request), Source, Inbound, Result};
        RunNaturalCoro(Io, RunRecognitionOperation(Io, Scenario));
        return Result;
    }

    auto BuildConfigured(Composition::CandidateBinding Binding)
        -> Core::SharedProfile
    {
        Composition::ProfileBuilderOptions Options;
        Options.Mode = Core::RecognitionMode::Configured;
        auto Built = Composition::ProfileBuilder::Build(std::move(Binding), std::move(Options));
        EXPECT_TRUE(Built.has_value());
        if (!Built)
        {
            return Core::SharedProfile{};
        }
        return Built->Profile;
    }

    TEST(ConfiguredRecognition, AcceptsStandardProtocolWiresWithExactReplay)
    {
        const auto Uuid = Prism::Testing::RecognitionWire::MakeUuid(1);
        const auto Psk = Prism::Testing::RecognitionWire::MakePsk(0x41);
        const std::vector<std::byte> Http = Prism::Testing::RecognitionWire::MakeHttp("payload");
        const std::vector<std::byte> Vless = Prism::Testing::RecognitionWire::MakeVless(Uuid);
        const std::vector<std::byte> Trojan = Prism::Testing::RecognitionWire::MakeTrojan("trojan-secret");
        const std::vector<std::byte> Vmess = Prism::Testing::RecognitionWire::MakeVmess(Uuid);
        const std::vector<std::byte> Ss2022 = Prism::Testing::Ss2022Wire::Make(Psk);

        const auto Cases = std::vector<std::pair<Composition::CandidateBinding, std::vector<std::byte>>>{
            {Composition::CandidateFactory::MakeHttp(Prism::Composition::Recognition::CandidateOptions{1},
                 Prism::Testing::MakeHttp1Binding()),
                Http},
            {Prism::Testing::MakeVlessCandidate(Prism::Composition::Recognition::CandidateOptions{2},
                 Prism::Vless::ServerConfig{Uuid}),
                Vless},
            {Prism::Testing::MakeTrojanCandidate(Prism::Composition::Recognition::CandidateOptions{3},
                 Prism::Trojan::ServerConfig{"trojan-secret"}),
                Trojan},
            {Prism::Testing::MakeVmessCandidate(Prism::Composition::Recognition::CandidateOptions{4},
                 Prism::Vmess::ServerConfig{Uuid}),
                Vmess},
            {Composition::CandidateFactory::MakeSs2022(Composition::CandidateOptions{5},
                 Prism::Testing::MakeSs2022Binding(Prism::Shadowsocks2022::ServerConfig{Psk,
                     Prism::Shadowsocks2022::MaxTimestampSkewSeconds})),
                Ss2022},
        };

        std::size_t CaseIndex = 0;
        for (const auto& Entry : Cases)
        {
            auto Wire = Entry.second;
            auto Profile =
                BuildConfigured(Composition::CandidateBinding{Entry.first.Spec, Entry.first.Accept});
            ASSERT_NE(Profile, nullptr);
            std::vector<std::byte> Replayed;
            const auto Result = RunRecognition(RecognitionRequest{Profile, Wire, 1, &Replayed});
            EXPECT_TRUE(Result.success);
            EXPECT_EQ(Result.Status, Core::RecognitionStatus::Accepted);
            if (!Result.success)
            {
                ADD_FAILURE() << "case=" << CaseIndex << " candidate=" << Result.Candidate
                              << " probe=" << Result.ProbeBytes << " error=" << Result.Error.message();
            }
            EXPECT_EQ(Replayed, Wire);
            ++CaseIndex;
        }
    }

    auto RetireBoundaryReplay(Prism::SharedIoTransport Replay)
        -> Net::awaitable<void>
    {
        const auto Closed = Replay->Close();
        EXPECT_TRUE(Closed);
        if (!Closed)
            co_return;
        EXPECT_TRUE(co_await Replay->AwaitCloseDispatch());
        EXPECT_TRUE(co_await Replay->Activity()->Drain());
    }

    TEST(ConfiguredRecognition, VmessPrepareBoundaryReadsExactlyAndReplaysPreread)
    {
        const auto Uuid = Prism::Testing::RecognitionWire::MakeUuid(31);
        const auto Wire = Prism::Testing::RecognitionWire::MakeVmess(Uuid);
        ASSERT_GT(Wire.size(), 60U);

        Prism::Vmess::Parser Parser(Uuid);
        EXPECT_FALSE(Parser.Required());
        std::error_code Error;
        (void)Parser.Put(Net::const_buffer(Wire.data(), 59U), Error);
        EXPECT_EQ(Error, Prism::make_error_code(Prism::Error::NeedMore));
        ASSERT_TRUE(Parser.Required());
        EXPECT_EQ(*Parser.Required(), 60U);
        (void)Parser.Put(Net::const_buffer(Wire.data() + 59U, 1U), Error);
        EXPECT_EQ(Error, Prism::make_error_code(Prism::Error::NeedMore));
        ASSERT_TRUE(Parser.Required());
        EXPECT_EQ(*Parser.Required(), Wire.size());
        (void)Parser.Put(Net::const_buffer(Wire.data() + 60U, Wire.size() - 60U), Error);
        EXPECT_FALSE(Error);
        EXPECT_TRUE(Parser.IsDone());
        EXPECT_FALSE(Parser.Required());
        Parser.Reset();
        EXPECT_FALSE(Parser.Required());

        auto Binding = Prism::Testing::MakeVmessCandidate(Composition::CandidateOptions{31},
            Prism::Vmess::ServerConfig{Uuid});
        ASSERT_TRUE(Binding.Spec.Inspect);
        ASSERT_TRUE(Binding.Spec.SyncPrepare);
        auto Prefix59 = std::make_shared<const std::vector<std::byte>>(Wire.begin(), Wire.begin() + 59);
        auto Prefix60 = std::make_shared<const std::vector<std::byte>>(Wire.begin(), Wire.begin() + 60);
        EXPECT_EQ(Binding.Spec.Inspect(Core::ProbeSnapshot{Prefix59}), Core::MatchState::NeedMore);
        EXPECT_EQ(Binding.Spec.Inspect(Core::ProbeSnapshot{Prefix60}), Core::MatchState::Structural);
        Core::PrepareContext Context;
        Context.Candidate = Binding.Spec.Id;
        Context.Snapshot = Core::ProbeSnapshot{Prefix60};
        const auto Partial = Binding.Spec.SyncPrepare(Context);
        ASSERT_TRUE(Partial.NeedMore);
        ASSERT_TRUE(Partial.RequiredBytes);
        EXPECT_EQ(*Partial.RequiredBytes, Wire.size());

        auto PrepareSizes = std::make_shared<std::vector<std::size_t>>();
        const auto Prepare = Binding.Spec.SyncPrepare;
        Binding.Spec.SyncPrepare = [Prepare, PrepareSizes](const Core::PrepareContext& Input)
        {
            PrepareSizes->push_back(Input.Snapshot.Size());
            return Prepare(Input);
        };
        const auto Profile = BuildConfigured(std::move(Binding));
        ASSERT_NE(Profile, nullptr);

        const auto Tail = Bytes({0xF1, 0xF2, 0xF3});
        auto Input = Wire;
        Input.insert(Input.end(), Tail.begin(), Tail.end());
        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Input);
        Core::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, MakeConfiguredProbeBytePool());
        Core::ConfigMode Mode(Profile);
        Core::RecognizeResult Result;
        RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

        ASSERT_TRUE(Result.success);
        EXPECT_EQ(Result.Status, Core::RecognitionStatus::Accepted);
        const auto Prepared =
            std::dynamic_pointer_cast<const Prism::Vmess::PreparedRequest>(Result.PreparedState);
        ASSERT_NE(Prepared, nullptr);
        EXPECT_EQ(Prepared->Request.uuid, Uuid);
        EXPECT_EQ(Prepared->Consumed, Wire.size());
        EXPECT_TRUE(Prepared->TryConsume());
        EXPECT_FALSE(Prepared->TryConsume());
        EXPECT_EQ(Result.CryptoTrials, 1U);
        EXPECT_EQ(Result.preread, Wire);
        EXPECT_EQ(*PrepareSizes, (std::vector<std::size_t>{60U, Wire.size()}));
        EXPECT_EQ(Transport->ReadRequests(), (std::vector<std::size_t>{60U, Wire.size() - 60U}));
        ASSERT_NE(Result.transport, nullptr);

        std::vector<std::byte> Replayed(Input.size());
        Prism::IoResult Read;
        Io.restart();
        RunCoro(Io, [&]() -> Net::awaitable<void> { Read = co_await Result.transport->ReadExact(Replayed); });
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Read.Bytes, Input.size());
        EXPECT_EQ(Replayed, Input);

        Io.restart();
        RunNaturalCoro(Io, RetireBoundaryReplay(Result.transport));
        EXPECT_EQ(Transport->Closes(), 1U);
    }

    TEST(ConfiguredRecognition, VmessPrepareBoundaryIsClampedToProbeBudget)
    {
        const auto Uuid = Prism::Testing::RecognitionWire::MakeUuid(32);
        const auto Wire = Prism::Testing::RecognitionWire::MakeVmess(Uuid);
        constexpr std::size_t Budget = 64U;
        ASSERT_GT(Wire.size(), Budget);
        auto Binding = Prism::Testing::MakeVmessCandidate(Composition::CandidateOptions{32},
            Prism::Vmess::ServerConfig{Uuid});
        Composition::ProfileBuilderOptions Options;
        Options.Mode = Core::RecognitionMode::Configured;
        Options.Budget.MaxProbeBytes = Budget;
        auto Built = Composition::ProfileBuilder::Build(std::move(Binding), std::move(Options));
        ASSERT_TRUE(Built);

        Net::io_context Io;
        auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
        Transport->Push(Wire);
        Core::ProbeBuf Buffer(Budget, MakeConfiguredProbeBytePool());
        Core::ConfigMode Mode(Built->Profile);
        Core::RecognizeResult Result;
        RunCoro(Io, [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });

        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, Core::RecognitionStatus::BudgetExceeded);
        EXPECT_EQ(Result.preread, (std::vector<std::byte>(Wire.begin(), Wire.begin() + Budget)));
        EXPECT_EQ(Transport->ReadRequests(), (std::vector<std::size_t>{60U, Budget - 60U}));
        ASSERT_NE(Result.transport, nullptr);

        std::vector<std::byte> Replayed(Wire.size());
        Prism::IoResult Read;
        Io.restart();
        RunCoro(Io, [&]() -> Net::awaitable<void> { Read = co_await Result.transport->ReadExact(Replayed); });
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Read.Bytes, Wire.size());
        EXPECT_EQ(Replayed, Wire);

        Io.restart();
        RunNaturalCoro(Io, RetireBoundaryReplay(Result.transport));
        EXPECT_EQ(Transport->Closes(), 1U);
    }

    TEST(ConfiguredRecognition, MissingOrStalePrepareBoundaryKeepsOriginalProgress)
    {
        const std::array<std::optional<std::size_t>, 2> Hints{std::nullopt, 3U};
        for (const auto Hint : Hints)
        {
            const char* HintText = "missing";
            if (Hint)
            {
                HintText = "stale";
            }
            SCOPED_TRACE(HintText);
            auto Sizes = std::make_shared<std::vector<std::size_t>>();
            auto CallsState = std::make_shared<Calls>();
            Core::ProfileSpec Spec;
            Spec.Mode = Core::RecognitionMode::Configured;
            Spec.ConfiguredCandidate = 7;
            Spec.Budget.MaxProbeBytes = 32;
            Core::CandidateSpec Candidate;
            Candidate.Id = 7;
            Candidate.Name = "prepare-boundary-fallback";
            Candidate.Protocol = Prism::Contract::ProtocolType::Vmess;
            Candidate.Kind = Core::CandidateKind::Opaque;
            Candidate.RequiresAuthentication = true;
            Candidate.FirstBytes = {0xA1};
            Candidate.MinimumBytes = 3;
            Candidate.Inspect = [](const Core::ProbeSnapshot&) { return Core::MatchState::Structural; };
            Candidate.SyncPrepare = BoundaryPrepare{Sizes, Hint};
            Candidate.Prepare = [](Core::PrepareContext Context) -> Net::awaitable<Core::PrepareResult>
            { co_return AcceptedPrepare(Context.Candidate); };
            Candidate.Commit = ConfiguredCommitOperation{CallsState, AcceptedCommit(7)};
            Spec.Candidates.push_back(std::move(Candidate));
            const auto Profile = Core::Profile::Compile(std::move(Spec));
            ASSERT_TRUE(Profile);

            Net::io_context Io;
            auto Transport = std::make_shared<ScriptedTransport>(Io.get_executor());
            Transport->Push(Bytes({0xA1, 0x02, 0x03, 0x04, 0x05, 0x06}));
            Core::ProbeBuf Buffer(32, MakeConfiguredProbeBytePool());
            Core::ConfigMode Mode(*Profile);
            Core::RecognizeResult Result;
            RunCoro(Io,
                [&]() -> Net::awaitable<void> { Result = co_await Mode.Recognize(Transport, Buffer); });
            EXPECT_TRUE(Result.success);
            EXPECT_EQ(Result.CryptoTrials, 1U);
            EXPECT_EQ(*Sizes, (std::vector<std::size_t>{3U, 4U, 5U}));
            EXPECT_EQ(Transport->ReadRequests(), (std::vector<std::size_t>{3U, 1U, 1U}));
            EXPECT_EQ(Result.preread, Bytes({0xA1, 0x02, 0x03, 0x04, 0x05}));
            ASSERT_NE(Result.transport, nullptr);
            Io.restart();
            RunNaturalCoro(Io, RetireBoundaryReplay(Result.transport));
            EXPECT_EQ(Transport->Closes(), 1U);
        }
    }

    TEST(ConfiguredRecognition, RejectsWrongCredentialsAfterCompleteStructuralWire)
    {
        const auto GoodUuid = Prism::Testing::RecognitionWire::MakeUuid(1);
        const auto WrongUuid = Prism::Testing::RecognitionWire::MakeUuid(9);
        const auto Wire = Prism::Testing::RecognitionWire::MakeVless(WrongUuid);
        auto Profile = BuildConfigured(Prism::Testing::MakeVlessCandidate(
            Prism::Composition::Recognition::CandidateOptions{7}, Prism::Vless::ServerConfig{GoodUuid}));
        ASSERT_NE(Profile, nullptr);
        const auto Result = RunRecognition(RecognitionRequest{Profile, Wire, Wire.size(), nullptr});
        EXPECT_FALSE(Result.success);
        EXPECT_EQ(Result.Status, Core::RecognitionStatus::NoMatch);
        EXPECT_EQ(Result.Candidate, 7);
    }

    TEST(ConfiguredRecognition, RejectsTruncatedStandardWire)
    {
        const auto Uuid = Prism::Testing::RecognitionWire::MakeUuid(1);
        auto Wire = Prism::Testing::RecognitionWire::MakeVless(Uuid);
        Wire.resize(21);
        auto Profile = BuildConfigured(Prism::Testing::MakeVlessCandidate(
            Prism::Composition::Recognition::CandidateOptions{8}, Prism::Vless::ServerConfig{Uuid}));
        ASSERT_NE(Profile, nullptr);
        const auto Result = RunRecognition(RecognitionRequest{Profile, std::move(Wire), 1, nullptr});
        EXPECT_FALSE(Result.success);
        EXPECT_TRUE(Result.Status == Core::RecognitionStatus::EndOfStream ||
            Result.Status == Core::RecognitionStatus::NoMatch);
    }

} // namespace
