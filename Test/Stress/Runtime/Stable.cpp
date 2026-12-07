#include <TestSupport/Prism/Ingress/ProtocolIngress.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
/**
 * @file Stable.cpp
 * @brief 检查并发、分片和异常输入下的多模式识别。
 * @details 用同一事件循环驱动内存传输。
 * @note 同时覆盖半关闭、EOF 和超时。
 */

#include <Prism/Application/Composition/Recognition/CandidateFactory.hpp>
#include <Prism/Application/Composition/Recognition/ProfileBuilder.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>
#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>
#include <Prism/Runtime/Recognition/Trial/Types.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <TestSupport/Fixtures/Runtime/RecogWire.hpp>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;
    namespace Composition = Prism::Composition::Recognition;

    /**
     * @brief 创建本压力场景使用的八块字节池。
     * @return 新建字节池的共享句柄。
     */
    auto MakeBytes()
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        return std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
    }

    /**
     * @brief 为指定模式组装 HTTP 候选及适用的 VMess 候选。
     * @param Mode 要写入构造选项的识别模式。
     * @return 构造成功时返回配置句柄，失败时返回空句柄。
     */
    auto BuildProfile(Core::RecognitionMode Mode)
        -> Core::SharedProfile
    {
        const auto Uuid = Prism::Testing::RecognitionWire::MakeUuid(17);
        std::vector<Composition::CandidateBinding> Bindings;
        Bindings.push_back(Composition::CandidateFactory::MakeHttp(
            Prism::Composition::Recognition::CandidateOptions{1}, Prism::Testing::MakeHttp1Binding()));
        if (Mode == Core::RecognitionMode::MixedTrial)
        {
            Bindings.push_back(Prism::Testing::MakeVmessCandidate(
                Prism::Composition::Recognition::CandidateOptions{2}, Prism::Vmess::ServerConfig{Uuid}));
        }
        Composition::ProfileBuilderOptions Options;
        Options.Mode = Mode;
        auto Built = Composition::ProfileBuilder::Build(std::move(Bindings), std::move(Options));
        if (Built)
        {
            return Built->Profile;
        }
        return Core::SharedProfile{};
    }

    /**
     * @brief 若识别结果持有传输，则请求关闭并清除句柄。
     * @param[in,out] Result 同步借用、可能移除传输句柄的识别结果。
     */
    auto CloseResultTransport(Core::RecognizeResult& Result)
        -> void
    {
        if (Result.transport)
        {
            (void)Result.transport->Close();
            Result.transport.reset();
        }
    }

    /** @brief 保存一次识别压力场景的双端流、输入和结果。 */
    struct RunOnceState final
    {
        /** @brief 写入测试输入的内存流端。 */
        std::shared_ptr<Prism::MemStream> Writer;
        /** @brief 供识别管线读取的内存流端。 */
        std::shared_ptr<Prism::MemStream> Reader;
        /** @brief 本次识别使用的共享配置。 */
        Core::SharedProfile Profile;
        /** @brief 要写入内存流的输入字节。 */
        std::vector<std::byte> Wire;
        /** @brief 为真时按单字节请求写入。 */
        bool Fragment{false};
        /** @brief 识别管线写入的结果。 */
        Core::RecognizeResult Result;
    };

    /**
     * @brief 写入输入并对写端请求半关闭。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @return 完成写入和半关闭后完成；写入或半关闭失败时抛出异常。
     */
    auto WriteRecognitionWire(const std::shared_ptr<RunOnceState>& State)
        -> Net::awaitable<void>
    {
        std::size_t Offset = 0;
        while (Offset < State->Wire.size())
        {
            std::size_t Bytes = 1U;
            if (!State->Fragment)
            {
                Bytes = State->Wire.size() - Offset;
            }
            const auto Written = co_await State->Writer->WriteSome(
                std::span<const std::byte>(State->Wire).subspan(Offset, Bytes));
            if (Written.Failure.Failed() || Written.Bytes == 0 || Written.Bytes > Bytes)
                throw std::runtime_error("recognition fixture write failed");
            Offset += Written.Bytes;
        }
        if (!(co_await State->Writer->WriteShutdown()))
            throw std::runtime_error("recognition fixture shutdown failed");
    }

    /**
     * @brief 执行识别，分片场景继续读取结果传输直至错误或无字节。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @return 识别及所需的后续读取完成时完成。
     */
    auto ReadRecognitionWire(const std::shared_ptr<RunOnceState>& State)
        -> Net::awaitable<void>
    {
        Core::Pipeline Pipeline(State->Profile, MakeBytes());
        State->Result = co_await Pipeline.Recognize(State->Reader);
        if (State->Fragment && State->Result.transport)
        {
            std::array<std::byte, 256> Buffer{};
            for (;;)
            {
                const auto Read = co_await State->Result.transport->ReadSome(Buffer);
                if (Read.Failure.Failed() || Read.Bytes == 0)
                    break;
            }
        }
    }

    /**
     * @brief 并行运行输入写入和识别，随后关闭结果传输与写端。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @return 两侧操作及后续关闭调用完成时完成；两侧异常可传播。
     */
    auto RunRecognitionOnce(const std::shared_ptr<RunOnceState>& State)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        co_await (WriteRecognitionWire(State) && ReadRecognitionWire(State));
        CloseResultTransport(State->Result);
        (void)State->Writer->Close();
    }

    /**
     * @brief 在独立事件循环中执行一次内存流识别。
     * @param Profile 按值接收的识别配置。
     * @param Wire 按值接收的输入字节。
     * @param Fragment 是否按单字节请求写入输入。
     * @return 识别结果；完成后其中的传输句柄已清除。
     */
    auto RunOnce(Core::SharedProfile Profile, std::vector<std::byte> Wire, bool Fragment)
        -> Core::RecognizeResult
    {
        Net::io_context Io;
        auto [WriterValue, ReaderValue] = Prism::MakeMemoryPair(Io.get_executor());
        auto State = std::make_shared<RunOnceState>();
        State->Writer = std::make_shared<Prism::MemStream>(std::move(WriterValue));
        State->Reader = std::make_shared<Prism::MemStream>(std::move(ReaderValue));
        State->Profile = std::move(Profile);
        State->Wire = std::move(Wire);
        State->Fragment = Fragment;
        Prism::Testing::RunCoro(Io, RunRecognitionOnce(State));
        return std::move(State->Result);
    }

    /**
     * @brief 保持空闲写端并以 100 毫秒截止时间运行识别。
     * @param Profile 按值接收的非空识别配置。
     * @return 识别结果；协程完成时已关闭并清除结果传输句柄。
     */
    auto RunTimeout(Core::SharedProfile Profile)
        -> Core::RecognizeResult
    {
        Net::io_context Io;
        auto [WriterValue, ReaderValue] = Prism::MakeMemoryPair(Io.get_executor());
        auto Writer = std::make_shared<Prism::MemStream>(std::move(WriterValue));
        auto Reader = std::make_shared<Prism::MemStream>(std::move(ReaderValue));
        auto Bytes = MakeBytes();
        Core::ProbeBuf Buffer(Profile->Budget().MaxProbeBytes, Bytes);
        Core::RecognitionControl Control;
        Control.Deadline = Core::RecognitionControl::Clock::now() + std::chrono::milliseconds(100);
        Core::RecognizeResult Result;
        auto Run = [Writer, Reader, Profile = std::move(Profile), Bytes, &Buffer,
                       Control = std::move(Control), &Result]() mutable -> Net::awaitable<void>
        {
            Core::Pipeline Pipeline(std::move(Profile), Bytes);
            Result = co_await Pipeline.Recognize(Reader, Buffer, std::move(Control));
            CloseResultTransport(Result);
            (void)Writer->Close();
        };
        Prism::Testing::RunCoro(Io, std::move(Run));
        return Result;
    }

    /** @brief 保存并发识别任务共享的输入、结果和计数。 */
    struct ConcurrentState
    {
        /** @brief 运行期间借用的事件循环；返回前置空。 */
        Net::io_context* Context{nullptr};
        /** @brief 各任务使用的共享识别配置。 */
        Core::SharedProfile Profile;
        /** @brief 各任务读取的输入字节副本。 */
        std::vector<std::byte> Wire;
        /** @brief 按任务索引保存的识别结果。 */
        std::vector<Core::RecognizeResult> Results;
        /** @brief 已执行完成回调的任务数。 */
        std::size_t Completed{0};
        /** @brief 完成回调收到异常的任务数。 */
        std::size_t Failures{0};
    };

    /** @brief 在识别任务结束时更新共享完成数和异常数。 */
    struct ConcurrentCompletion final
    {
        /** @brief 完成回调持有的并发场景状态。 */
        std::shared_ptr<ConcurrentState> State;

        /**
         * @brief 记录一个任务的完成和异常。
         * @param Error 协程完成回调提供的异常；为空表示没有异常。
         */
        auto operator()(std::exception_ptr Error) const
            -> void
        {
            if (Error)
                ++State->Failures;
            ++State->Completed;
        }
    };

    /**
     * @brief 创建内存流并执行一个识别任务。
     * @param State 借用的共享状态句柄，须保持至协程结束。
     * @param Index 写入结果数组的位置，须小于结果数组长度。
     * @return 输入写入失败或半关闭失败时提前完成；否则识别并关闭结果传输后完成。
     */
    auto RunConcurrentWorker(const std::shared_ptr<ConcurrentState>& State, std::size_t Index)
        -> Net::awaitable<void>
    {
        auto [WriterValue, ReaderValue] = Prism::MakeMemoryPair(State->Context->get_executor());
        auto Writer = std::make_shared<Prism::MemStream>(std::move(WriterValue));
        auto Reader = std::make_shared<Prism::MemStream>(std::move(ReaderValue));
        const auto WriteWindow = std::span<const std::byte>(State->Wire);
        const auto Written = co_await Writer->WriteSome(WriteWindow);
        if (Written.Failure.Failed() || Written.Bytes != State->Wire.size())
        {
            co_return;
        }
        if (!(co_await Writer->WriteShutdown()))
            co_return;
        Core::Pipeline Pipeline(State->Profile, MakeBytes());
        State->Results[Index] = co_await Pipeline.Recognize(Reader);
        CloseResultTransport(State->Results[Index]);
        (void)Writer->Close();
    }

    /**
     * @brief 在同一事件循环启动并驱动多个识别任务。
     * @param Profile 按值接收并共享给各任务的识别配置。
     * @param Wire 同步借用并复制给场景状态的输入字节。
     * @param Count 要启动的任务数。
     * @return 含各任务结果及完成、异常计数的共享状态；事件循环指针已置空。
     */
    auto RunConcurrent(Core::SharedProfile Profile, const std::vector<std::byte>& Wire, std::size_t Count)
        -> std::shared_ptr<ConcurrentState>
    {
        auto State = std::make_shared<ConcurrentState>();
        Net::io_context Io;
        State->Context = &Io;
        State->Profile = std::move(Profile);
        State->Wire = Wire;
        State->Results.resize(Count);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            Net::co_spawn(Io, RunConcurrentWorker(State, Index), ConcurrentCompletion{State});
        }
        Io.run();
        State->Context = nullptr;
        return State;
    }

    /**
     * @brief 检查状态是否不等于 Accepted。
     * @param Status 要检查的识别状态。
     * @return 不等于 Accepted 时为 true，否则为 false。
     */
    auto IsTerminal(Core::RecognitionStatus Status)
        -> bool
    {
        return Status != Core::RecognitionStatus::Accepted;
    }

    TEST(RecognitionStability, SequentialRecognitionsStayDeterministic)
    {
        const auto Wire = Prism::Testing::RecognitionWire::MakeHttp("stability");
        for (const auto Mode : {Core::RecognitionMode::Configured, Core::RecognitionMode::Deterministic,
                 Core::RecognitionMode::MixedTrial})
        {
            auto Profile = BuildProfile(Mode);
            ASSERT_NE(Profile, nullptr);
            for (std::size_t Index = 0; Index < 1000; ++Index)
            {
                const auto Result = RunOnce(Profile, Wire, false);
                ASSERT_TRUE(Result.success) << "iteration=" << Index;
                EXPECT_EQ(Result.Candidate, 1);
                EXPECT_EQ(Result.Status, Core::RecognitionStatus::Accepted);
            }
        }
    }

    TEST(RecognitionStability, ConcurrentRecognitionsDrainAllSessions)
    {
        const auto Wire = Prism::Testing::RecognitionWire::MakeHttp("concurrent");
        for (const auto Mode : {Core::RecognitionMode::Configured, Core::RecognitionMode::Deterministic,
                 Core::RecognitionMode::MixedTrial})
        {
            for (const auto Count : {std::size_t{16}, std::size_t{32}})
            {
                auto State = RunConcurrent(BuildProfile(Mode), Wire, Count);
                ASSERT_EQ(State->Failures, 0U);
                ASSERT_EQ(State->Completed, Count);
                for (const auto& Result : State->Results)
                {
                    EXPECT_TRUE(Result.success);
                    EXPECT_EQ(Result.Candidate, 1);
                    EXPECT_EQ(Result.Status, Core::RecognitionStatus::Accepted);
                }
            }
        }
    }

    TEST(RecognitionStability, ByteFragmentationAndHalfCloseRemainBounded)
    {
        auto Profile = BuildProfile(Core::RecognitionMode::MixedTrial);
        ASSERT_NE(Profile, nullptr);
        const auto Wire = Prism::Testing::RecognitionWire::MakeHttp("fragmented");
        const auto Fragmented = RunOnce(Profile, Wire, true);
        EXPECT_TRUE(Fragmented.success);
        EXPECT_EQ(Fragmented.Candidate, 1);

        auto Truncated = Wire;
        Truncated.resize(4);
        const auto Eof = RunOnce(Profile, std::move(Truncated), true);
        EXPECT_FALSE(Eof.success);
        EXPECT_TRUE(IsTerminal(Eof.Status));
        EXPECT_EQ(Eof.transport, nullptr);
    }

    TEST(RecognitionStability, TimeoutAndMutationAreTerminal)
    {
        auto Timeout = RunTimeout(BuildProfile(Core::RecognitionMode::Configured));
        EXPECT_FALSE(Timeout.success);
        EXPECT_EQ(Timeout.Status, Core::RecognitionStatus::TimedOut);
        EXPECT_EQ(Timeout.transport, nullptr);

        const auto Wire = Prism::Testing::RecognitionWire::MakeHttp("mutation");
        auto Profile = BuildProfile(Core::RecognitionMode::MixedTrial);
        ASSERT_NE(Profile, nullptr);
        for (std::size_t Index = 0; Index < 8 && Index < Wire.size(); ++Index)
        {
            auto Mutated = Wire;
            if (Index == 6)
            {
                // 将 CONNECT 的方法 token 索引 6 改为控制字符，避免生成语法合法的 CONNEC4。
                Mutated[Index] = std::byte{0x01};
            }
            else
            {
                Mutated[Index] = static_cast<std::byte>(
                    static_cast<unsigned char>(Mutated[Index]) ^ static_cast<unsigned char>(0x5AU + Index));
            }
            const auto Result = RunOnce(Profile, std::move(Mutated), false);
            EXPECT_FALSE(Result.success) << "mutation=" << Index;
            EXPECT_TRUE(IsTerminal(Result.Status));
        }

        auto Randomized = Wire;
        for (std::size_t Index = 0; Index < Randomized.size(); ++Index)
        {
            Randomized[Index] = static_cast<std::byte>((Index * 73U + 19U) & 0xFFU);
        }
        const auto RandomResult = RunOnce(Profile, std::move(Randomized), false);
        EXPECT_FALSE(RandomResult.success);
        EXPECT_TRUE(IsTerminal(RandomResult.Status));
    }

    TEST(RecognitionStability, OpaquePrefixFloodNeverCreatesWinner)
    {
        auto Profile = BuildProfile(Core::RecognitionMode::MixedTrial);
        ASSERT_NE(Profile, nullptr);
        for (std::size_t Seed = 0; Seed < 10000; ++Seed)
        {
            std::vector<std::byte> Prefix(60);
            auto Value = static_cast<std::uint32_t>(Seed + 1U);
            for (auto& Byte : Prefix)
            {
                Value = Value * 1664525U + 1013904223U;
                Byte = static_cast<std::byte>((Value >> 24) & 0xFFU);
            }
            Prefix.front() = std::byte{0xA5};
            const auto Result = RunOnce(Profile, std::move(Prefix), false);
            EXPECT_FALSE(Result.success) << "seed=" << Seed;
            EXPECT_TRUE(IsTerminal(Result.Status));
        }
    }

} // namespace
