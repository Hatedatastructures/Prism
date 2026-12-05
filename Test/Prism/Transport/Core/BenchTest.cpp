/**
 * @file BenchTest.cpp
 * @brief 验证 Prism typed benchmark 的实际字节、失败与 I/O 启动边界。
 * @details 核对部分进度和同次失败。
 */

#include <gtest/gtest.h>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/Bench.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace
{
    namespace Net = boost::asio;

    /**
     * @brief 保存读写两方向的预设完成结果。
     * @details 任一序列耗尽后返回 IoError。
     */
    struct BenchmarkIoScript final
    {
        std::vector<Prism::IoResult> Writes;
        std::vector<Prism::IoResult> Reads;
        std::byte ReadFill{0x5a};
        /** @brief 为 true 时，首次读取之后不再填充读取缓冲。 */
        bool LeaveReadAfterFirst{false};
    };

    /**
     * @brief 经过 IoCarrier 预约和 completion 路径的脚本化叶子载体。
     * @details 记录读写次数和写入窗口。
     */
    class ScriptedTransmission final : public Prism::IoCarrier
    {
    public:
        ScriptedTransmission(Net::any_io_executor Executor, BenchmarkIoScript Script)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor)),
              WriteScript_(std::move(Script.Writes)), ReadScript_(std::move(Script.Reads)),
              ReadFill_(Script.ReadFill), LeaveReadAfterFirst_(Script.LeaveReadAfterFirst)
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        [[nodiscard]] auto WriteCalls() const noexcept
            -> std::size_t
        {
            return WriteRequests_.size();
        }

        [[nodiscard]] auto ReadCalls() const noexcept
            -> std::size_t
        {
            return ReadCalls_;
        }

        /**
         * @brief 借用每次写入请求的长度记录。
         * @return 内部记录的只读引用；后续写入会更新内容，载体销毁后失效。
         */
        [[nodiscard]] auto WriteWindows() const noexcept
            -> const std::vector<std::size_t>&
        {
            return WriteRequests_;
        }

    private:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadCalls_;
            const auto Result = Next(ReadScript_, ReadIndex_);
            const auto Count = (std::min)(Buffer.size(), Result.Bytes);
            if (!LeaveReadAfterFirst_ || ReadCalls_ == 1U)
            {
                std::fill_n(Buffer.begin(), Count, ReadFill_);
            }
            std::move(Handler)(Result);
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            WriteRequests_.push_back(Buffer.size());
            const auto Result = Next(WriteScript_, WriteIndex_);
            std::move(Handler)(Result);
        }

        [[nodiscard]] static auto Next(const std::vector<Prism::IoResult>& Script, std::size_t& Index)
            -> Prism::IoResult
        {
            if (Index >= Script.size())
            {
                return {0, {Prism::Fault::Code::IoError}};
            }
            return Script[Index++];
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            std::move(Handler)(Prism::IoResult{});
        }

        Net::any_io_executor Executor_;
        std::vector<Prism::IoResult> WriteScript_;
        std::vector<Prism::IoResult> ReadScript_;
        std::vector<std::size_t> WriteRequests_;
        std::byte ReadFill_;
        bool LeaveReadAfterFirst_;
        std::size_t WriteIndex_{0};
        std::size_t ReadIndex_{0};
        std::size_t ReadCalls_{0};
    };

    /** @brief 保存基准结果及关闭、排空观察值。 */
    struct BenchmarkRun final
    {
        Prism::PrismBenchResult Result;
        bool CloseAccepted{false};
        bool Drained{false};
    };

    /**
     * @brief 执行基准并请求关闭；受理后等待活动排空。
     * @param Script 测试载体的共享指针，借用至协程结束。
     * @param Options 当前用例的总量和块大小。
     * @return 等待基准及适用的排空结束，返回结果和关闭、排空各自的状态。
     */
    auto RunBenchmarkAndClose(const std::shared_ptr<ScriptedTransmission>& Script,
                              Prism::BenchOptions Options)
        -> Net::awaitable<BenchmarkRun>
    {
        BenchmarkRun Run;
        Run.Result = co_await Prism::BenchPrismThroughput(*Script, *Script, Options);
        const auto CloseResult = Script->Close();
        Run.CloseAccepted = CloseResult.has_value();
        if (!CloseResult)
        {
            co_return Run;
        }
        const auto DrainResult = co_await Script->Activity()->Drain();
        Run.Drained = DrainResult.has_value();
        co_return Run;
    }

    /**
     * @brief 驱动工厂创建的协程并在事件循环退出后传播异常。
     * @tparam OperationFactory 创建异步操作的可调用类型。
     * @param IoContext 驱动协程的事件循环。
     * @param OperationFactoryValue 立即调用以创建协程的工厂。
     */
    template <typename OperationFactory>
    auto RunCoroutine(Net::io_context& IoContext, OperationFactory&& OperationFactoryValue)
        -> void
    {
        std::exception_ptr Exception;
        IoContext.restart();
        Net::co_spawn(IoContext, std::forward<OperationFactory>(OperationFactoryValue)(),
                      [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    auto ExpectClosed(const BenchmarkRun& Run)
        -> void
    {
        EXPECT_TRUE(Run.CloseAccepted);
        EXPECT_TRUE(Run.Drained);
    }

    TEST(BenchmarkResult, RejectsCorruptedRoundTrip)
    {
        Net::io_context IoContext;
        BenchmarkIoScript ScriptValue;
        ScriptValue.Writes = {{4, {}}};
        ScriptValue.Reads = {{4, {}}};
        ScriptValue.ReadFill = std::byte{0xA5};
        auto Script =
            std::make_shared<ScriptedTransmission>(IoContext.get_executor(), std::move(ScriptValue));
        Prism::BenchOptions Options;
        Options.Total = 4;
        Options.Block = 4;
        BenchmarkRun Run;
        RunCoroutine(IoContext,
                     [&]() -> Net::awaitable<void> { Run = co_await RunBenchmarkAndClose(Script, Options); });

        ExpectClosed(Run);
        EXPECT_EQ(Run.Result.BytesWritten, 4U);
        EXPECT_EQ(Run.Result.BytesRead, 4U);
        EXPECT_EQ(Run.Result.Report.Bytes, 0U);
        EXPECT_EQ(Run.Result.Report.Samples, 0U);
        EXPECT_EQ(Run.Result.Failure.Code, Prism::Fault::Code::ProtocolError);
    }

    TEST(BenchmarkResult, ReportsVerifiedBytesAndMibPerSecond)
    {
        Net::io_context IoContext;
        BenchmarkIoScript ScriptValue;
        ScriptValue.Writes = {{4, {}}};
        ScriptValue.Reads = {{4, {}}};
        auto Script =
            std::make_shared<ScriptedTransmission>(IoContext.get_executor(), std::move(ScriptValue));
        Prism::BenchOptions Options;
        Options.Total = 4;
        Options.Block = 4;
        BenchmarkRun Run;
        RunCoroutine(IoContext,
                     [&]() -> Net::awaitable<void> { Run = co_await RunBenchmarkAndClose(Script, Options); });

        ExpectClosed(Run);
        ASSERT_TRUE(Run.Result.Failure.Succeeded());
        EXPECT_EQ(Run.Result.BytesWritten, 4U);
        EXPECT_EQ(Run.Result.BytesRead, 4U);
        EXPECT_EQ(Run.Result.Report.Bytes, 4U);
        EXPECT_EQ(Run.Result.Report.Samples, 1U);
        ASSERT_GT(Run.Result.Report.Elapsed.count(), 0.0);
        EXPECT_NEAR(Run.Result.Report.MiBPerSecond * Run.Result.Report.Elapsed.count(),
                    4.0 / (1024.0 * 1024.0), 1e-12);
        EXPECT_NEAR(Run.Result.Report.MegabitsPerSecond() * Run.Result.Report.Elapsed.count(),
                    32.0 / 1'000'000.0, 1e-12);
    }

    TEST(BenchmarkResult, RejectsUntouchedBufferAfterSuccessfulBlock)
    {
        Net::io_context IoContext;
        BenchmarkIoScript ScriptValue;
        ScriptValue.Writes = {{4, {}}, {4, {}}};
        ScriptValue.Reads = {{4, {}}, {4, {}}};
        ScriptValue.LeaveReadAfterFirst = true;
        auto Script =
            std::make_shared<ScriptedTransmission>(IoContext.get_executor(), std::move(ScriptValue));
        Prism::BenchOptions Options;
        Options.Total = 8;
        Options.Block = 4;
        BenchmarkRun Run;
        RunCoroutine(IoContext,
                     [&]() -> Net::awaitable<void> { Run = co_await RunBenchmarkAndClose(Script, Options); });

        ExpectClosed(Run);
        EXPECT_EQ(Run.Result.BytesWritten, 8U);
        EXPECT_EQ(Run.Result.BytesRead, 8U);
        EXPECT_EQ(Run.Result.Report.Bytes, 4U);
        EXPECT_EQ(Run.Result.Report.Samples, 1U);
        EXPECT_EQ(Run.Result.Failure.Code, Prism::Fault::Code::ProtocolError);
    }

    TEST(BenchmarkResult, PreservesPartialBytesAndNativeFailure)
    {
        Net::io_context IoContext;
        const auto Native = std::make_error_code(std::errc::connection_aborted);
        BenchmarkIoScript ScriptValue;
        ScriptValue.Writes.push_back({2, {Prism::Fault::Code::ConnectionAborted, Native}});
        auto Script =
            std::make_shared<ScriptedTransmission>(IoContext.get_executor(), std::move(ScriptValue));
        Prism::BenchOptions Options;
        Options.Total = 4;
        Options.Block = 4;
        BenchmarkRun Run;
        RunCoroutine(IoContext,
                     [&]() -> Net::awaitable<void> { Run = co_await RunBenchmarkAndClose(Script, Options); });

        ExpectClosed(Run);
        EXPECT_EQ(Script->WriteCalls(), 1U);
        EXPECT_EQ(Script->ReadCalls(), 0U);
        EXPECT_EQ(Script->WriteWindows(), (std::vector<std::size_t>{4U}));
        EXPECT_EQ(Run.Result.BytesWritten, 2U);
        EXPECT_EQ(Run.Result.BytesRead, 0U);
        EXPECT_EQ(Run.Result.Report.Bytes, 0U);
        EXPECT_EQ(Run.Result.Report.Samples, 0U);
        EXPECT_EQ(Run.Result.Failure.Code, Prism::Fault::Code::ConnectionAborted);
        EXPECT_EQ(Run.Result.Failure.Native.category(), Native.category());
        EXPECT_EQ(Run.Result.Failure.Native.value(), Native.value());
    }

    TEST(BenchmarkResult, WriteFailureDoesNotStartRead)
    {
        Net::io_context IoContext;
        const auto Native = std::make_error_code(std::errc::connection_refused);
        BenchmarkIoScript ScriptValue;
        ScriptValue.Writes = {{2, {}}, {0, {Prism::Fault::Code::ConnectionRefused, Native}}};
        auto Script =
            std::make_shared<ScriptedTransmission>(IoContext.get_executor(), std::move(ScriptValue));
        Prism::BenchOptions Options;
        Options.Total = 4;
        Options.Block = 4;
        BenchmarkRun Run;
        RunCoroutine(IoContext,
                     [&]() -> Net::awaitable<void> { Run = co_await RunBenchmarkAndClose(Script, Options); });

        ExpectClosed(Run);
        EXPECT_EQ(Script->WriteCalls(), 2U);
        EXPECT_EQ(Script->ReadCalls(), 0U);
        EXPECT_EQ(Script->WriteWindows(), (std::vector<std::size_t>{4U, 2U}));
        EXPECT_EQ(Run.Result.BytesWritten, 2U);
        EXPECT_EQ(Run.Result.BytesRead, 0U);
        EXPECT_EQ(Run.Result.Report.Bytes, 0U);
        EXPECT_EQ(Run.Result.Failure.Code, Prism::Fault::Code::ConnectionRefused);
        EXPECT_EQ(Run.Result.Failure.Native.category(), Native.category());
        EXPECT_EQ(Run.Result.Failure.Native.value(), Native.value());
    }

    TEST(BenchmarkResult, ReadFailureKeepsDirectionalPartialProgress)
    {
        Net::io_context IoContext;
        const auto Native = std::make_error_code(std::errc::connection_reset);
        BenchmarkIoScript ScriptValue;
        ScriptValue.Writes = {{4, {}}, {4, {}}};
        ScriptValue.Reads = {{4, {}}, {2, {Prism::Fault::Code::ConnectionReset, Native}}};
        auto Script =
            std::make_shared<ScriptedTransmission>(IoContext.get_executor(), std::move(ScriptValue));
        Prism::BenchOptions Options;
        Options.Total = 8;
        Options.Block = 4;
        BenchmarkRun Run;
        RunCoroutine(IoContext,
                     [&]() -> Net::awaitable<void> { Run = co_await RunBenchmarkAndClose(Script, Options); });

        ExpectClosed(Run);
        EXPECT_EQ(Script->WriteCalls(), 2U);
        EXPECT_EQ(Script->ReadCalls(), 2U);
        EXPECT_EQ(Run.Result.BytesWritten, 8U);
        EXPECT_EQ(Run.Result.BytesRead, 6U);
        EXPECT_EQ(Run.Result.Report.Bytes, 4U);
        EXPECT_EQ(Run.Result.Report.Samples, 1U);
        EXPECT_EQ(Run.Result.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Run.Result.Failure.Native.category(), Native.category());
        EXPECT_EQ(Run.Result.Failure.Native.value(), Native.value());
    }

    TEST(BenchmarkResult, ZeroWriteProgressReturnsIoErrorOnce)
    {
        Net::io_context IoContext;
        BenchmarkIoScript ScriptValue;
        ScriptValue.Writes = {{0, {}}};
        auto Script =
            std::make_shared<ScriptedTransmission>(IoContext.get_executor(), std::move(ScriptValue));
        Prism::BenchOptions Options;
        Options.Total = 1;
        Options.Block = 1;
        BenchmarkRun Run;
        RunCoroutine(IoContext,
                     [&]() -> Net::awaitable<void> { Run = co_await RunBenchmarkAndClose(Script, Options); });

        ExpectClosed(Run);
        EXPECT_EQ(Script->WriteCalls(), 1U);
        EXPECT_EQ(Script->ReadCalls(), 0U);
        EXPECT_EQ(Run.Result.Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_FALSE(Run.Result.Failure.Native);
        EXPECT_EQ(Run.Result.BytesWritten, 0U);
        EXPECT_EQ(Run.Result.Report.Bytes, 0U);
    }

    TEST(BenchmarkResult, ZeroBlockRejectsWithoutStartingIo)
    {
        Net::io_context IoContext;
        auto Script = std::make_shared<ScriptedTransmission>(IoContext.get_executor(), BenchmarkIoScript{});
        Prism::BenchOptions Options;
        Options.Total = 1;
        Options.Block = 0;
        BenchmarkRun Run;
        RunCoroutine(IoContext,
                     [&]() -> Net::awaitable<void> { Run = co_await RunBenchmarkAndClose(Script, Options); });

        ExpectClosed(Run);
        EXPECT_EQ(Script->WriteCalls(), 0U);
        EXPECT_EQ(Script->ReadCalls(), 0U);
        EXPECT_EQ(Run.Result.Failure.Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_EQ(Run.Result.BytesWritten, 0U);
        EXPECT_EQ(Run.Result.BytesRead, 0U);
        EXPECT_EQ(Run.Result.Report.Bytes, 0U);
    }

} // namespace
