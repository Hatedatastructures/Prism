/**
 * @file EndTest.cpp
 * @brief AnyTLS 完整帧与同次读取终态的交付顺序回归。
 */
#include <gtest/gtest.h>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Protocols/Anytls/Frame.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    using FrameReader = Prism::Anytls::FrameReader;

    /** @brief 按预设步骤交付数据和终态的测试载体。 */
    class ScriptedTransmission final : public Prism::IoCarrier
    {
    public:
        /** @brief 一次读取需要交付的数据和终态。 */
        struct ReadStep final
        {
            /** @brief 本次读取返回的字节。 */
            std::vector<std::byte> Bytes;
            /** @brief 本次读取同时返回的失败值。 */
            Fault::Failure Failure;
        };

        /**
         * @brief 创建脚本化测试载体。
         * @param Executor 投递完成结果的执行器。
         */
        explicit ScriptedTransmission(Net::any_io_executor Executor)
            : Prism::IoCarrier(std::move(Executor))
        {
        }

        /**
         * @brief 将读取步骤加入队列。
         * @param Step 按值移交的读取结果。
         */
        auto QueueRead(ReadStep Step)
            -> void
        {
            Steps_.push_back(std::move(Step));
        }

        /**
         * @brief 查询底层读取次数。
         * @return 已发起的读取次数。
         */
        [[nodiscard]] auto ReadsDone() const noexcept
            -> std::size_t
        {
            return ReadsDone_;
        }

    protected:
        /**
         * @brief 从脚本交付一次读取结果。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收字节数和预设终态的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadsDone_;
            if (Steps_.empty())
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler), {0, {Fault::Code::Eof}});
                return;
            }
            auto Step = std::move(Steps_.front());
            Steps_.erase(Steps_.begin());
            const auto Count = (std::min)(Buffer.size(), Step.Bytes.size());
            if (Count != 0U)
            {
                std::memcpy(Buffer.data(), Step.Bytes.data(), Count);
            }
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Count, std::move(Step.Failure)});
        }

        /**
         * @brief 模拟成功写入全部字节。
         * @param Buffer 输入缓冲。
         * @param Handler 接收字节数和成功状态的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 模拟写半关闭成功。
         * @param Handler 接收完成结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 模拟关闭请求。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 模拟取消请求。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 尚未交付的读取步骤。 */
        std::vector<ReadStep> Steps_;
        /** @brief 已发起的读取次数。 */
        std::size_t ReadsDone_{0};
    };

    /**
     * @brief 构造连接重置测试终态。
     * @return 包含领域码和原生原因的失败值。
     */
    [[nodiscard]] auto ResetFailure()
        -> Fault::Failure
    {
        return {Fault::Code::ConnectionReset,
                std::make_error_code(std::errc::connection_reset)};
    }

    /**
     * @brief 构造 EOF 测试终态。
     * @return EOF 失败值。
     */
    [[nodiscard]] auto EofFailure()
        -> Fault::Failure
    {
        return {Fault::Code::Eof};
    }

    /**
     * @brief 构造含固定载荷的测试帧。
     * @return 拥有载荷的 PUSH 帧。
     */
    [[nodiscard]] auto TestFrame()
        -> Prism::Anytls::Frame
    {
        return {Prism::Anytls::Command::Push, 19,
                {std::byte{0x31}, std::byte{0x32}, std::byte{0x33}}};
    }

    /**
     * @brief 将帧头和可选终态加入读取脚本。
     * @param Raw 接收脚本的测试载体。
     * @param Wire 完整测试帧，须包含七字节帧头。
     * @param Failure 与帧头一同交付的终态。
     */
    auto QueueHeader(const std::shared_ptr<ScriptedTransmission> &Raw,
                     const std::vector<std::byte> &Wire,
                     Fault::Failure Failure = {})
        -> void
    {
        Raw->QueueRead({std::vector<std::byte>(Wire.begin(), Wire.begin() + 7),
                        std::move(Failure)});
    }

    /**
     * @brief 将帧载荷和可选终态加入读取脚本。
     * @param Raw 接收脚本的测试载体。
     * @param Wire 完整测试帧，须包含七字节帧头。
     * @param Failure 与载荷一同交付的终态。
     */
    auto QueuePayload(const std::shared_ptr<ScriptedTransmission> &Raw,
                      const std::vector<std::byte> &Wire,
                      Fault::Failure Failure = {})
        -> void
    {
        Raw->QueueRead({std::vector<std::byte>(Wire.begin() + 7, Wire.end()),
                        std::move(Failure)});
    }

    /** @brief 检查重复读取终态所需的对象和期望值。 */
    struct TerminalObservation final
    {
        /** @brief 被检查的帧读取器。 */
        FrameReader &Reader;
        /** @brief 用于检查读取次数的测试载体。 */
        const ScriptedTransmission &Raw;
        /** @brief 预期的读取终态。 */
        Fault::Failure ExpectedFailure;
        /** @brief 预期的底层读取次数。 */
        std::size_t ExpectedReads;
    };

    /**
     * @brief 检查连接重置被重复交付且不再读取底层。
     * @param Observation 读取器、载体和预期失败。
     * @return 等待全部断言完成。
     */
    auto VerifyReset(TerminalObservation Observation)
        -> Net::awaitable<void>
    {
        for (int Attempt = 0; Attempt != 2; ++Attempt)
        {
            bool Caught = false;
            try
            {
                (void)co_await Observation.Reader.Read();
            }
            catch (const std::system_error &Error)
            {
                Caught = true;
                EXPECT_EQ(Error.code(), Observation.ExpectedFailure.Native);
            }
            EXPECT_TRUE(Caught);
            EXPECT_EQ(Observation.Raw.ReadsDone(), Observation.ExpectedReads);
        }
    }

    /**
     * @brief 检查帧边界 EOF 被重复交付且不再读取底层。
     * @param Observation 读取器、载体和预期读取次数。
     * @return 等待全部断言完成。
     */
    auto VerifyEof(TerminalObservation Observation)
        -> Net::awaitable<void>
    {
        for (int Attempt = 0; Attempt != 2; ++Attempt)
        {
            const auto Result = co_await Observation.Reader.Read();
            EXPECT_FALSE(Result);
            if (!Result)
            {
                EXPECT_EQ(Result.error(), Prism::Error::UnexpectedEof);
            }
            EXPECT_EQ(Observation.Raw.ReadsDone(), Observation.ExpectedReads);
        }
    }

    /**
     * @brief 检查帧内 EOF 转换为粘滞协议错误。
     * @param Observation 读取器、载体和预期读取次数。
     * @return 等待全部断言完成。
     */
    auto VerifyPartialEof(TerminalObservation Observation)
        -> Net::awaitable<void>
    {
        const Fault::Failure Expected{Fault::Code::ProtocolError};
        for (int Attempt = 0; Attempt != 2; ++Attempt)
        {
            bool Caught = false;
            try
            {
                (void)co_await Observation.Reader.Read();
            }
            catch (const std::system_error &Error)
            {
                Caught = true;
                EXPECT_EQ(Error.code(), Fault::ToNative(Expected));
            }
            EXPECT_TRUE(Caught);
            EXPECT_EQ(Observation.Raw.ReadsDone(), Observation.ExpectedReads);
        }
    }

    /**
     * @brief 关闭并排空测试载体。
     * @param Carrier 等待期间保持有效的载体。
     * @return 等待结束后，关闭请求和排空均成功时为 true，否则为 false。
     */
    auto CloseAndDrain(Prism::IoCarrier& Carrier)
        -> Net::awaitable<bool>
    {
        const auto Closed = Carrier.Close();
        const auto Activity = Carrier.Activity();
        if (!Closed || !Activity)
        {
            co_return false;
        }
        const auto Drained = co_await Activity->Drain();
        co_return Drained.has_value();
    }

    /**
     * @brief 检查完整帧先于同次终态交付。
     * @param Terminal 与完整载荷一同返回的终态。
     * @return 等待断言和载体排空结束。
     */
    auto RunCompleteFrameTerminal(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(co_await Net::this_coro::executor);
        const auto Wire = Prism::Anytls::Encode(TestFrame());
        QueueHeader(Raw, Wire);
        QueuePayload(Raw, Wire, Terminal);
        FrameReader Reader(Raw);
        const auto Result = co_await Reader.Read();
        EXPECT_TRUE(Result);
        if (Result)
        {
            EXPECT_EQ(Result->Kind, Prism::Anytls::Command::Push);
            EXPECT_EQ(Result->StreamId, 19U);
            EXPECT_EQ(Result->Payload, TestFrame().Payload);
        }
        EXPECT_EQ(Raw->ReadsDone(), 2U);
        if (Terminal.Code == Fault::Code::Eof)
        {
            co_await VerifyEof({Reader, *Raw, Terminal, 2U});
        }
        else
        {
            co_await VerifyReset({Reader, *Raw, Terminal, 2U});
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Raw));
    }

    /**
     * @brief 检查帧头后的终态阻止读取非空载荷。
     * @param Terminal 与完整帧头一同返回的终态。
     * @return 等待断言和载体排空结束。
     */
    auto RunCompleteHeaderTerminal(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(co_await Net::this_coro::executor);
        const auto Wire = Prism::Anytls::Encode(TestFrame());
        QueueHeader(Raw, Wire, Terminal);
        FrameReader Reader(Raw);
        if (Terminal.Code == Fault::Code::Eof)
        {
            co_await VerifyEof({Reader, *Raw, Terminal, 1U});
        }
        else
        {
            co_await VerifyReset({Reader, *Raw, Terminal, 1U});
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Raw));
    }

    /**
     * @brief 检查空载荷帧先于帧头同时出现的 EOF 交付。
     * @return 等待断言和载体排空结束。
     */
    auto RunZeroPayloadFrameTerminal()
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(co_await Net::this_coro::executor);
        const Prism::Anytls::Frame ExpectedFrame{
            Prism::Anytls::Command::Push, 19, {}};
        const auto Wire = Prism::Anytls::Encode(ExpectedFrame);
        QueueHeader(Raw, Wire, EofFailure());
        FrameReader Reader(Raw);
        const auto Result = co_await Reader.Read();
        EXPECT_TRUE(Result);
        if (Result)
        {
            EXPECT_EQ(Result->Kind, ExpectedFrame.Kind);
            EXPECT_EQ(Result->StreamId, ExpectedFrame.StreamId);
            EXPECT_TRUE(Result->Payload.empty());
        }
        EXPECT_EQ(Raw->ReadsDone(), 1U);

        co_await VerifyEof({Reader, *Raw, EofFailure(), 1U});
        EXPECT_TRUE(co_await CloseAndDrain(*Raw));
    }

    /**
     * @brief 检查不完整载荷后的读取终态。
     * @param Terminal 与部分载荷一同返回的终态。
     * @return 等待断言和载体排空结束。
     */
    auto RunPartialPayloadTerminal(Fault::Failure Terminal)
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(co_await Net::this_coro::executor);
        const auto Wire = Prism::Anytls::Encode(TestFrame());
        QueueHeader(Raw, Wire);
        Raw->QueueRead({{Wire[7]}, Terminal});
        FrameReader Reader(Raw);
        if (Terminal.Code == Fault::Code::Eof)
        {
            co_await VerifyPartialEof({Reader, *Raw, Terminal, 2U});
        }
        else
        {
            co_await VerifyReset({Reader, *Raw, Terminal, 2U});
        }
        EXPECT_TRUE(co_await CloseAndDrain(*Raw));
    }

    /**
     * @brief 检查帧边界 EOF 可重复读取。
     * @return 等待断言和载体排空结束。
     */
    auto RunCleanBoundaryEof()
        -> Net::awaitable<void>
    {
        auto Raw = std::make_shared<ScriptedTransmission>(co_await Net::this_coro::executor);
        Raw->QueueRead({{}, EofFailure()});
        FrameReader Reader(Raw);
        co_await VerifyEof({Reader, *Raw, EofFailure(), 1U});
        EXPECT_TRUE(co_await CloseAndDrain(*Raw));
    }

    /**
     * @brief 驱动测试协程直至完成并传播异常。
     * @param Operation 按值移交的测试协程。
     */
    auto RunCoroutine(Net::awaitable<void> Operation)
        -> void
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    TEST(AnytlsFrameReaderTerminal, CompleteFramePrecedesReset)
    {
        RunCoroutine(RunCompleteFrameTerminal(ResetFailure()));
    }

    TEST(AnytlsFrameReaderTerminal, CompleteFramePrecedesEof)
    {
        RunCoroutine(RunCompleteFrameTerminal(EofFailure()));
    }

    TEST(AnytlsFrameReaderTerminal, CompleteHeaderResetCannotCompletePayload)
    {
        RunCoroutine(RunCompleteHeaderTerminal(ResetFailure()));
    }

    TEST(AnytlsFrameReaderTerminal, CompleteHeaderEofCannotCompletePayload)
    {
        RunCoroutine(RunCompleteHeaderTerminal(EofFailure()));
    }

    TEST(AnytlsFrameReaderTerminal, ZeroPayloadFramePrecedesEof)
    {
        RunCoroutine(RunZeroPayloadFrameTerminal());
    }

    TEST(AnytlsFrameReaderTerminal, PartialPayloadResetIsSticky)
    {
        RunCoroutine(RunPartialPayloadTerminal(ResetFailure()));
    }

    TEST(AnytlsFrameReaderTerminal, PartialPayloadEofIsSticky)
    {
        RunCoroutine(RunPartialPayloadTerminal(EofFailure()));
    }

    TEST(AnytlsFrameReaderTerminal, CleanBoundaryEofIsStable)
    {
        RunCoroutine(RunCleanBoundaryEof());
    }
} // namespace
