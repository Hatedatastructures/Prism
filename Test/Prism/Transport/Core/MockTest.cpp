/**
 * @file MockTest.cpp
 * @brief 验证模拟传输的读取、终止和半关闭行为。
 * @details 空读由注入或控制事件唤醒。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <array>
#include <exception>
#include <memory>
#include <system_error>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Prism/MockTrans.hpp>

namespace
{

    namespace Net = boost::asio;

    /** @brief 保存测试读取的缓冲、结果和完成状态。 */
    struct ReadState
    {
        std::array<std::byte, 4> Buffer{};
        Prism::Fault::Failure Error;
        std::size_t Bytes{0};
        bool Completed{false};
        std::exception_ptr Failure;
    };

    /**
     * @brief 发起一次读取并在完成时记录结果或异常。
     * @param Ioc 驱动协程和完成回调的事件循环。
     * @param Transport 被读取的传输对象，协程持有共享所有权。
     * @param State 接收结果的状态，须保持有效至完成回调结束。
     */
    auto StartRead(Net::io_context& Ioc, const std::shared_ptr<Prism::MockTrans>& Transport,
                   ReadState& State)
        -> void
    {
        Net::co_spawn(
            Ioc,
            [Transport, &State]() -> Net::awaitable<void>
            {
                const auto Result = co_await Transport->ReadSome(State.Buffer);
                State.Bytes = Result.Bytes;
                State.Error = Result.Failure;
                State.Completed = true;
            },
            [&State](std::exception_ptr Failure) { State.Failure = std::move(Failure); });
    }

    auto RunReads(Net::io_context& Ioc, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Ioc, std::move(Operation),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Ioc.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 分次读取并核对三字节前缀。
     * @param Transport 借用的传输句柄。
     * @param Buffer 至少容纳三字节的借用缓冲区。
     * @return 完成前缀读取和结果检查的异步任务。
     * @note 句柄和缓冲区须保持有效直至任务完成。
     */
    auto ReadLimitedPrefix(const std::shared_ptr<Prism::MockTrans>& Transport,
                           std::span<std::byte> Buffer)
        -> Net::awaitable<void>
    {
        std::size_t Done = 0;
        while (Done < 3U)
        {
            const auto Result = co_await Transport->ReadSome(Buffer.subspan(Done));
            EXPECT_TRUE(Result.Failure.Succeeded());
            EXPECT_EQ(Result.Bytes, 1U);
            Done += Result.Bytes;
        }
        EXPECT_EQ(Buffer[0], std::byte{0x11});
        EXPECT_EQ(Buffer[1], std::byte{0x22});
        EXPECT_EQ(Buffer[2], std::byte{0x33});
        EXPECT_EQ(Transport->ReadsDone, 3U);
    }

    auto ReadExactThroughSharedMock(const std::shared_ptr<Prism::MockTrans>& Transport,
                                    std::span<std::byte> Buffer)
        -> Net::awaitable<void>
    {
        const auto Read = co_await Transport->ReadExact(Buffer);
        EXPECT_EQ(Read.Bytes, 3U);
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Buffer[0], std::byte{0x11});
        EXPECT_EQ(Buffer[1], std::byte{0x22});
        EXPECT_EQ(Buffer[2], std::byte{0x33});
        EXPECT_EQ(Transport->ReadsDone, 3U);
    }

    auto ReadTerminalAfterPrefix(const std::shared_ptr<Prism::MockTrans>& Transport,
                                 std::span<std::byte> Buffer)
        -> Net::awaitable<void>
    {
        const auto First = co_await Transport->ReadSome(Buffer);
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_TRUE(First.Failure.Succeeded());
        EXPECT_EQ(Buffer[0], std::byte{0x11});

        const auto Second = co_await Transport->ReadSome(Buffer);
        EXPECT_EQ(Second.Bytes, 1U);
        EXPECT_TRUE(Second.Failure.Succeeded());
        EXPECT_EQ(Buffer[0], std::byte{0x22});

        const auto Expected = std::make_error_code(std::errc::connection_reset);
        for (std::size_t Attempt = 0; Attempt != 2U; ++Attempt)
        {
            const auto Terminal = co_await Transport->ReadSome(Buffer);
            EXPECT_EQ(Terminal.Bytes, 0U);
            EXPECT_EQ(Terminal.Failure.Code, Prism::Fault::Code::ConnectionReset);
            EXPECT_EQ(Terminal.Failure.Native, Expected);
        }
        EXPECT_EQ(Transport->ReadsDone, 4U);
    }

    TEST(PrismMockTransportContract, EmptyReadWakesOnInjectedData)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        ReadState State;
        StartRead(Ioc, Transport, State);
        Net::post(Ioc, [Transport] { Transport->InjectRead({0x11U, 0x22U, 0x33U}); });

        Ioc.run();

        ASSERT_FALSE(State.Failure);
        ASSERT_TRUE(State.Completed);
        EXPECT_EQ(State.Error.Code, Prism::Fault::Code::Success);
        EXPECT_EQ(State.Bytes, 3U);
        EXPECT_EQ(State.Buffer[0], std::byte{0x11});
        EXPECT_EQ(State.Buffer[2], std::byte{0x33});
    }

    TEST(PrismMockTransportContract, ReadLimitPreservesByteOrderAcrossShortReads)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Transport->MaxRead = 1;
        Transport->InjectRead({0x11U, 0x22U, 0x33U});

        std::array<std::byte, 4> Buffer{};
        RunReads(Ioc, ReadLimitedPrefix(Transport, Buffer));
    }

    TEST(PrismMockTransportContract, ReadExactCompletesAcrossShortReads)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Transport->MaxRead = 1;
        Transport->InjectRead({0x11U, 0x22U, 0x33U});

        std::array<std::byte, 3> Buffer{};
        RunReads(Ioc, ReadExactThroughSharedMock(Transport, Buffer));
    }

    TEST(PrismMockTransportContract, TerminalFollowsDeliveredPrefixExactlyOnce)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Transport->MaxRead = 1;
        Transport->InjectRead({0x11U, 0x22U});
        Transport->DeliverReadTerminal(std::make_error_code(std::errc::connection_reset));

        std::array<std::byte, 4> Buffer{};
        RunReads(Ioc, ReadTerminalAfterPrefix(Transport, Buffer));
    }

    TEST(PrismMockTransportContract, CloseWakesEmptyReadAsEof)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        ReadState State;
        StartRead(Ioc, Transport, State);
        Net::post(Ioc, [Transport] { Transport->Close(); });

        Ioc.run();

        ASSERT_FALSE(State.Failure);
        ASSERT_TRUE(State.Completed);
        EXPECT_EQ(State.Bytes, 0U);
        EXPECT_EQ(State.Error.Code, Prism::Fault::Code::Eof);
        EXPECT_TRUE(Transport->IsClosed());
    }

    TEST(PrismMockTransportContract, CancelWakesEmptyReadWithCanceled)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        ReadState State;
        StartRead(Ioc, Transport, State);
        Net::post(Ioc, [Transport] { Transport->Cancel(); });

        Ioc.run();

        ASSERT_FALSE(State.Failure);
        ASSERT_TRUE(State.Completed);
        EXPECT_EQ(State.Bytes, 0U);
        EXPECT_EQ(State.Error.Code, Prism::Fault::Code::Canceled);
    }

    TEST(PrismMockTransportContract, ShutdownPreservesWriteDirection)
    {
        Net::io_context Ioc;
        auto Transport = std::make_shared<Prism::MockTrans>(Ioc.get_executor());
        Transport->InjectPeerEof();
        ReadState State;
        StartRead(Ioc, Transport, State);
        Prism::Fault::Failure WriteError;
        std::size_t Written = 0;
        Net::co_spawn(
            Ioc,
            [Transport, &WriteError, &Written]() -> Net::awaitable<void>
            {
                const std::array<std::byte, 2> Data{std::byte{0x41}, std::byte{0x42}};
                Written = ([&](Prism::IoResult Result) { WriteError = Result.Failure; return Result.Bytes; })(co_await Transport->WriteSome(Data));
            },
            Net::detached);

        Ioc.run();

        ASSERT_FALSE(State.Failure);
        ASSERT_TRUE(State.Completed);
        EXPECT_EQ(State.Bytes, 0U);
        EXPECT_EQ(State.Error.Code, Prism::Fault::Code::Eof);
        EXPECT_EQ(Written, 2U);
        EXPECT_TRUE(WriteError.Succeeded());
        EXPECT_TRUE(Transport->PeerEof());
    }

} // namespace
