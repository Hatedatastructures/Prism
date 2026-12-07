/** @file BatchTest.cpp @brief 拥塞时回包合并、完成和 FIFO。 */
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Writer.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Xudp = Prism::Vless::Xudp;

    /** @brief 模拟可暂缓写入并记录字节的载体。 */
    class GateTransport final : public Prism::IoTransport
    {
    public:
        explicit GateTransport(Net::any_io_executor Executor)
            : Prism::IoTransport(Executor), Started(Executor, 1)
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Started;
        std::vector<std::byte> Wire;
        std::size_t Calls{0};
        std::size_t MaxChunk{(std::numeric_limits<std::size_t>::max)()};
        std::size_t FailOnCall{0U};
        std::size_t FailureBytes{0U};
        bool GateSecond{false};
        std::vector<std::size_t> WriteSizes;

        /** @brief 完成当前门控写入；调用前须已有待完成回调。 */
        auto ReleaseWrite()
            -> void
        {
            Wire.insert(Wire.end(), Pending.begin(), Pending.end());
            auto Handler = std::move(*Waiting);
            Waiting.reset();
            PostResult(Executor(), std::move(Handler), {Pending.size(), {}});
            Pending = {};
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Calls;
            WriteSizes.push_back(Buffer.size());
            if (Calls == 1U || (GateSecond && Calls == 2U))
            {
                Pending = Buffer;
                Waiting.emplace(std::move(Handler));
                (void)Started.try_send(boost::system::error_code{});
                return;
            }
            const auto Failed = Calls == FailOnCall;
            std::size_t Limit = 0U;
            if (Failed)
            {
                Limit = FailureBytes;
            }
            else
            {
                Limit = MaxChunk;
            }
            const auto Count = (std::min)(Buffer.size(), Limit);
            Wire.insert(Wire.end(), Buffer.begin(), Buffer.begin() + Count);
            Prism::Fault::Failure Failure;
            if (Failed)
            {
                Failure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
            PostResult(Executor(), std::move(Handler), {Count, Failure});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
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

    private:
        /** @brief 待手动释放写入借用的缓冲。 */
        std::span<const std::byte> Pending;
        /** @brief 待手动释放写入的完成回调。 */
        std::optional<Completion> Waiting;
    };

    /** @brief 保存回包写入测试的载体、任务域和观察结果。 */
    struct Scenario final
    {
        explicit Scenario(Net::any_io_executor Executor) : Done(Executor, 32), Results(4U)
        {
        }

        std::shared_ptr<GateTransport> Transport;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        std::shared_ptr<Xudp::Writer> Writer;
        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::vector<Xudp::WriteResult> Results;
        std::vector<std::size_t> CompletionOrder;
        std::size_t FrameBytes{1U};
        std::exception_ptr Failure;
        bool Drained{false};
    };

    /**
     * @brief 发送一帧并保存完成顺序。
     * @param State 共享持有的测试状态。
     * @param Index 结果槽和载荷使用的有效索引。
     * @return 等待写入并通知测试。
     */
    auto SendOne(std::shared_ptr<Scenario> State, std::size_t Index)
        -> Net::awaitable<void>
    {
        const auto Byte = std::byte{static_cast<unsigned char>(Index + 1U)};
        State->Results[Index] =
            co_await State->Writer->Send({std::vector<std::byte>(State->FrameBytes, Byte), 1U});
        State->CompletionOrder.push_back(Index);
        (void)State->Done.try_send(boost::system::error_code{});
    }

    /**
     * @brief 排队多帧、释放门控并等待写入域排空。
     * @param State 共享持有的测试状态。
     * @return 等待发送通知和排空尝试结束。
     */
    auto ExerciseQueuedWrites(std::shared_ptr<Scenario> State)
        -> Net::awaitable<void>
    {
        const auto Executor = State->Tasks->Executor();
        const auto Complete = [State](std::exception_ptr Error)
        {
            if (Error)
            {
                State->Failure = Error;
                State->Writer->Close();
            }
        };
        Net::co_spawn(Executor, SendOne(State, 0U), Complete);
        co_await State->Transport->Started.async_receive(Net::use_awaitable);
        for (std::size_t Index = 1U; Index < State->Results.size(); ++Index)
        {
            Net::co_spawn(Executor, SendOne(State, Index), Complete);
            co_await Net::post(Executor, Net::use_awaitable);
        }
        State->Writer->Seal();
        State->Tasks->Seal();
        State->Transport->ReleaseWrite();
        for (std::size_t Index = 0; Index < State->Results.size(); ++Index)
            co_await State->Done.async_receive(Net::use_awaitable);
        const auto Direct = co_await State->Writer->DirectActivity()->Drain();
        const auto Tasks = co_await State->Tasks->Drain();
        State->Drained = Direct.has_value() && Tasks.has_value();
        State->Writer->Close();
    }

    TEST(XudpBatchWriter, QueuedFramesShareWriteAndCompleteInOrder)
    {
        Net::io_context Io;
        auto State = std::make_shared<Scenario>(Io.get_executor());
        State->Transport = std::make_shared<GateTransport>(Io.get_executor());
        State->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        State->Writer = std::make_shared<Xudp::Writer>(State->Transport, State->Tasks,
            std::make_shared<Xudp::RunFailureState>());
        std::exception_ptr Failure;
        Net::co_spawn(Io, ExerciseQueuedWrites(State),
            [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(State->Failure);
        EXPECT_TRUE(State->Drained);
        for (const auto& Result : State->Results)
            EXPECT_TRUE(Result.Succeeded());
        EXPECT_EQ(State->Transport->Wire,
            (std::vector<std::byte>{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}}));
        EXPECT_EQ(State->Transport->Calls, 2U);
        EXPECT_EQ(State->CompletionOrder, (std::vector<std::size_t>{0U, 1U, 2U, 3U}));
    }

    TEST(XudpBatchWriter, PartialWriteFailureReportsPerFrameProgress)
    {
        Net::io_context Io;
        auto State = std::make_shared<Scenario>(Io.get_executor());
        State->FrameBytes = 2U;
        State->Transport = std::make_shared<GateTransport>(Io.get_executor());
        State->Transport->MaxChunk = 2U;
        State->Transport->FailOnCall = 3U;
        State->Transport->FailureBytes = 1U;
        State->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        State->Writer = std::make_shared<Xudp::Writer>(State->Transport, State->Tasks,
            std::make_shared<Xudp::RunFailureState>());
        std::exception_ptr Failure;
        Net::co_spawn(Io, ExerciseQueuedWrites(State),
            [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(State->Failure);
        EXPECT_TRUE(State->Drained);
        EXPECT_TRUE(State->Results[0].Succeeded());
        EXPECT_TRUE(State->Results[1].Succeeded());
        EXPECT_EQ(State->Results[1].WireBytes, 2U);
        EXPECT_EQ(State->Results[2].Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(State->Results[2].WireBytes, 1U);
        EXPECT_EQ(State->Results[3].Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(State->Results[3].WireBytes, 0U);
        EXPECT_EQ(State->Transport->Wire,
            (std::vector<std::byte>{std::byte{1}, std::byte{1}, std::byte{2}, std::byte{2}, std::byte{3}}));
    }

    TEST(XudpBatchWriter, FailingWriteCanCrossAFrameBoundary)
    {
        Net::io_context Io;
        auto State = std::make_shared<Scenario>(Io.get_executor());
        State->FrameBytes = 2U;
        State->Transport = std::make_shared<GateTransport>(Io.get_executor());
        State->Transport->FailOnCall = 2U;
        State->Transport->FailureBytes = 3U;
        State->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        State->Writer = std::make_shared<Xudp::Writer>(State->Transport, State->Tasks,
            std::make_shared<Xudp::RunFailureState>());
        std::exception_ptr Failure;
        Net::co_spawn(Io, ExerciseQueuedWrites(State),
            [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(State->Failure);
        EXPECT_TRUE(State->Drained);
        EXPECT_TRUE(State->Results[0].Succeeded());
        EXPECT_TRUE(State->Results[1].Succeeded());
        EXPECT_EQ(State->Results[1].WireBytes, 2U);
        EXPECT_EQ(State->Results[2].Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(State->Results[2].WireBytes, 1U);
        EXPECT_EQ(State->Results[3].Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(State->Results[3].WireBytes, 0U);
        EXPECT_EQ(State->Transport->Wire,
            (std::vector<std::byte>{std::byte{1}, std::byte{1}, std::byte{2}, std::byte{2}, std::byte{3}}));
    }

    TEST(XudpBatchWriter, QueuedBatchesHaveBoundedFrameCount)
    {
        Net::io_context Io;
        auto State = std::make_shared<Scenario>(Io.get_executor());
        State->Results.resize(21U);
        State->Transport = std::make_shared<GateTransport>(Io.get_executor());
        State->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        State->Writer = std::make_shared<Xudp::Writer>(State->Transport, State->Tasks,
            std::make_shared<Xudp::RunFailureState>());
        std::exception_ptr Failure;
        Net::co_spawn(Io, ExerciseQueuedWrites(State),
            [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(State->Failure);
        EXPECT_TRUE(State->Drained);
        for (const auto& Result : State->Results)
            EXPECT_TRUE(Result.Succeeded());
        EXPECT_EQ(State->Transport->WriteSizes, (std::vector<std::size_t>{1U, 16U, 4U}));
    }

    TEST(XudpBatchWriter, QueuedBatchesHaveBoundedByteCount)
    {
        Net::io_context Io;
        auto State = std::make_shared<Scenario>(Io.get_executor());
        State->FrameBytes = 32768U;
        State->Transport = std::make_shared<GateTransport>(Io.get_executor());
        State->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        State->Writer = std::make_shared<Xudp::Writer>(State->Transport, State->Tasks,
            std::make_shared<Xudp::RunFailureState>());
        std::exception_ptr Failure;
        Net::co_spawn(Io, ExerciseQueuedWrites(State),
            [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(State->Failure);
        EXPECT_TRUE(State->Drained);
        for (const auto& Result : State->Results)
            EXPECT_TRUE(Result.Succeeded());
        EXPECT_EQ(State->Transport->WriteSizes, (std::vector<std::size_t>{32768U, 65536U, 32768U}));
    }

    /**
     * @brief 在批次写入被门控时请求关闭并观察最终结果。
     * @param State 共享持有的测试状态。
     * @return 等待写入通知和排空尝试结束。
     */
    auto CloseDuringBatch(std::shared_ptr<Scenario> State)
        -> Net::awaitable<void>
    {
        const auto Executor = State->Tasks->Executor();
        const auto Complete = [State](std::exception_ptr Error)
        {
            if (Error)
            {
                State->Failure = Error;
                State->Writer->Close();
            }
        };
        Net::co_spawn(Executor, SendOne(State, 0U), Complete);
        co_await State->Transport->Started.async_receive(Net::use_awaitable);
        for (std::size_t Index = 1U; Index < State->Results.size(); ++Index)
        {
            Net::co_spawn(Executor, SendOne(State, Index), Complete);
            co_await Net::post(Executor, Net::use_awaitable);
        }
        State->Transport->ReleaseWrite();
        co_await State->Transport->Started.async_receive(Net::use_awaitable);
        co_await State->Done.async_receive(Net::use_awaitable);
        State->Writer->Close();
        EXPECT_FALSE(State->Done.ready());
        State->Tasks->Seal();
        State->Transport->ReleaseWrite();
        for (std::size_t Index = 1U; Index < State->Results.size(); ++Index)
            co_await State->Done.async_receive(Net::use_awaitable);
        State->Drained = (co_await State->Writer->DirectActivity()->Drain()).has_value() &&
            (co_await State->Tasks->Drain()).has_value();
    }

    TEST(XudpBatchWriter, CloseWaitsForActiveBatchAndReportsCancellation)
    {
        Net::io_context Io;
        auto State = std::make_shared<Scenario>(Io.get_executor());
        State->Transport = std::make_shared<GateTransport>(Io.get_executor());
        State->Transport->GateSecond = true;
        State->Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
        State->Writer = std::make_shared<Xudp::Writer>(State->Transport, State->Tasks,
            std::make_shared<Xudp::RunFailureState>());
        std::exception_ptr Failure;
        Net::co_spawn(Io, CloseDuringBatch(State), [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(State->Failure);
        EXPECT_TRUE(State->Drained);
        EXPECT_TRUE(State->Results[0].Succeeded());
        for (std::size_t Index = 1U; Index < State->Results.size(); ++Index)
        {
            EXPECT_EQ(State->Results[Index].Failure.Code, Prism::Fault::Code::Canceled);
            EXPECT_EQ(State->Results[Index].WireBytes, 1U);
        }
    }
} // namespace
