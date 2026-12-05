/**
 * @file WireOwner.cpp
 * @brief XHTTP owned H2 output vector 移交给 WireWriter 的存储与顺序测试。
 */

#include <Prism/Protocols/Xhttp/Detail/WireWriter.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Xhttp = Prism::Xhttp;

    using Byte = std::byte;
    using Writer = Xhttp::Detail::WireWriter;

    /** @brief 记录写入批次、缓冲地址及并发状态。 */
    struct Capture final
    {
        std::vector<const Byte*> Addresses;
        std::vector<std::vector<Byte>> Batches;
        std::size_t Active{0U};
        std::size_t MaximumActive{0U};
    };

    /** @brief 捕获底层写入的数据与借用地址。 */
    struct CaptureSink final
    {
        std::shared_ptr<Capture> State;

        auto operator()(const std::span<const Byte> Data) const
            -> Net::awaitable<Writer::WriteResult>
        {
            ++State->Active;
            State->MaximumActive = (std::max)(State->MaximumActive, State->Active);
            State->Addresses.push_back(Data.data());
            State->Batches.emplace_back(Data.begin(), Data.end());
            --State->Active;
            co_return Writer::WriteResult{};
        }
    };

    auto RunCoroutine(Net::io_context& IoContext, Net::awaitable<void> Operation)
        -> void
    {
        IoContext.restart();
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, std::move(Operation),
                      [&Failure](std::exception_ptr Value) { Failure = std::move(Value); });
        IoContext.run();
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto WriteOwned(const std::shared_ptr<Writer>& Target, std::vector<Byte> Data)
        -> Net::awaitable<void>
    {
        const auto Written = co_await Target->Write(std::move(Data));
        EXPECT_TRUE(Written);
    }

    auto WriteBorrowed(const std::shared_ptr<Writer>& Target, const std::vector<Byte>& Data)
        -> Net::awaitable<void>
    {
        const auto Written = co_await Target->Write(std::span<const Byte>{Data.data(), Data.size()});
        EXPECT_TRUE(Written);
    }

    auto DrainWriter(const std::shared_ptr<Writer>& Target)
        -> Net::awaitable<void>
    {
        Target->Close();
        const auto Drained = co_await Target->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_TRUE(Target->IsRetired());
    }

    auto RunTwoOwnedWrites(const std::shared_ptr<Writer>& Target, std::vector<Byte> First,
                           std::vector<Byte> Second)
        -> Net::awaitable<void>
    {
        const auto FirstWritten = co_await Target->Write(std::move(First));
        EXPECT_TRUE(FirstWritten);
        const auto SecondWritten = co_await Target->Write(std::move(Second));
        EXPECT_TRUE(SecondWritten);
    }

    /** @brief 两个 producer 可在前一 writer 完成回执之前交付请求。 */
    auto LaunchAdjacentWrites(const std::shared_ptr<Writer>& Target)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Completed = [](std::exception_ptr Failure)
        {
            if (Failure)
                std::rethrow_exception(Failure);
        };
        Net::co_spawn(Executor, WriteOwned(Target, std::vector<Byte>(1, Byte{'A'})), Completed);
        Net::co_spawn(Executor, WriteOwned(Target, std::vector<Byte>(1, Byte{'B'})), Completed);
    }
} // namespace

TEST(XhttpWireOwnedHandoff, BorrowedWriteCopiesStorageIntoWriter)
{
    Net::io_context IoContext;
    const auto CaptureState = std::make_shared<Capture>();
    const auto Target = std::make_shared<Writer>(IoContext.get_executor(), CaptureSink{CaptureState});
    const std::vector<Byte> Data{Byte{0x05}, Byte{0x06}, Byte{0x07}, Byte{0x08}};

    RunCoroutine(IoContext, WriteBorrowed(Target, Data));
    ASSERT_EQ(CaptureState->Addresses.size(), 1U);
    EXPECT_NE(CaptureState->Addresses.front(), Data.data());
    EXPECT_EQ(CaptureState->Batches.front(), Data);

    RunCoroutine(IoContext, DrainWriter(Target));
}

TEST(XhttpWireOwnedHandoff, MovesStorageIntoWriterWithoutCopy)
{
    Net::io_context IoContext;
    const auto CaptureState = std::make_shared<Capture>();
    const auto Target = std::make_shared<Writer>(IoContext.get_executor(), CaptureSink{CaptureState});
    std::vector<Byte> Data{Byte{0x01}, Byte{0x02}, Byte{0x03}, Byte{0x04}};
    const auto* ExpectedAddress = Data.data();
    const auto ExpectedBytes = Data;

    RunCoroutine(IoContext, WriteOwned(Target, std::move(Data)));
    ASSERT_EQ(CaptureState->Addresses.size(), 1U);
    EXPECT_EQ(CaptureState->Addresses.front(), ExpectedAddress);
    EXPECT_EQ(CaptureState->Batches.front(), ExpectedBytes);

    RunCoroutine(IoContext, DrainWriter(Target));
}

TEST(XhttpWireOwnedHandoff, WritesOwnedBatchesInOrder)
{
    Net::io_context IoContext;
    const auto CaptureState = std::make_shared<Capture>();
    const auto Target = std::make_shared<Writer>(IoContext.get_executor(), CaptureSink{CaptureState});
    std::vector<Byte> First{Byte{'A'}, Byte{'B'}};
    std::vector<Byte> Second{Byte{'C'}, Byte{'D'}};
    const auto* FirstAddress = First.data();
    const auto* SecondAddress = Second.data();

    RunCoroutine(IoContext, RunTwoOwnedWrites(Target, std::move(First), std::move(Second)));

    ASSERT_EQ(CaptureState->Addresses.size(), 2U);
    EXPECT_EQ(CaptureState->Addresses[0], FirstAddress);
    EXPECT_EQ(CaptureState->Addresses[1], SecondAddress);
    EXPECT_EQ(CaptureState->Batches[0], (std::vector<Byte>{Byte{'A'}, Byte{'B'}}));
    EXPECT_EQ(CaptureState->Batches[1], (std::vector<Byte>{Byte{'C'}, Byte{'D'}}));
    EXPECT_EQ(CaptureState->MaximumActive, 1U);

    RunCoroutine(IoContext, DrainWriter(Target));
}

TEST(XhttpWireOwnedHandoff, AdjacentProducersRestartRetiredLoop)
{
    Net::io_context IoContext;
    const auto State = std::make_shared<Capture>();
    const auto Target = std::make_shared<Writer>(IoContext.get_executor(), CaptureSink{State});
    RunCoroutine(IoContext, LaunchAdjacentWrites(Target));
    ASSERT_EQ(State->Batches.size(), 2U);
    EXPECT_EQ(State->Batches[0], (std::vector<Byte>{Byte{'A'}}));
    EXPECT_EQ(State->Batches[1], (std::vector<Byte>{Byte{'B'}}));
    EXPECT_EQ(State->MaximumActive, 1U);
    RunCoroutine(IoContext, DrainWriter(Target));
}
