/**
 * @file TransmissionLayerTest.cpp
 * @brief Transmission 接口、组合 I/O 与装饰器链的 GoogleTest 行为契约。
 */

#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Transport/Activity/Io.hpp>
#include <Prism/Transport/Detail/TransmissionControl.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/error.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>

#include <atomic>
#include <chrono>
#include <future>
#include <thread>
#include <vector>

#include "Resources.hpp"
#include "TransmissionSupport.hpp"

TEST(CoreTransmission, ConceptSatisfied)
{
    // 基类与 mock 均满足 TransmissionLike 概念
    static_assert(Prism::TransmissionLike<Prism::Transmission>);
    static_assert(Prism::TransmissionLike<LeafTransmission>);
    static_assert(Prism::TransmissionLike<MockTransmission>);
}

TEST(CoreTransmission, TransportTypeLeaf)
{
    // 叶子：NextLayer() 为空 → 默认返回 Tcp
    Net::io_context Loop;
    auto TransportOwner17 = std::make_shared<LeafTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner17;
    EXPECT_EQ(TransportObject.TransportType(), Prism::Transmission::Type::Tcp);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner17));
}

TEST(CoreTransmission, TransportTypeDelegate)
{
    // 装饰器链：委托给底层传输获取真实类型
    Net::io_context Loop;
    auto TransportOwner16 = std::make_shared<UdpDecorator>(Loop.get_executor());
    auto& Leaf = *TransportOwner16;
    auto TransportOwner15 = std::make_shared<MockTransmission>(Loop.get_executor(), &Leaf);
    auto& Mid = *TransportOwner15;
    auto TransportOwner14 = std::make_shared<MockTransmission>(Loop.get_executor(), &Mid);
    auto& Top = *TransportOwner14;

    EXPECT_EQ(Leaf.TransportType(), Prism::Transmission::Type::Udp);
    EXPECT_EQ(Mid.TransportType(), Prism::Transmission::Type::Udp);
    EXPECT_EQ(Top.TransportType(), Prism::Transmission::Type::Udp);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner14));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner15));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner16));
}

TEST(CoreTransmission, GetExecutor)
{
    Net::io_context Loop;
    auto TransportOwner13 = std::make_shared<LeafTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner13;
    // get_executor() 兼容 Asio Executor 概念，委托 Executor()
    EXPECT_EQ(TransportObject.get_executor(), Loop.get_executor());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner13));
}

TEST(CoreTransmission, NextLayerDefault)
{
    // 基类默认实现：叶子节点返回 nullptr（const 与非 const 版本）
    Net::io_context Loop;
    auto TransportOwner12 = std::make_shared<LeafTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner12;
    EXPECT_EQ(TransportObject.NextLayer(), nullptr);
    const auto& ConstTransport = TransportObject;
    EXPECT_EQ(ConstTransport.NextLayer(), nullptr);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner12));
}

TEST(CoreTransmission, LowestLayerSuccess)
{
    // 沿装饰器链导航到链底并转型成功
    Net::io_context Loop;
    auto ThirdEnd = std::make_unique<MockTransmission>(Loop.get_executor());
    auto RightEnd = std::make_unique<MockTransmission>(Loop.get_executor(), ThirdEnd.get());
    auto LeftEnd = std::make_unique<MockTransmission>(Loop.get_executor(), RightEnd.get());

    EXPECT_EQ(LeftEnd->lowest_layer<MockTransmission>(), ThirdEnd.get());
    EXPECT_EQ(LeftEnd->lowest_layer<Prism::Transmission>(), ThirdEnd.get());

    // const 版本
    const auto* ConstLeft = LeftEnd.get();
    EXPECT_EQ(ConstLeft->lowest_layer<MockTransmission>(), ThirdEnd.get());
    EXPECT_EQ(ConstLeft->lowest_layer<Prism::Transmission>(), ThirdEnd.get());
}

TEST(CoreTransmission, LowestLayerTypeMiss)
{
    // dynamic_cast 失败 → 返回 nullptr
    Net::io_context Loop;
    auto ThirdEnd = std::make_unique<MockTransmission>(Loop.get_executor());
    auto LeftEnd = std::make_unique<MockTransmission>(Loop.get_executor(), ThirdEnd.get());

    EXPECT_EQ(LeftEnd->lowest_layer<UdpDecorator>(), nullptr);
    const auto* ConstLeft = LeftEnd.get();
    EXPECT_EQ(ConstLeft->lowest_layer<UdpDecorator>(), nullptr);
}

TEST(CoreTransmission, ReleaseDefault)
{
    // 基类默认实现：返回空共享指针（经基类引用虚调用，确保入口计数）
    Net::io_context Loop;
    auto TransportOwner11 = std::make_shared<IntermediateTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner11;
    Prism::Transmission& ref = TransportObject;
    auto ReceivedCount = ref.Release();
    EXPECT_EQ(ReceivedCount, nullptr);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner11));
}

TEST(CoreTransmission, ReleaseOverride)
{
    // 覆写路径：转移底层传输所有权
    Net::io_context Loop;
    auto Inner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto TransportOwner10 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner10;
    TransportObject.SetRelease(Inner);

    auto ReceivedCount = TransportObject.Release();
    EXPECT_EQ(ReceivedCount.get(), Inner.get());
    // 第二次调用：已转移，返回空
    auto Again = TransportObject.Release();
    EXPECT_EQ(Again, nullptr);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner10));
}

TEST(CoreTransmission, CloseCancel)
{
    Net::io_context Loop;
    auto TransportOwner9 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner9;
    const auto Closed = TransportObject.Close();
    Loop.run();
    EXPECT_TRUE(Closed.has_value());
    EXPECT_TRUE(TransportObject.Closed_);
    const auto Canceled = TransportObject.Cancel();
    EXPECT_TRUE(Canceled.has_value());
    const auto Drain = Prism::Testing::DriveDrain(Loop, TransportOwner9);
    EXPECT_TRUE(Drain.has_value());
}

TEST(CoreTransmission, AsyncReadFull)
{
    // 单轮读满
    Net::io_context Loop;
    auto TransportOwner8 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner8;
    TransportObject.SetReadData({std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5},
        std::byte{6}, std::byte{7}, std::byte{8}});
    std::byte IoBuffer[8]{};
    Prism::Fault::Failure OperationFailure;
    std::size_t Done = 0;

    Net::co_spawn(
        Loop.get_executor(),
        [&]() -> Net::awaitable<void>
        {
            Done = ([&](Prism::IoResult Result)
            {
                OperationFailure = Result.Failure;
                return Result.Bytes;
            })(co_await TransportObject.ReadExact(IoBuffer));
        },
        Net::detached);
    Loop.run();

    EXPECT_EQ(Done, 8);
    EXPECT_TRUE(OperationFailure.Succeeded());
    for (std::size_t Iteration = 0; Iteration < 8; ++Iteration)
    {
        EXPECT_EQ(IoBuffer[Iteration], static_cast<std::byte>(Iteration + 1));
    }
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner8));
}

TEST(CoreTransmission, AsyncReadChunked)
{
    // 分块读取：多次 async_read_some 直至读满
    Net::io_context Loop;
    auto TransportOwner7 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner7;
    TransportObject.SetReadData({std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5},
        std::byte{6}, std::byte{7}, std::byte{8}});
    TransportObject.SetReadMax(3);
    std::byte IoBuffer[8]{};
    Prism::Fault::Failure OperationFailure;
    std::size_t Done = 0;

    Net::co_spawn(
        Loop.get_executor(),
        [&]() -> Net::awaitable<void>
        {
            Done = ([&](Prism::IoResult Result)
            {
                OperationFailure = Result.Failure;
                return Result.Bytes;
            })(co_await TransportObject.ReadExact(IoBuffer));
        },
        Net::detached);
    Loop.run();

    EXPECT_EQ(Done, 8);
    EXPECT_TRUE(OperationFailure.Succeeded());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner7));
}

TEST(CoreTransmission, AsyncReadEof)
{
    // 数据耗尽（EOF）：提前返回已读字节数
    Net::io_context Loop;
    auto TransportOwner6 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner6;
    TransportObject.SetReadData({std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}});
    std::byte IoBuffer[8]{};
    Prism::Fault::Failure OperationFailure;
    std::size_t Done = 0;

    Net::co_spawn(
        Loop.get_executor(),
        [&]() -> Net::awaitable<void>
        {
            Done = ([&](Prism::IoResult Result)
            {
                OperationFailure = Result.Failure;
                return Result.Bytes;
            })(co_await TransportObject.ReadExact(IoBuffer));
        },
        Net::detached);
    Loop.run();

    EXPECT_EQ(Done, 4);
    EXPECT_EQ(OperationFailure.Code, Prism::Fault::Code::Eof);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner6));
}

TEST(CoreTransmission, AsyncReadError)
{
    // 读取错误：立即返回，不循环
    Net::io_context Loop;
    auto TransportOwner5 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner5;
    TransportObject.SetReadError(std::make_error_code(std::errc::io_error));
    std::byte IoBuffer[8]{};
    Prism::Fault::Failure OperationFailure;
    std::size_t Done = 0;

    Net::co_spawn(
        Loop.get_executor(),
        [&]() -> Net::awaitable<void>
        {
            Done = ([&](Prism::IoResult Result)
            {
                OperationFailure = Result.Failure;
                return Result.Bytes;
            })(co_await TransportObject.ReadExact(IoBuffer));
        },
        Net::detached);
    Loop.run();

    EXPECT_EQ(Done, 0);
    EXPECT_TRUE(OperationFailure.Failed());
    EXPECT_EQ(OperationFailure.Native, std::make_error_code(std::errc::io_error));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner5));
}

TEST(CoreTransmission, AsyncWriteFull)
{
    // 单轮写满
    Net::io_context Loop;
    auto TransportOwner4 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner4;
    const std::byte IoBuffer[8]{};
    Prism::Fault::Failure OperationFailure;
    std::size_t Done = 0;

    Net::co_spawn(
        Loop.get_executor(),
        [&]() -> Net::awaitable<void>
        {
            Done = ([&](Prism::IoResult Result)
            {
                OperationFailure = Result.Failure;
                return Result.Bytes;
            })(co_await TransportObject.WriteExact(IoBuffer));
        },
        Net::detached);
    Loop.run();

    EXPECT_EQ(Done, 8);
    EXPECT_EQ(TransportObject.Written_, 8);
    EXPECT_TRUE(OperationFailure.Succeeded());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner4));
}

TEST(CoreTransmission, AsyncWriteChunked)
{
    // 分块写入：多次 async_write_some 直至写满
    Net::io_context Loop;
    auto TransportOwner3 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner3;
    TransportObject.SetWriteMax(3);
    const std::byte IoBuffer[8]{};
    Prism::Fault::Failure OperationFailure;
    std::size_t Done = 0;

    Net::co_spawn(
        Loop.get_executor(),
        [&]() -> Net::awaitable<void>
        {
            Done = ([&](Prism::IoResult Result)
            {
                OperationFailure = Result.Failure;
                return Result.Bytes;
            })(co_await TransportObject.WriteExact(IoBuffer));
        },
        Net::detached);
    Loop.run();

    EXPECT_EQ(Done, 8);
    EXPECT_EQ(TransportObject.Written_, 8);
    EXPECT_TRUE(OperationFailure.Succeeded());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner3));
}

TEST(CoreTransmission, AsyncWriteError)
{
    // 写入错误：立即返回
    Net::io_context Loop;
    auto TransportOwner2 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner2;
    TransportObject.SetWriteError(std::make_error_code(std::errc::io_error));
    const std::byte IoBuffer[8]{};
    Prism::Fault::Failure OperationFailure;
    std::size_t Done = 0;

    Net::co_spawn(
        Loop.get_executor(),
        [&]() -> Net::awaitable<void>
        {
            Done = ([&](Prism::IoResult Result)
            {
                OperationFailure = Result.Failure;
                return Result.Bytes;
            })(co_await TransportObject.WriteExact(IoBuffer));
        },
        Net::detached);
    Loop.run();

    EXPECT_EQ(Done, 0);
    EXPECT_TRUE(OperationFailure.Failed());
    EXPECT_EQ(OperationFailure.Native, std::make_error_code(std::errc::io_error));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner2));
}

TEST(CoreTransmission, AsyncWriteBrokenPipe)
{
    // 对端关闭：写返回 0 → 映射为 broken_pipe
    Net::io_context Loop;
    auto TransportOwner1 = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportOwner1;
    TransportObject.SetWriteZero(true);
    const std::byte IoBuffer[8]{};
    Prism::Fault::Failure OperationFailure;
    std::size_t Done = 0;

    Net::co_spawn(
        Loop.get_executor(),
        [&]() -> Net::awaitable<void>
        {
            Done = ([&](Prism::IoResult Result)
            {
                OperationFailure = Result.Failure;
                return Result.Bytes;
            })(co_await TransportObject.WriteExact(IoBuffer));
        },
        Net::detached);
    Loop.run();

    EXPECT_EQ(Done, 0);
    EXPECT_TRUE(OperationFailure.Failed());
    EXPECT_EQ(OperationFailure.Code, Prism::Fault::Code::WouldBlock);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportOwner1));
}
