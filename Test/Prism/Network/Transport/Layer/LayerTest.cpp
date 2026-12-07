/**
 * @file LayerTest.cpp
 * @brief IoTransport 接口、组合 I/O 与装饰器链的 GoogleTest 行为契约。
 */

#include "Layer.hpp"

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/Detail/IoControl.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/error.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>

#include <atomic>
#include <chrono>
#include <future>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <thread>
#include <vector>

TEST(CoreTransmission, ConceptSatisfied)
{
    // 基类与 mock 均满足 IoTransportLike 概念
    static_assert(Prism::IoTransportLike<Prism::IoTransport>);
    static_assert(Prism::IoTransportLike<LeafTransmission>);
    static_assert(Prism::IoTransportLike<MockTransmission>);
}

TEST(CoreTransmission, TransportTypeLeaf)
{
    // 叶子：NextLayer() 为空 → 默认返回 Tcp
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<LeafTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
    EXPECT_EQ(TransportObject.TransportType(), Prism::IoTransport::Type::Tcp);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, TransportTypeDelegate)
{
    // 装饰器链：委托给底层传输获取真实类型
    Net::io_context Loop;
    auto LeafOwner = std::make_shared<UdpDecorator>(Loop.get_executor());
    auto& Leaf = *LeafOwner;
    auto MidOwner = std::make_shared<MockTransmission>(Loop.get_executor(), &Leaf);
    auto& Mid = *MidOwner;
    auto TopOwner = std::make_shared<MockTransmission>(Loop.get_executor(), &Mid);
    auto& Top = *TopOwner;

    EXPECT_EQ(Leaf.TransportType(), Prism::IoTransport::Type::Udp);
    EXPECT_EQ(Mid.TransportType(), Prism::IoTransport::Type::Udp);
    EXPECT_EQ(Top.TransportType(), Prism::IoTransport::Type::Udp);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TopOwner));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, MidOwner));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, LeafOwner));
}

TEST(CoreTransmission, GetExecutor)
{
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<LeafTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
    // get_executor() 兼容 Asio Executor 概念，委托 Executor()
    EXPECT_EQ(TransportObject.get_executor(), Loop.get_executor());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, NextLayerDefault)
{
    // 基类默认实现：叶子节点返回 nullptr（const 与非 const 版本）
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<LeafTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
    EXPECT_EQ(TransportObject.NextLayer(), nullptr);
    const auto& ConstTransport = TransportObject;
    EXPECT_EQ(ConstTransport.NextLayer(), nullptr);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, LowestLayerSuccess)
{
    // 沿装饰器链导航到链底并转型成功
    Net::io_context Loop;
    auto ThirdEnd = std::make_unique<MockTransmission>(Loop.get_executor());
    auto RightEnd = std::make_unique<MockTransmission>(Loop.get_executor(), ThirdEnd.get());
    auto LeftEnd = std::make_unique<MockTransmission>(Loop.get_executor(), RightEnd.get());

    EXPECT_EQ(LeftEnd->lowest_layer<MockTransmission>(), ThirdEnd.get());
    EXPECT_EQ(LeftEnd->lowest_layer<Prism::IoTransport>(), ThirdEnd.get());

    // const 版本
    const auto* ConstLeft = LeftEnd.get();
    EXPECT_EQ(ConstLeft->lowest_layer<MockTransmission>(), ThirdEnd.get());
    EXPECT_EQ(ConstLeft->lowest_layer<Prism::IoTransport>(), ThirdEnd.get());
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
    auto TransportObjectOwner = std::make_shared<IntermediateTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
    Prism::IoTransport& ref = TransportObject;
    auto ReceivedCount = ref.Release();
    EXPECT_EQ(ReceivedCount, nullptr);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, ReleaseOverride)
{
    // 覆写路径：转移底层传输所有权
    Net::io_context Loop;
    auto Inner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
    TransportObject.SetRelease(Inner);

    auto ReceivedCount = TransportObject.Release();
    EXPECT_EQ(ReceivedCount.get(), Inner.get());
    // 第二次调用：已转移，返回空
    auto Again = TransportObject.Release();
    EXPECT_EQ(Again, nullptr);
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, CloseCancel)
{
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
    const auto Closed = TransportObject.Close();
    Loop.run();
    EXPECT_TRUE(Closed.has_value());
    EXPECT_TRUE(TransportObject.Closed_);
    const auto Canceled = TransportObject.Cancel();
    EXPECT_TRUE(Canceled.has_value());
    const auto Drain = Prism::Testing::DriveDrain(Loop, TransportObjectOwner);
    EXPECT_TRUE(Drain.has_value());
}

TEST(CoreTransmission, AsyncReadFull)
{
    // 单轮读满
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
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
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, AsyncReadChunked)
{
    // 分块读取：多次 async_read_some 直至读满
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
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
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, AsyncReadEof)
{
    // 数据耗尽（EOF）：提前返回已读字节数
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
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
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, AsyncReadError)
{
    // 读取错误：立即返回，不循环
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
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
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, AsyncWriteFull)
{
    // 单轮写满
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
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
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, AsyncWriteChunked)
{
    // 分块写入：多次 async_write_some 直至写满
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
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
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, AsyncWriteError)
{
    // 写入错误：立即返回
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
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
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}

TEST(CoreTransmission, AsyncWriteBrokenPipe)
{
    // 模拟底层写入零字节，检查精确写入返回 WouldBlock。
    Net::io_context Loop;
    auto TransportObjectOwner = std::make_shared<MockTransmission>(Loop.get_executor());
    auto& TransportObject = *TransportObjectOwner;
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
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Loop, TransportObjectOwner));
}
