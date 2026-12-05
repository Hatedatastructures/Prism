/**
 * @file FlowTest.cpp
 * @brief Transport Preview 和 Snapshot 行为测试。
 */
#include <gtest/gtest.h>
#include <TestSupport/Fixtures/Transport.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/PreviewIo.hpp>
#include <Prism/Transport/ReplayIo.hpp>

namespace
{
    namespace Net = boost::asio;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;

    /**
     * @brief 驱动协程并向测试线程传播异常。
     * @tparam A 被驱动的协程类型。
     * @param IoContext 驱动协程的事件循环。
     * @param Coroutine 按值移交的协程。
     */
    template <typename A>
    auto RunCoroutine(Net::io_context& IoContext, A Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Coroutine),
                      [&](std::exception_ptr ErrorValue) { Exception = ErrorValue; });
        IoContext.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }

    /**
     * @brief 检查预读数据并关闭测试端点。
     * @param IoContext 提供端点执行器的事件循环，须活到等待结束。
     * @return 等待读取、断言及关闭回执结束。
     */
    auto RunPreviewPreread(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair61 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair61.FirstOwner;
        auto& Remote = *MemoryPair61.SecondOwner;
        (void)Local;
        const std::string Head = "preread";
        auto Preread =
            Prism::Transport::PreviewIo::Create(
                std::make_shared<MemStream>(std::move(Remote)),
                {std::span<const std::byte>(reinterpret_cast<const std::byte*>(Head.data()), Head.size()),
                 Prism::Testing::MakeTransportBytes(),
                 {}})
                .value();
        std::array<std::byte, 16> Buffer{};
        Prism::Fault::Failure ErrorCode;
        const auto Count = ([&](Prism::IoResult Result)
        {
            ErrorCode = Result.Failure;
            return Result.Bytes;
        })(co_await Preread->ReadSome(Buffer));
        EXPECT_EQ(Count, 7u);
        const auto PrereadReceipt = co_await Prism::Testing::CloseFixture(Preread);
        Prism::Testing::ExpectFixtureCloseReceipt(PrereadReceipt);
        const auto LocalReceipt = co_await Prism::Testing::CloseFixture(MemoryPair61.FirstOwner);
        Prism::Testing::ExpectFixtureCloseReceipt(LocalReceipt);
    }

    /**
     * @brief 检查回放载体读取数据并关闭测试端点。
     * @param IoContext 提供端点执行器的事件循环，须活到等待结束。
     * @return 等待读写、断言及关闭回执结束。
     */
    auto RunSnapshotRead(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto MemoryPair60 = Prism::Testing::MakeOwnedTransportPair(IoContext.get_executor());
        auto& Local = *MemoryPair60.FirstOwner;
        auto& Remote = *MemoryPair60.SecondOwner;
        auto Snapshot = Prism::Transport::ReplayIo::Create(
                            std::make_shared<MemStream>(std::move(Remote)),
                            Prism::Transport::ReplayOptions{64U * 1024U, Prism::Transport::ReplayMode::Owned,
                                                            Prism::Testing::MakeTransportBytes()})
                            .value();
        const auto Data = std::string("snap");
        Prism::Fault::Failure ErrorCode;
        (
            [&](Prism::IoResult Result)
            {
                ErrorCode = Result.Failure;
                return Result.Bytes;
            })(
            co_await Local.WriteSome(
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(Data.data()), Data.size())));
        std::array<std::byte, 16> Buffer{};
        const auto Count = ([&](Prism::IoResult Result)
        {
            ErrorCode = Result.Failure;
            return Result.Bytes;
        })(co_await Snapshot->ReadSome(Buffer));
        EXPECT_EQ(Count, 4u);
        const auto SnapshotReceipt = co_await Prism::Testing::CloseFixture(Snapshot);
        Prism::Testing::ExpectFixtureCloseReceipt(SnapshotReceipt);
        const auto LocalReceipt = co_await Prism::Testing::CloseFixture(MemoryPair60.FirstOwner);
        Prism::Testing::ExpectFixtureCloseReceipt(LocalReceipt);
    }
}

TEST(CoreModules, PreviewPreread)
{
    Net::io_context Ioc;
    RunCoroutine(Ioc, RunPreviewPreread(Ioc));
}

TEST(CoreModules, SnapshotRead)
{
    Net::io_context Ioc;
    RunCoroutine(Ioc, RunSnapshotRead(Ioc));
}
