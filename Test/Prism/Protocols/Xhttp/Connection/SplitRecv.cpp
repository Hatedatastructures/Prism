/**
 * @file SplitRecv.cpp
 * @brief XHTTP Split 待读缓冲直接接收与顺序测试。
 */

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Xhttp/Detail/Split/SplitIo.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <system_error>

namespace
{
    namespace Net = boost::asio;
    namespace Xhttp = Prism::Xhttp;

    using Byte = std::byte;
    using CompletionSignal = Net::experimental::channel<void(boost::system::error_code)>;
    using Transport = Xhttp::Detail::SplitIo;

    /** @brief 保存一次读取的缓冲、错误和完成状态。 */
    struct ReadResult final
    {
        std::array<Byte, 2> Buffer{};
        std::error_code ErrorCode;
        bool Completed{false};
    };

    /** @brief 持有被测传输和连续三次读取的观察结果。 */
    struct PendingReadScenario final
    {
        std::shared_ptr<Transport> Split;
        std::shared_ptr<ReadResult> First;
        std::shared_ptr<ReadResult> Second;
        std::shared_ptr<ReadResult> Third;
    };

    auto DiscardWrite(std::span<const Byte>)
        -> Net::awaitable<Transport::WriteResult>
    {
        co_return Transport::WriteResult{};
    }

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

    auto ReadOnce(const std::shared_ptr<Transport>& Split, const std::shared_ptr<ReadResult>& Result)
        -> Net::awaitable<void>
    {
        const auto Read = co_await Split->ReadSome(Result->Buffer);
        Result->ErrorCode = Prism::Fault::ToNative(Read.Failure);
        Result->Completed = true;
        co_return;
    }

    /**
     * @brief 验证挂起读取与后续排队数据的交付顺序。
     * @param Scenario 按值持有传输和结果位置。
     * @return 等待读取断言结束。
     */
    auto RunPendingReadOrder(PendingReadScenario Scenario)
        -> Net::awaitable<void>
    {
        auto Done = std::make_shared<CompletionSignal>(Scenario.Split->Executor(), 1);
        Net::co_spawn(Scenario.Split->Executor(), ReadOnce(Scenario.Split, Scenario.First),
                      [Done](std::exception_ptr) { (void)Done->try_send(boost::system::error_code{}); });
        co_await Net::post(Scenario.Split->Executor(), Net::use_awaitable);
        EXPECT_FALSE(Scenario.First->Completed);

        const std::array<Byte, 4> DirectAndRemainder{Byte{'a'}, Byte{'b'}, Byte{'c'}, Byte{'d'}};
        const std::array<Byte, 2> QueuedAfterDirect{Byte{'e'}, Byte{'f'}};
        Scenario.Split->Push(DirectAndRemainder);
        Scenario.Split->Push(QueuedAfterDirect);
        co_await Done->async_receive(Net::use_awaitable);

        EXPECT_FALSE(Scenario.First->ErrorCode);
        EXPECT_EQ(Scenario.First->Buffer, (std::array<Byte, 2>{Byte{'a'}, Byte{'b'}}));
        co_await ReadOnce(Scenario.Split, Scenario.Second);
        EXPECT_FALSE(Scenario.Second->ErrorCode);
        EXPECT_EQ(Scenario.Second->Buffer, (std::array<Byte, 2>{Byte{'c'}, Byte{'d'}}));
        co_await ReadOnce(Scenario.Split, Scenario.Third);
        EXPECT_FALSE(Scenario.Third->ErrorCode);
        EXPECT_EQ(Scenario.Third->Buffer, (std::array<Byte, 2>{Byte{'e'}, Byte{'f'}}));
    }
} // namespace

TEST(XhttpSplitDirectReceive, PendingReadUsesDirectDeliveryAndPreservesOrder)
{
    Net::io_context IoContext;
    const auto Split = std::make_shared<Transport>(IoContext.get_executor(), Transport::WriteCb(DiscardWrite),
                                                   Transport::CloseCb{});
    RunCoroutine(IoContext,
                 RunPendingReadOrder(PendingReadScenario{Split, std::make_shared<ReadResult>(),
                                                         std::make_shared<ReadResult>(),
                                                         std::make_shared<ReadResult>()}));
}
