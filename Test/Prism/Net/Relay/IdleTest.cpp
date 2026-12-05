/** @file IdleTest.cpp @brief 验证双向活动能够延长转发空闲期限。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <span>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /** @brief 保存空闲活动测试的双端载体、缓冲池和交换结果。 */
    struct Scenario final
    {
        Prism::SharedIoCarrier Client;
        Prism::SharedIoCarrier Inbound;
        Prism::SharedIoCarrier Outbound;
        Prism::SharedIoCarrier Upstream;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        Prism::Network::Relay::Result Result;
        bool ExchangeSucceeded{true};
    };

    [[nodiscard]] auto SelectCarrier(const bool Upload, const Prism::SharedIoCarrier& UploadCarrier,
                                     const Prism::SharedIoCarrier& DownloadCarrier)
        -> Prism::SharedIoCarrier
    {
        if (Upload)
        {
            return UploadCarrier;
        }
        return DownloadCarrier;
    }

    /**
     * @brief 在指定方向交换一个字节并记录失败。
     * @param[in,out] State 场景状态，须活到等待结束。
     * @param Upload 为 true 时从客户端发送，否则从上游发送。
     * @return 等待读写完成；失败时将 ExchangeSucceeded 置为 false。
     */
    auto Exchange(Scenario& State, const bool Upload)
        -> Net::awaitable<void>
    {
        const auto Source = SelectCarrier(Upload, State.Client, State.Upstream);
        const auto Destination = SelectCarrier(Upload, State.Upstream, State.Client);
        const std::array Payload{std::byte{0x37}};
        std::array<std::byte, 1> Received{};
        const auto Written = co_await Source->WriteExact(Payload);
        if (Written.Failure.Failed() || Written.Bytes != Payload.size())
        {
            State.ExchangeSucceeded = false;
            co_return;
        }
        const auto Read = co_await Destination->ReadExact(Received);
        if (Read.Failure.Failed() || Read.Bytes != Payload.size() || Received != Payload)
            State.ExchangeSucceeded = false;
    }

    /**
     * @brief 等待下一次测试活动的间隔。
     * @param[in,out] Timer 借用的定时器，须活到等待结束。
     * @return 等待 250 毫秒的定时器完成。
     */
    auto WaitForNextActivity(Net::steady_timer& Timer)
        -> Net::awaitable<void>
    {
        Timer.expires_after(std::chrono::milliseconds(250));
        co_await Timer.async_wait(Net::use_awaitable);
    }

    /**
     * @brief 跨原始空闲期限交替发送数据，再半关闭两端。
     * @param[in,out] State 场景状态，须活到等待结束。
     * @return 等待交换与半关闭结束；任一次交换失败时提前返回。
     */
    auto SendAcrossOriginalDeadline(Scenario& State)
        -> Net::awaitable<void>
    {
        Net::steady_timer Timer(co_await Net::this_coro::executor);
        co_await Exchange(State, true);
        if (!State.ExchangeSucceeded)
            co_return;
        co_await WaitForNextActivity(Timer);
        co_await Exchange(State, false);
        if (!State.ExchangeSucceeded)
            co_return;
        co_await WaitForNextActivity(Timer);
        co_await Exchange(State, true);
        if (!State.ExchangeSucceeded)
            co_return;
        EXPECT_TRUE(co_await State.Client->WriteShutdown());
        EXPECT_TRUE(co_await State.Upstream->WriteShutdown());
    }

    /**
     * @brief 并行运行中继和测试流量，再关闭并排空测试端点。
     * @param[in,out] State 场景状态及结果，须活到等待结束。
     * @return 等待中继、交换和端点清理结束。
     */
    auto RunScenario(Scenario& State)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        State.Result = co_await (Prism::Network::Relay::Run(Prism::Network::Relay::Request{
                                     .Inbound = State.Inbound,
                                     .Outbound = State.Outbound,
                                     .BufferSize = 4096,
                                     .IdleTimeout = std::chrono::milliseconds(400),
                                     .Bytes = State.Bytes}) &&
                                 SendAcrossOriginalDeadline(State));
        EXPECT_TRUE(State.Client->Close());
        EXPECT_TRUE(State.Upstream->Close());
        EXPECT_TRUE(co_await State.Client->Activity()->Drain());
        EXPECT_TRUE(co_await State.Upstream->Activity()->Drain());
    }

    TEST(StreamRelayIdleActivity, BothDirectionsExtendTheDeadline)
    {
        Net::io_context Io;
        auto [Client, Inbound] = Prism::MakeMemoryPair(Io.get_executor());
        auto [Outbound, Upstream] = Prism::MakeMemoryPair(Io.get_executor());
        Scenario State{
            .Client = std::make_shared<Prism::MemStream>(std::move(Client)),
            .Inbound = std::make_shared<Prism::MemStream>(std::move(Inbound)),
            .Outbound = std::make_shared<Prism::MemStream>(std::move(Outbound)),
            .Upstream = std::make_shared<Prism::MemStream>(std::move(Upstream)),
            .Bytes = std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{4096, 2})};
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunScenario(State), [&Failure](std::exception_ptr Error) { Failure = Error; });
        Io.run();
        ASSERT_EQ(Failure, nullptr);
        EXPECT_TRUE(State.ExchangeSucceeded);
        EXPECT_TRUE(State.Result.Failure.Succeeded());
        EXPECT_EQ(State.Result.Total[0], 2u);
        EXPECT_EQ(State.Result.Total[1], 1u);
        EXPECT_EQ(State.Bytes->UsedBytes(), 0u);
    }
} // namespace
