/** @file Cancel.cpp @brief 双向中继取消和资源退休测试。 */
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 持有中继取消场景的双端载体、缓冲池和完成通知。 */
    struct Scenario final
    {
        explicit Scenario(Net::any_io_executor Executor)
            : Done(Executor, 1),
              Bytes(std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{4096U, 2U}))
        {
            auto [ClientValue, InboundValue] = Prism::MakeMemoryPair(Executor);
            auto [OutboundValue, UpstreamValue] = Prism::MakeMemoryPair(Executor);
            Client = std::make_shared<Prism::MemStream>(std::move(ClientValue));
            Inbound = std::make_shared<Prism::MemStream>(std::move(InboundValue));
            Outbound = std::make_shared<Prism::MemStream>(std::move(OutboundValue));
            Upstream = std::make_shared<Prism::MemStream>(std::move(UpstreamValue));
        }

        auto CloseAll()
            -> void
        {
            (void)Client->Close();
            (void)Inbound->Close();
            (void)Outbound->Close();
            (void)Upstream->Close();
        }

        Prism::SharedIoCarrier Client, Inbound, Outbound, Upstream;
        Signal Done;
        Net::cancellation_signal Cancellation;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        Prism::Network::Relay::Result Result;
        std::exception_ptr Error;
        bool RelayFinished{false};
        bool TimedOut{false};
    };

    /**
     * @brief 双向交换字节后取消中继并排空测试端点。
     * @param State 共享持有的场景状态。
     * @return 等待交换、中继完成和端点排空。
     */
    auto ExchangeAndCancel(std::shared_ptr<Scenario> State)
        -> Net::awaitable<void>
    {
        const std::array Payload{std::byte{0x5a}};
        std::array<std::byte, 1> Received{};
        EXPECT_FALSE((co_await State->Client->WriteExact(Payload)).Failure.Failed());
        EXPECT_FALSE((co_await State->Upstream->ReadExact(Received)).Failure.Failed());
        EXPECT_EQ(Received, Payload);
        EXPECT_FALSE((co_await State->Upstream->WriteExact(Payload)).Failure.Failed());
        EXPECT_FALSE((co_await State->Client->ReadExact(Received)).Failure.Failed());
        EXPECT_EQ(Received, Payload);
        State->Cancellation.emit(Net::cancellation_type::terminal);
        if (!State->RelayFinished)
            co_await State->Done.async_receive(Net::use_awaitable);
        State->CloseAll();
        EXPECT_TRUE(co_await State->Client->Activity()->Drain());
        EXPECT_TRUE(co_await State->Upstream->Activity()->Drain());
    }

    /**
     * @brief 驱动并检查中继取消场景。
     * @param EnableIdleMonitor 为 true 时设置 30 秒空闲期限，否则禁用空闲监控。
     */
    auto RunCancellationScenario(const bool EnableIdleMonitor)
        -> void
    {
        Net::io_context Io;
        auto State = std::make_shared<Scenario>(Io.get_executor());
        Net::steady_timer Deadline(Io);
        Deadline.expires_after(std::chrono::seconds(3));
        Deadline.async_wait(
            [State](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                State->CloseAll();
            });
        std::chrono::milliseconds IdleTimeout{0};
        if (EnableIdleMonitor)
        {
            IdleTimeout = std::chrono::seconds(30);
        }
        Prism::Network::Relay::Request Request{.Inbound = State->Inbound,
                                               .Outbound = State->Outbound,
                                               .BufferSize = 4096U,
                                               .IdleTimeout = IdleTimeout,
                                               .Bytes = State->Bytes};
        Net::co_spawn(Io, Prism::Network::Relay::Run(std::move(Request)),
                      Net::bind_cancellation_slot(
                          State->Cancellation.slot(),
                          [State](std::exception_ptr Error, Prism::Network::Relay::Result Result)
                          {
                              State->Error = std::move(Error);
                              State->Result = std::move(Result);
                              State->RelayFinished = true;
                              (void)State->Done.try_send(boost::system::error_code{});
                          }));
        Net::co_spawn(Io, ExchangeAndCancel(State),
                      [&Deadline, State](std::exception_ptr Error)
                      {
                          if (Error)
                              State->Error = std::move(Error);
                          (void)Deadline.cancel();
                      });
        Io.run();
        EXPECT_FALSE(State->TimedOut);
        EXPECT_FALSE(State->Error);
        EXPECT_TRUE(State->RelayFinished);
        EXPECT_EQ(State->Result.Failure.Code, Prism::Fault::Code::Canceled)
            << State->Result.Failure.Native.message() << " (" << State->Result.Failure.Native.value()
            << ") directions=" << static_cast<int>(State->Result.DirectionFailure[0].Code) << ","
            << static_cast<int>(State->Result.DirectionFailure[1].Code);
        EXPECT_EQ(State->Result.Total[0], 1U);
        EXPECT_EQ(State->Result.Total[1], 1U);
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);
        EXPECT_TRUE(State->Inbound->Activity()->IsRetired());
        EXPECT_TRUE(State->Outbound->Activity()->IsRetired());
    }

    TEST(StreamRelayCancellation, ActiveBidirectionalRelayReturnsCanceledAndDrains)
    {
        RunCancellationScenario(false);
    }

    TEST(StreamRelayCancellation, IdleMonitorIsCanceledAndDrainedWithRelay)
    {
        RunCancellationScenario(true);
    }
} // namespace
