/** @file ExpiryTest.cpp @brief 活跃回包不得延长在途解析期限。 */
#include <Prism/Network/HostText.hpp>
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Assoc.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <memory>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Xudp = Prism::Vless::Xudp;
    using Udp = Net::ip::udp;

    /** @brief 持有阻塞解析、活跃脉冲和关联任务的测试状态。 */
    struct DeadlineFixture final
    {
        /**
         * @brief 创建测试载体、根状态和数据报关联。
         * @param Executor 驱动计时器和测试载体的执行器。
         */
        explicit DeadlineFixture(Net::any_io_executor Executor)
            : ResolverTimer(Executor), Pulse(Executor), Started(Executor, 1), Finished(Executor, 2)
        {
            auto Pair = Prism::MakeMemoryPair(Executor);
            Client = std::make_shared<Prism::MemStream>(std::move(Pair.first));
            Carrier = std::make_shared<Prism::MemStream>(std::move(Pair.second));
            Prism::Contract::DatagramServices Services;
            Services.IdleTimeout = std::chrono::milliseconds(50);
            Root = std::make_shared<Xudp::State>(Carrier, Prism::Protocols::DatagramBinding{Services, {}},
                nullptr);
            Assoc = std::make_shared<Xudp::Association>(Root->Executor, Root->Children->CreateChild(),
                Root->Failure);
        }

        Net::steady_timer ResolverTimer, Pulse;
        Net::experimental::channel<void(boost::system::error_code)> Started;
        Net::experimental::channel<void(boost::system::error_code)> Finished;
        std::shared_ptr<Prism::MemStream> Client, Carrier;
        std::shared_ptr<Xudp::State> Root;
        std::shared_ptr<Xudp::Association> Assoc;
        std::exception_ptr Failure;
        bool ResolverCanceled{false};
        bool TimeoutBeforePulsesStopped{false};
        std::size_t Pulses{0U};
    };

    /**
     * @brief 等待解析计时器被取消，并记录是否因取消结束。
     * @param State 共享持有的测试状态。
     * @return 等待计时器结束后返回其对应的失败值。
     */
    auto ResolveBlocked(std::shared_ptr<DeadlineFixture> State)
        -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>>
    {
        State->ResolverTimer.expires_after(std::chrono::hours(1));
        (void)State->Started.try_send(boost::system::error_code{});
        boost::system::error_code Error;
        co_await State->ResolverTimer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        State->ResolverCanceled = Error == Net::error::operation_aborted;
        co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
    }

    /**
     * @brief 在解析阻塞时触发活跃脉冲，等待关联任务退出并排空载体。
     * @param State 共享持有的测试状态。
     * @return 等待两项关联任务及载体排空结束。
     */
    auto DriveDeadline(std::shared_ptr<DeadlineFixture> State)
        -> Net::awaitable<void>
    {
        const auto Weak = std::weak_ptr<DeadlineFixture>(State);
        State->Root->Services.Resolve = [Weak](Prism::Network::Target)
        { return ResolveBlocked(Weak.lock()); };
        const auto Done = [State](std::exception_ptr Error)
        {
            if (Error)
                State->Failure = std::move(Error);
            (void)State->Finished.try_send(boost::system::error_code{});
        };
        Net::co_spawn(State->Root->Executor, Xudp::RunWorker(State->Root, State->Assoc), Done);
        Net::co_spawn(State->Root->Executor, Xudp::Idle(State->Root, State->Assoc), Done);
        Xudp::Frame Packet;
        Packet.HasTarget = true;
        Packet.Target.Host = *Prism::Network::ParseHost("example.test");
        Packet.Target.Port = 53U;
        EXPECT_TRUE(State->Assoc->Incoming.try_send(boost::system::error_code{}, std::move(Packet)));
        co_await State->Started.async_receive(Net::use_awaitable);
        for (std::size_t Index = 0U; Index < 12U && !State->Assoc->Closed.load(); ++Index)
        {
            State->Pulse.expires_after(std::chrono::milliseconds(10));
            co_await State->Pulse.async_wait(Net::use_awaitable);
            if (State->Assoc->Closed.load())
                break;
            Xudp::Touch(State->Root, State->Assoc);
            ++State->Pulses;
        }
        State->TimeoutBeforePulsesStopped =
            State->Assoc->Closed.load() && State->Root->Failure->First.Code == Prism::Fault::Code::Timeout;
        State->Assoc->Cancel();
        co_await State->Finished.async_receive(Net::use_awaitable);
        co_await State->Finished.async_receive(Net::use_awaitable);
        EXPECT_TRUE(State->Client->Close());
        EXPECT_TRUE(State->Carrier->Close());
        EXPECT_TRUE(co_await State->Client->Activity()->Drain());
        EXPECT_TRUE(co_await State->Carrier->Activity()->Drain());
    }
} // namespace

TEST(XudpDeadline, ActiveRepliesDoNotExtendBlockedResolution)
{
    Net::io_context Io;
    auto State = std::make_shared<DeadlineFixture>(Io.get_executor());
    std::exception_ptr Failure;
    Net::co_spawn(State->Root->Executor, DriveDeadline(State),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();
    ASSERT_FALSE(Failure);
    ASSERT_FALSE(State->Failure);
    EXPECT_GE(State->Pulses, 2U);
    EXPECT_TRUE(State->ResolverCanceled);
    EXPECT_TRUE(State->TimeoutBeforePulsesStopped);
}
