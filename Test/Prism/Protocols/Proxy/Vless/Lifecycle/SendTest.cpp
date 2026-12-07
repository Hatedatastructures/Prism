/** @file SendTest.cpp @brief XUDP 字面地址发送的完成与数据报边界。 */
#include <Prism/Protocols/Proxy/Vless/XudpDetail/Assoc.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Xudp = Prism::Vless::Xudp;
    using Udp = Net::ip::udp;

    /** @brief 持有一次 XUDP 发送场景的关联、接收端和观测结果。 */
    struct SendScenario final
    {
        /**
         * @brief 以指定根状态创建数据报关联及本机接收端。
         * @param RootValue 测试使用的共享根状态。
         */
        explicit SendScenario(std::shared_ptr<Xudp::State> RootValue)
            : Root(std::move(RootValue)),
              Peer(std::make_shared<Xudp::Association>(Root->Executor, Root->Children, Root->Failure)),
              Target(Root->Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              Done(Root->Executor, 1)
        {
        }

        std::shared_ptr<Xudp::State> Root;
        std::shared_ptr<Xudp::Association> Peer;
        Udp::socket Target;
        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::exception_ptr Failure;
        Prism::Fault::Code Status{Prism::Fault::Code::Unset};
        std::array<std::uint8_t, 3> Received{};
        std::vector<std::uint8_t> Payload{1U, 2U, 3U};
        std::size_t ReceivedBytes{0U};
        bool Returned{false};
        bool ReturnedBeforeYield{false};

        /**
         * @brief 检查发送协程和协议状态。
         * @return 无异常且发送成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Succeeded() const noexcept
            -> bool
        {
            return !Failure && Status == Prism::Fault::Code::Success;
        }
    };

    /**
     * @brief 发送一个帧并记录发送协程是否返回。
     * @param Scenario 共享持有的测试状态。
     * @param Packet 要发送的帧。
     * @return 等待发送尝试结束。
     */
    auto SendOne(std::shared_ptr<SendScenario> Scenario, Xudp::Frame Packet)
        -> Net::awaitable<void>
    {
        Scenario->Status = co_await Xudp::Send(Scenario->Root, Scenario->Peer, std::move(Packet));
        Scenario->Returned = true;
    }

    /**
     * @brief 保存发送协程异常并通知等待者。
     * @param Scenario 持有发送状态的共享句柄。
     * @param Error 协程异常；正常完成时为空。
     */
    auto CompleteSend(const std::shared_ptr<SendScenario>& Scenario, const std::exception_ptr Error)
        -> void
    {
        Scenario->Failure = Error;
        (void)Scenario->Done.try_send(boost::system::error_code{});
    }

    /**
     * @brief 发送帧、按需接收数据报并关闭测试 socket。
     * @param Scenario 共享持有的测试状态。
     * @return 等待发送、接收及 socket 关闭结束。
     */
    auto RunSendScenario(std::shared_ptr<SendScenario> Scenario)
        -> Net::awaitable<void>
    {
        Xudp::Frame Packet;
        Packet.HasTarget = true;
        Packet.Target.Host = Prism::Network::Host(Prism::Network::Ipv4Bytes{{127U, 0U, 0U, 1U}});
        Packet.Target.Port = Scenario->Target.local_endpoint().port();
        Packet.Payload = Scenario->Payload;
        Net::co_spawn(Scenario->Root->Executor, SendOne(Scenario, std::move(Packet)),
            [Scenario](const std::exception_ptr Error) { CompleteSend(Scenario, Error); });
        Scenario->ReturnedBeforeYield = Scenario->Returned;
        co_await Scenario->Done.async_receive(Net::use_awaitable);
        if (Scenario->Succeeded())
        {
            Udp::endpoint Source;
            boost::system::error_code Error;
            Scenario->ReceivedBytes = co_await Scenario->Target.async_receive_from(
                Net::buffer(Scenario->Received), Source, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                Scenario->Failure = std::make_exception_ptr(boost::system::system_error(Error));
        }
        boost::system::error_code Ignored;
        Scenario->Peer->Socket.close(Ignored);
        Scenario->Target.close(Ignored);
    }

    TEST(XudpSend, ReadyLiteralDatagramCompletesBeforeYieldAndKeepsItsBoundary)
    {
        Net::io_context Io;
        auto Pair = Prism::MakeMemoryPair(Io.get_executor());
        auto Input = std::make_shared<Prism::MemStream>(std::move(Pair.second));
        auto Root = std::make_shared<Xudp::State>(Input, Prism::Protocols::DatagramBinding{}, nullptr);
        auto Scenario = std::make_shared<SendScenario>(Root);
        Net::co_spawn(Root->Executor, RunSendScenario(Scenario),
            [Scenario](const std::exception_ptr Error)
            {
                if (Error)
                    Scenario->Failure = Error;
            });
        Io.run();
        ASSERT_FALSE(Scenario->Failure);
        EXPECT_EQ(Scenario->Status, Prism::Fault::Code::Success);
        EXPECT_EQ(Scenario->ReceivedBytes, Scenario->Received.size());
        EXPECT_EQ(Scenario->Received, (std::array<std::uint8_t, 3>{1U, 2U, 3U}));
        EXPECT_TRUE(Scenario->ReturnedBeforeYield);
    }

    TEST(XudpSend, BlockingSocketFallsBackToAsyncWithoutLosingDatagram)
    {
        Net::io_context Io;
        auto Pair = Prism::MakeMemoryPair(Io.get_executor());
        auto Input = std::make_shared<Prism::MemStream>(std::move(Pair.second));
        auto Root = std::make_shared<Xudp::State>(Input, Prism::Protocols::DatagramBinding{}, nullptr);
        auto Scenario = std::make_shared<SendScenario>(Root);
        boost::system::error_code Error;
        Scenario->Peer->Socket.open(Udp::v4(), Error);
        ASSERT_FALSE(Error);
        Scenario->Peer->Socket.bind(Udp::endpoint(Udp::v4(), 0), Error);
        ASSERT_FALSE(Error);
        ASSERT_FALSE(Scenario->Peer->Socket.non_blocking());
        Net::co_spawn(Root->Executor, RunSendScenario(Scenario),
            [Scenario](const std::exception_ptr Failure)
            {
                if (Failure)
                    Scenario->Failure = Failure;
            });
        Io.run();
        ASSERT_FALSE(Scenario->Failure);
        EXPECT_EQ(Scenario->Status, Prism::Fault::Code::Success);
        EXPECT_EQ(Scenario->ReceivedBytes, Scenario->Received.size());
        EXPECT_EQ(Scenario->Received, (std::array<std::uint8_t, 3>{1U, 2U, 3U}));
        EXPECT_FALSE(Scenario->ReturnedBeforeYield);
    }

    TEST(XudpSend, OversizedDatagramPreservesNativeSendFailure)
    {
        Net::io_context Io;
        auto Pair = Prism::MakeMemoryPair(Io.get_executor());
        auto Input = std::make_shared<Prism::MemStream>(std::move(Pair.second));
        auto Root = std::make_shared<Xudp::State>(Input, Prism::Protocols::DatagramBinding{}, nullptr);
        auto Scenario = std::make_shared<SendScenario>(Root);
        Scenario->Payload.resize(65535U, 0xA5U);
        Net::co_spawn(Root->Executor, RunSendScenario(Scenario),
            [Scenario](const std::exception_ptr Failure)
            {
                if (Failure)
                    Scenario->Failure = Failure;
            });
        Io.run();
        ASSERT_FALSE(Scenario->Failure);
        const boost::system::error_code Error = Net::error::message_size;
        const auto Native = static_cast<std::error_code>(Error);
        EXPECT_EQ(Scenario->Status, Prism::Fault::ToCode(Native));
        EXPECT_EQ(Root->Failure->First.Native, Native);
        EXPECT_EQ(Scenario->Peer->Up, 0U);
        EXPECT_EQ(Scenario->ReceivedBytes, 0U);
    }
} // namespace
