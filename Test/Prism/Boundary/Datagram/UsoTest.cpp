/** @file UsoTest.cpp @brief UDP 小包、大包及空包批量发送的真实 socket 回归。 */
#include <Prism/Boundary/Datagram/Listener.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 持有批量发送测试的监听器、接收端及结果。 */
    struct UsoFixture final
    {
        /**
         * @brief 在指定执行器上创建监听器和接收套接字。
         * @param Executor 按值接收的执行器。
         */
        explicit UsoFixture(const Net::any_io_executor Executor)
            : Listener(std::make_shared<Prism::Boundary::DatagramListener>(Executor)), Receiver(Executor)
        {
        }

        /** @brief 批量发送测试使用的监听器。 */
        std::shared_ptr<Prism::Boundary::DatagramListener> Listener;
        /** @brief 接收批量数据报的套接字。 */
        Net::ip::udp::socket Receiver;
        /** @brief 监听器启动结果是否为成功。 */
        bool Started{false};
        /** @brief 监听器排空结果的完成标志。 */
        bool Drained{false};
        /** @brief 已核对长度和内容的数据报数量。 */
        std::size_t Verified{0};
        /** @brief 保存测试流程中遇到的错误。 */
        boost::system::error_code Error;
    };

    /**
     * @brief 构造包含不同长度及空包的测试数据报。
     * @return 按测试顺序生成的各数据报字节。
     */
    [[nodiscard]] auto MakePayloads()
        -> std::vector<std::vector<std::byte>>
    {
        constexpr std::array<std::size_t, 13> Sizes{30, 30, 30, 30, 8, 8, 31, 31, 0, 1200, 1200, 1, 1};
        std::vector<std::vector<std::byte>> Payloads;
        for (std::size_t Index = 0; Index < Sizes.size(); ++Index)
        {
            Payloads.emplace_back(Sizes[Index], static_cast<std::byte>(Index + 1U));
        }
        return Payloads;
    }

    /**
     * @brief 启动监听器并发送、接收和核对一批数据报。
     * @param Fixture 按值保活的非空测试夹具。
     * @return 等待本轮操作及适用的监听器停止、排空尝试结束；结果保存在夹具中。
     */
    auto RunBatch(const std::shared_ptr<UsoFixture> Fixture)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Fixture->Receiver.open(Net::ip::udp::v4(), Fixture->Error);
        if (Fixture->Error)
            co_return;
        Fixture->Receiver.bind({Net::ip::address_v4::loopback(), 0}, Fixture->Error);
        if (Fixture->Error)
            co_return;
        const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
        const auto Started =
            co_await Fixture->Listener->Start({{Net::ip::address_v4::loopback(), 0},
                                               Classifier,
                                               [](const Prism::Boundary::BoundaryPacketView&) noexcept {},
                                               {}});
        Fixture->Started = Started.Succeeded();
        if (!Fixture->Started)
        {
            Fixture->Error = Started.Error;
            co_return;
        }
        const auto Sender = Fixture->Listener->SharedSender();
        if (!Sender)
        {
            Fixture->Error = Net::error::operation_aborted;
            Fixture->Listener->Stop({});
            (void)co_await Fixture->Listener->Drain();
            co_return;
        }
        const auto Payloads = MakePayloads();
        std::vector<std::span<const std::byte>> Views;
        for (const auto& Payload : Payloads)
            Views.emplace_back(Payload.data(), Payload.size());
        const auto Results = co_await Sender->SendBatch(Views, Fixture->Receiver.local_endpoint());
        if (Results.size() != Payloads.size() ||
            std::any_of(Results.begin(), Results.end(), [](const auto Value) { return !!Value; }))
        {
            Fixture->Error = Net::error::operation_aborted;
        }
        else
        {
            std::array<std::byte, 2048> Buffer{};
            for (const auto& Payload : Payloads)
            {
                const auto Size = co_await Fixture->Receiver.async_receive(
                    Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Fixture->Error));
                if (Fixture->Error || Size != Payload.size() ||
                    !std::equal(Payload.begin(), Payload.end(), Buffer.begin()))
                {
                    if (!Fixture->Error)
                        Fixture->Error = Net::error::message_size;
                    break;
                }
                ++Fixture->Verified;
            }
        }
        Fixture->Listener->Stop({});
        Fixture->Drained = (co_await Fixture->Listener->Drain()).Completed;
        Fixture->Receiver.close();
        (void)Executor;
    }

    TEST(PrismDatagramListener, MixedSmallLargeAndEmptyBatchPreservesDatagramBoundaries)
    {
        Net::io_context Io;
        const auto Fixture = std::make_shared<UsoFixture>(Io.get_executor());
        Net::steady_timer Watchdog(Io, std::chrono::seconds(5));
        bool TimedOut = false;
        std::exception_ptr Failure;
        Watchdog.async_wait(
            [&](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    TimedOut = true;
                    Fixture->Listener->Stop({});
                    boost::system::error_code Ignored;
                    Fixture->Receiver.close(Ignored);
                }
            });
        Net::co_spawn(Io, RunBatch(Fixture),
                      [&](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          (void)Watchdog.cancel();
                      });
        Io.run();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Fixture->Started);
        EXPECT_FALSE(Fixture->Error);
        EXPECT_EQ(Fixture->Verified, 13U);
        EXPECT_TRUE(Fixture->Drained);
    }
} // namespace
