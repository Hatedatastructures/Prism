/** @file SlotCase.hpp @brief 取消槽重用的连接器测试场景。 */
#pragma once

#include "Decorate.hpp"
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <TestSupport/Fixtures/Transport.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/cancellation_type.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <memory>
#include <utility>

namespace
{
    /** @brief 首次 scatter 回调内使用同一取消槽发起第二次真实读取。 */
    struct SlotCase final
    {
        /**
         * @brief 创建取消槽重用场景。
         * @param Executor 读取完成通知和取消投递使用的执行器。
         * @param Value 借用的连接器，须活到场景回调结束。
         */
        explicit SlotCase(Net::any_io_executor Executor, Prism::Transport::Connector& Value)
            : Adapter(Value), Domain(std::move(Executor)), Done(Domain, 1)
        {
        }

        /**
         * @brief 记录第二次读取的完成结果并通知等待者。
         * @param Error 第二次读取交付的错误码。
         * @param Bytes 第二次读取交付的字节数。
         */
        auto FinishSecond(const boost::system::error_code Error, const std::size_t Bytes)
            -> void
        {
            SecondError = Error;
            SecondBytes = Bytes;
            ++SecondCalls;
            (void)Done.try_send(boost::system::error_code{});
        }

        /**
         * @brief 记录首次读取结果，复用取消槽启动第二次读取并投递取消。
         * @param Error 首次读取交付的错误码。
         * @param Bytes 首次读取交付的字节数。
         */
        auto StartSecond(const boost::system::error_code Error, const std::size_t Bytes)
            -> void
        {
            FirstError = Error;
            FirstBytes = Bytes;
            ++FirstCalls;
            Adapter.async_read_some(
                Net::buffer(Second),
                Net::bind_cancellation_slot(Signal.slot(),
                                            [this](boost::system::error_code Value, const std::size_t Size)
                                            { FinishSecond(Value, Size); }));
            Net::post(Domain, [this] { Signal.emit(Net::cancellation_type::partial); });
        }

        /** @brief 两次读取使用的借用连接器。 */
        Prism::Transport::Connector& Adapter;
        /** @brief 投递取消和驱动完成通知的执行器。 */
        Net::any_io_executor Domain;
        /** @brief 第二次读取结束时发送通知的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Done;
        /** @brief 由两次读取依次使用的取消信号。 */
        Net::cancellation_signal Signal;
        /** @brief 首次分散读取使用的缓冲。 */
        std::array<std::byte, 2> First{};
        /** @brief 第二次读取使用的缓冲。 */
        std::array<std::byte, 1> Second{};
        /** @brief 首次读取交付的错误码。 */
        boost::system::error_code FirstError;
        /** @brief 第二次读取交付的错误码。 */
        boost::system::error_code SecondError;
        /** @brief 首次读取交付的字节数。 */
        std::size_t FirstBytes{0};
        /** @brief 第二次读取交付的字节数。 */
        std::size_t SecondBytes{1};
        /** @brief 首次读取完成回调的调用次数。 */
        std::size_t FirstCalls{0};
        /** @brief 第二次读取完成回调的调用次数。 */
        std::size_t SecondCalls{0};
    };

    /**
     * @brief 验证首次读取回调复用取消槽，并在取消后保留 socket 数据。
     * @return 等待两次读取、数据检查及连接清理完成。
     */
    auto RunReusedCancellationSlot()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Peer(Executor);
        co_await Peer.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Carrier =
            std::make_shared<Prism::Transport::Reliable>(co_await Acceptor.async_accept(Net::use_awaitable));
        Prism::Transport::Connector Adapter(Carrier);
        SlotCase State(Executor, Adapter);
        const std::array Initial{std::byte{0x5A}};
        co_await Net::async_write(Peer, Net::buffer(Initial), Net::use_awaitable);
        const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(State.First.data(), 1U),
                                                         Net::buffer(State.First.data() + 1U, 1U)};
        Adapter.async_read_some(
            Buffers,
            Net::bind_cancellation_slot(State.Signal.slot(),
                                        [&State](boost::system::error_code Error, const std::size_t Bytes)
                                        { State.StartSecond(Error, Bytes); }));
        EXPECT_EQ(State.FirstCalls, 0U);
        bool TimedOut = false;
        Net::experimental::channel<void(boost::system::error_code)> TimerDone(Executor, 1);
        Net::steady_timer Watchdog(Executor, std::chrono::seconds(5));
        Watchdog.async_wait(
            [Carrier, &TimedOut, &TimerDone](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    TimedOut = true;
                    EXPECT_TRUE(Carrier->Cancel());
                }
                (void)TimerDone.try_send(boost::system::error_code{});
            });
        co_await State.Done.async_receive(Net::use_awaitable);
        (void)Watchdog.cancel();
        co_await TimerDone.async_receive(Net::use_awaitable);
        EXPECT_FALSE(TimedOut);
        EXPECT_EQ(State.FirstCalls, 1U);
        EXPECT_FALSE(State.FirstError);
        EXPECT_EQ(State.FirstBytes, 1U);
        EXPECT_EQ(State.First[0], Initial.front());
        EXPECT_EQ(State.SecondCalls, 1U);
        EXPECT_EQ(State.SecondError, Net::error::operation_aborted);
        EXPECT_EQ(State.SecondBytes, 0U);
        const std::array Sentinel{std::byte{0xA7}};
        co_await Net::async_write(Peer, Net::buffer(Sentinel), Net::use_awaitable);
        std::array<std::byte, 1> Remaining{};
        const auto Read = co_await Carrier->ReadExact(Remaining);
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Sentinel.size());
        EXPECT_EQ(Remaining, Sentinel);
        Prism::Testing::ExpectFixtureCloseReceipt(co_await Prism::Testing::CloseFixture(Carrier));
        boost::system::error_code Error;
        Peer.close(Error);
        Acceptor.close(Error);
    }
} // namespace
