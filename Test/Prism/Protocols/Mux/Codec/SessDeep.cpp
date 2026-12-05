/**
 * @file SessDeep.cpp
 * @brief 多路复用会话及 Smux、Yamux 帧头测试。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <memory>
#include <string>
#include <vector>

#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Protocols/Mux/Smux/Smux.hpp>
#include <Prism/Protocols/Mux/Yamux/Yamux.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace Smux = Prism::Mux::Smux;
    namespace Yamux = Prism::Mux::Yamux;
    namespace SmuxWire = Prism::Mux::Smux::Detail;
    namespace YamuxWire = Prism::Mux::Yamux::Detail;
    using Prism::Error;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;

    /**
     * @brief 运行测试协程并传播异常。
     * @tparam A 协程的 awaitable 类型。
     * @param Ioc 驱动协程的事件循环。
     * @param Coroutine 按值接收的测试协程。
     * @note 完成回调会停止事件循环，可能留下尚未执行的收尾回调。
     */
    template <typename A>
    auto RunCoro(Net::io_context &Ioc, A Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(Ioc, std::move(Coroutine),
                      [&](std::exception_ptr ErrorValue)
                      {
                          Exception = ErrorValue;
                          Ioc.stop();
                      });
        Ioc.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    auto RunConcurrentStreamReceiver(Smux::Server<> &Server)
        -> Net::awaitable<void>
    {
        for (std::uint32_t Index = 1; Index <= 3; ++Index)
        {
            auto Stream = co_await Server.AcceptStream();
            if (!Stream)
            {
                co_return;
            }
            const auto Expected = "Stream-" + std::to_string(Index) + "-payload";
            std::array<std::byte, 128> Buffer{};
            std::string Received;
            while (Received.size() < Expected.size())
            {
                const auto Read = co_await Stream->ReadSome(std::span<std::byte>(Buffer));
                EXPECT_FALSE(Read.Failure.Failed());
                if (Read.Failure.Failed() || Read.Bytes == 0)
                {
                    break;
                }
                Received.append(reinterpret_cast<const char *>(Buffer.data()), Read.Bytes);
            }
            EXPECT_EQ(Received, Expected);
            (void)Stream->Close();
        }
    }

    auto RunConcurrentStreamSender(Smux::Client<> &Client)
        -> Net::awaitable<void>
    {
        for (std::uint32_t Index = 1; Index <= 3; ++Index)
        {
            auto Stream = co_await Client.OpenStream();
            if (!Stream)
            {
                EXPECT_TRUE(false) << "OpenStream Failed";
                co_await Client.Session()->Close();
                co_return;
            }
            const std::string Payload = "Stream-" + std::to_string(Index) + "-payload";
            const auto PayloadBytes = std::span<const std::byte>(
                reinterpret_cast<const std::byte *>(Payload.data()), Payload.size());
            std::size_t Written = 0;
            while (Written < PayloadBytes.size())
            {
                const auto Write = co_await Stream->WriteSome(PayloadBytes.subspan(Written));
                EXPECT_FALSE(Write.Failure.Failed());
                if (Write.Failure.Failed() || Write.Bytes == 0)
                {
                    co_await Client.Session()->Close();
                    co_return;
                }
                Written += Write.Bytes;
            }
            (void)Stream->Close();
        }
    }

    /**
     * @brief 并发驱动三条 Smux 流的发送和接收。
     * @param Client 借用的客户端，须保持有效至协程结束。
     * @param Server 借用的服务端，须保持有效至协程结束。
     * @return 等待收发协程和两端会话的关闭操作结束。
     */
    auto RunConcurrentStreams(Smux::Client<> &Client,
                              Smux::Server<> &Server)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        co_await (RunConcurrentStreamReceiver(Server) && RunConcurrentStreamSender(Client));
        co_await Client.Session()->Close();
        co_await Server.Session()->Close();
    }

    auto RunClosedSession(Smux::Client<> &Client)
        -> Net::awaitable<void>
    {
        co_await Client.Session()->Close();
        auto Stream = co_await Client.OpenStream();
        EXPECT_FALSE(Stream);
    }

    auto RunFactoryHandshake(
        Smux::Client<> &Client,
        MemStream Local,
        MemStream Peer)
        -> Net::awaitable<void>
    {
        auto PeerOwner = std::make_shared<MemStream>(std::move(Peer));
        const auto PeerClose = PeerOwner->Close();
        EXPECT_TRUE(PeerClose);
        if (!Client.Connect(std::make_shared<MemStream>(std::move(Local))))
        {
            EXPECT_TRUE(false) << "Connect Failed";
            co_return;
        }
        const auto PeerActivity = PeerOwner->Activity();
        EXPECT_TRUE(PeerActivity);
        if (!PeerActivity)
        {
            co_await Client.Session()->Close();
            co_return;
        }
        const auto PeerDrained = co_await PeerActivity->Drain();
        EXPECT_TRUE(PeerDrained);
        const auto Drained = co_await Client.Session()->Tasks()->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_FALSE(Client.IsOpen());
        co_await Client.Session()->Close();
    }

    // ── 1. 多流并发数据完整性 ──

    TEST(MuxSessionDeep, ConcurrentStreamsDataIntegrity)
    {
        Net::io_context ioc;
        Smux::Client cl;
        Smux::Server sv;
        auto [a, b] = MakeMemoryPair(ioc.get_executor());
        ASSERT_TRUE(cl.Connect(std::make_shared<MemStream>(std::move(a))));
        ASSERT_TRUE(sv.Accept(std::make_shared<MemStream>(std::move(b))));

        RunCoro(ioc, RunConcurrentStreams(cl, sv));
    }

    // ── 2. 会话关闭后操作 ──

    TEST(MuxSessionDeep, ClosedSessionOpsFail)
    {
        Net::io_context ioc;
        Smux::Client cl;
        auto [a, b] = MakeMemoryPair(ioc.get_executor());
        ASSERT_TRUE(cl.Connect(std::make_shared<MemStream>(std::move(a))));

        RunCoro(ioc, RunClosedSession(cl));
     }

    // ── 3. 对端关闭后会话自动关闭 ──

    TEST(MuxSessionDeep, FactoryHandshakeFail)
    {
        Net::io_context ioc;
        Smux::Client cl;
        auto [a, b] = MakeMemoryPair(ioc.get_executor());
        RunCoro(ioc, RunFactoryHandshake(cl, std::move(a), std::move(b)));
     }

    // ── 4. smux 帧头构建/解析 ──

    TEST(MuxSessionDeep, SmuxHeaderBuildParse)
    {
        Smux::FrameHeader hdr;
        hdr.cmd = Smux::Command::Push;
        hdr.StreamId = 7;
        const std::array<std::uint8_t, 2> payload{0xAA, 0xBB};
        auto Frame = SmuxWire::Build(hdr, payload);
        Smux::FrameHeader out;
        EXPECT_EQ(SmuxWire::ParseHeader(Frame, out), Error::None);
        EXPECT_EQ(out.cmd, Smux::Command::Push);
        EXPECT_EQ(out.StreamId, 7U);
    }

    // ── 5. yamux 帧头构建/解析 ──

    TEST(MuxSessionDeep, YamuxHeaderBuildParse)
    {
        Yamux::FrameHeader hdr;
        hdr.version = 0;
        hdr.Type = Yamux::MessageType::Data;
        hdr.flag = Yamux::Flags::None;
        hdr.StreamId = 9;
        const std::array<std::uint8_t, 3> payload{1, 2, 3};
        auto Frame = YamuxWire::Build(hdr, payload);
        Yamux::FrameHeader out;
        EXPECT_EQ(YamuxWire::ParseHeader(Frame, out), Error::None);
        EXPECT_EQ(out.Type, Yamux::MessageType::Data);
        EXPECT_EQ(out.StreamId, 9U);
    }

    // ── 6. h2mux 帧头构建/解析 ──

} // namespace
