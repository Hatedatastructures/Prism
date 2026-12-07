/** @file AcceptProp.cpp @brief 并发接流各领一次 OPEN，关闭唤醒剩余等待者。 */
#include <Prism/Protocols/Transport/Mux/Yamux/Yamux.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include "../Session/SessKit.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Kit = Prism::Testing::MuxSession;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Results = Net::experimental::channel<void(boost::system::error_code, std::uint32_t)>;

    template <class Codec>
    auto Accept(std::shared_ptr<Prism::Mux::Session<Codec>> Session, Signal& Started)
        -> Net::awaitable<std::uint32_t>
    {
        EXPECT_TRUE(Started.try_send(boost::system::error_code{}));
        const auto Stream = co_await Session->AcceptStream();
        if (Stream)
            co_return Stream->Id();
        co_return 0;
    }

    template <class Codec>
    auto CheckWaiters(Kit::SessionFixture<Codec>& Fixture, std::size_t Waiters, std::size_t Opened)
        -> Net::awaitable<void>
    {
        const auto Executor = Fixture.Session->Executor();
        Signal Started(Executor, Waiters);
        Results Done(Executor, Waiters);
        for (std::size_t Index = 0; Index < Waiters; ++Index)
        {
            Net::co_spawn(Executor, Accept(Fixture.Session, Started),
                [&Done](std::exception_ptr Failure, std::uint32_t Id)
                {
                    EXPECT_FALSE(Failure) << "another accept or a session close cancelled the waiter";
                    EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Id));
                });
        }
        for (std::size_t Index = 0; Index < Waiters; ++Index)
            co_await Started.async_receive(Net::use_awaitable);

        std::vector<std::uint32_t> Expected;
        for (std::uint32_t Index = 0; Index < Opened; ++Index)
        {
            const auto Id = 2U * Index + 1U;
            const auto Frame = Codec::BuildOpen(Id);
            const auto Written = co_await Fixture.Peer->WriteExact(std::as_bytes(std::span(Frame)));
            Kit::ExpectIoSuccess(Written, Frame.size());
            Expected.push_back(Id);
        }
        std::vector<std::uint32_t> Delivered;
        for (std::size_t Index = 0; Index < Opened; ++Index)
            Delivered.push_back(co_await Done.async_receive(Net::use_awaitable));
        std::ranges::sort(Delivered);
        EXPECT_EQ(Delivered, Expected);

        const auto Closed = co_await Fixture.Session->Close();
        EXPECT_TRUE(Closed);
        for (std::size_t Index = Opened; Index < Waiters; ++Index)
        {
            const auto Id = co_await Done.async_receive(Net::use_awaitable);
            EXPECT_EQ(Id, 0U);
        }
        EXPECT_FALSE(co_await Fixture.Session->AcceptStream());
    }

    template <class Codec>
    auto RunCase(std::size_t Waiters, std::size_t Opened)
        -> void
    {
        SCOPED_TRACE(::testing::Message() << "waiters=" << Waiters << " opened=" << Opened);
        Net::io_context Context;
        auto [Local, Remote] = Prism::MakeMemoryPair(Context.get_executor());
        auto Raw = std::make_shared<Prism::MemStream>(std::move(Local));
        auto Peer = std::make_shared<Prism::MemStream>(std::move(Remote));
        Prism::Mux::SessionOptions Options;
        Options.Role = Prism::Mux::Role::Server;
        Kit::SessionFixture<Codec> Fixture{Prism::Mux::Session<Codec>::Create(Raw, Options), Raw, Peer};
        ASSERT_TRUE(Fixture.Session);
        Kit::RunJoinedCoro(Context, CheckWaiters(Fixture, Waiters, Opened),
            [&Fixture] { return Kit::DrainSessionFixture(Fixture); });
    }

    TEST(MuxAccept, ConcurrentOpensReachDistinctWaiters)
    {
        for (std::size_t Count = 1; Count <= 4; ++Count)
        {
            RunCase<Prism::Mux::Smux::Detail::Codec>(Count, Count);
            RunCase<Prism::Mux::Yamux::Detail::Codec>(Count, Count);
        }
    }

    TEST(MuxAccept, CloseReleasesEveryRemainingWaiter)
    {
        for (std::size_t Count = 1; Count <= 4; ++Count)
        {
            for (std::size_t Opened = 0; Opened < Count; ++Opened)
            {
                RunCase<Prism::Mux::Smux::Detail::Codec>(Count, Opened);
                RunCase<Prism::Mux::Yamux::Detail::Codec>(Count, Opened);
            }
        }
    }
} // namespace
