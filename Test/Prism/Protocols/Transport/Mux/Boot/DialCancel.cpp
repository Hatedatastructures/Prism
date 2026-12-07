/**
 * @file DialCancel.cpp
 * @brief 验证 Mux root 关闭会取消尚未完成的 child Egress 拨号。
 */

#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>

#include <boost/asio/awaitable.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <TestSupport/Fixtures/Stream/MuxRoot.hpp>
#include <vector>

namespace
{
    namespace F = Prism::Testing::MuxRoot;
    namespace Net = boost::asio;
    using Smux = Prism::Mux::Smux::Client<>;

    auto RunPendingDialCancellation(std::shared_ptr<F::State> State)
        -> Net::awaitable<void>
    {
        State->HoldDial = true;
        const auto Peer = co_await F::Start(State);
        const auto Client = co_await F::Connect<Smux>(Peer, Prism::Mux::Mode::Smux);
        auto Stream = co_await Client->OpenStream();
        EXPECT_TRUE(Stream);
        if (!Stream)
            co_return;

        const auto Port = State->Acceptor.local_endpoint().port();
        const std::vector<std::byte> Request{std::byte{0}, std::byte{0}, std::byte{1}, std::byte{127},
            std::byte{0}, std::byte{0}, std::byte{1}, std::byte{static_cast<std::uint8_t>(Port >> 8U)},
            std::byte{static_cast<std::uint8_t>(Port)}};
        const auto Written = co_await Stream->WriteExact(Request);
        EXPECT_TRUE(Written.Failure.Succeeded());

        EXPECT_TRUE(co_await F::Wait(State->DialStarted));
        EXPECT_EQ(State->Dials, 1U);
        Peer->Root->Close();
        EXPECT_TRUE(co_await F::Wait(Peer->Done));
        EXPECT_TRUE(State->DialCanceled);
        co_await F::Finish(State);
    }
} // namespace

TEST(MuxService, RootCloseCancelsPendingEgressDial)
{
    F::Scenario(Prism::Mux::Mode::Smux,
        [](const auto State) -> Net::awaitable<void> { co_await RunPendingDialCancellation(State); });
}
