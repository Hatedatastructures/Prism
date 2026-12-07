/** @file CancelTest.cpp @brief AnyTLS relay 取消原因分类回归。 */
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Session/State.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <memory>

TEST(AnytlsSessionCancellation, OnlyPeerFinOrRootStopMakesCancellationExpected)
{
    boost::asio::io_context Io;
    auto Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor());
    Prism::Anytls::Detail::StreamState Stream(Io.get_executor(), Tasks);
    const Prism::Fault::Failure Canceled{Prism::Fault::Code::Canceled};

    EXPECT_TRUE(Stream.IsExpectedRelayCancellation(Canceled, true));
    EXPECT_FALSE(Stream.IsExpectedRelayCancellation(Canceled, false));
    Stream.MarkInputTermination(Prism::Anytls::Detail::StreamState::InputTermination::PeerFin);
    EXPECT_TRUE(Stream.IsExpectedRelayCancellation(Canceled, false));

    Prism::Anytls::Detail::StreamState PeerFinStream(Io.get_executor(), Tasks);
    PeerFinStream.MarkInputTermination(Prism::Anytls::Detail::StreamState::InputTermination::PeerFin);
    EXPECT_TRUE(PeerFinStream.IsExpectedRelayCancellation(Canceled, false));
    EXPECT_FALSE(PeerFinStream.IsExpectedRelayCancellation(
        Prism::Fault::Failure{Prism::Fault::Code::ConnectionReset}, false));
}
