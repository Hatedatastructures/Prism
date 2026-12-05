/** @file CancelTest.cpp @brief AnyTLS relay 取消原因分类回归。 */
#include <gtest/gtest.h>

#include <Prism/Protocols/Anytls/Detail/Session/State.hpp>
#include <Prism/Lifecycle/Task/TaskReg.hpp>

#include <boost/asio/io_context.hpp>

#include <memory>

TEST(AnytlsSessionCancellation, OnlyPeerFinOrRootStopMakesCancellationExpected)
{
    boost::asio::io_context Io;
    auto Tasks = std::make_shared<Prism::Lifecycle::TaskReg>(Io.get_executor());
    Prism::Anytls::Detail::StreamSt Stream(Io.get_executor(), Tasks);
    const Prism::Fault::Failure Canceled{Prism::Fault::Code::Canceled};

    EXPECT_TRUE(Stream.IsExpectedRelayCancellation(Canceled, true));
    EXPECT_FALSE(Stream.IsExpectedRelayCancellation(Canceled, false));
    Stream.MarkInputTermination(Prism::Anytls::Detail::StreamSt::InputTermination::PeerFin);
    EXPECT_TRUE(Stream.IsExpectedRelayCancellation(Canceled, false));

    Prism::Anytls::Detail::StreamSt PeerFinStream(Io.get_executor(), Tasks);
    PeerFinStream.MarkInputTermination(Prism::Anytls::Detail::StreamSt::InputTermination::PeerFin);
    EXPECT_TRUE(PeerFinStream.IsExpectedRelayCancellation(Canceled, false));
    EXPECT_FALSE(PeerFinStream.IsExpectedRelayCancellation(
        Prism::Fault::Failure{Prism::Fault::Code::ConnectionReset}, false));
}
