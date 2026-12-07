/** @file SrvCbTest.cpp @brief QUIC server 回调按实例拥有。 */
#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <gtest/gtest.h>

#include <expected>
#include <memory>
#include <string>
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <utility>

TEST(QuicOwnership, ServerCallbacksAreInstanceOwnedAndCloseOnce)
{
    using Server = Prism::Quic::Server;
    using Udp = boost::asio::ip::udp;

    boost::asio::io_context Io;
    auto Socket = std::make_shared<Udp::socket>(Io);
    int FirstClosed = 0;
    int SecondClosed = 0;
    int FirstStreams = 0;
    int SecondStreams = 0;
    int FirstDatagrams = 0;
    int SecondDatagrams = 0;

    Prism::Quic::ServerOptions FirstOptions;
    FirstOptions.Executor = Io.get_executor();
    FirstOptions.Socket = Socket;
    FirstOptions.Sender = Prism::Testing::Quic::MakeSender(Socket);
    FirstOptions.ExternalReceive = true;
    FirstOptions.OnEstablished = [](std::string Alpn)
    {
        EXPECT_TRUE(Alpn.empty());
        return std::expected<void, Prism::Fault::Failure>{};
    };
    FirstOptions.OnStream = [&FirstStreams](Prism::Quic::SharedStreamProvider)
    {
        ++FirstStreams;
        return std::expected<void, Prism::Fault::Failure>{};
    };
    FirstOptions.OnDatagram = [&FirstDatagrams](Prism::Quic::SharedDatagramProvider)
    {
        ++FirstDatagrams;
        return std::expected<void, Prism::Fault::Failure>{};
    };
    FirstOptions.OnClosed = [&FirstClosed] { ++FirstClosed; };

    Prism::Quic::ServerOptions SecondOptions;
    SecondOptions.Executor = Io.get_executor();
    SecondOptions.Socket = Socket;
    SecondOptions.Sender = Prism::Testing::Quic::MakeSender(Socket);
    SecondOptions.ExternalReceive = true;
    SecondOptions.ExpectedAlpn = "h3";
    SecondOptions.OnEstablished = [](std::string Alpn)
    {
        EXPECT_TRUE(Alpn.empty());
        return std::expected<void, Prism::Fault::Failure>{};
    };
    SecondOptions.OnStream = [&SecondStreams](Prism::Quic::SharedStreamProvider)
    {
        ++SecondStreams;
        return std::expected<void, Prism::Fault::Failure>{};
    };
    SecondOptions.OnDatagram = [&SecondDatagrams](Prism::Quic::SharedDatagramProvider)
    {
        ++SecondDatagrams;
        return std::expected<void, Prism::Fault::Failure>{};
    };
    SecondOptions.OnClosed = [&SecondClosed] { ++SecondClosed; };

    auto First = std::make_shared<Server>(std::move(FirstOptions));
    auto Second = std::make_shared<Server>(std::move(SecondOptions));
    First->Start();
    Second->Start();
    First->Close();
    Second->Close();
    Io.run();

    EXPECT_EQ(FirstClosed, 1);
    EXPECT_EQ(SecondClosed, 1);
    EXPECT_EQ(FirstStreams, 0);
    EXPECT_EQ(SecondStreams, 0);
    EXPECT_EQ(FirstDatagrams, 0);
    EXPECT_EQ(SecondDatagrams, 0);
}

TEST(QuicOwnership, ServerOptionsExposeTuicAuthenticationHooks)
{
    Prism::Quic::ServerOptions Options;
    Options.OnUnidirectional = [](Prism::Quic::SharedStreamProvider)
    { return std::expected<void, Prism::Fault::Failure>{}; };
    Options.OnExporter = [](Prism::Quic::ServerOptions::KeyingMaterialExporter Exporter)
    {
        EXPECT_TRUE(static_cast<bool>(Exporter));
        return std::expected<void, Prism::Fault::Failure>{};
    };

    EXPECT_TRUE(static_cast<bool>(Options.OnUnidirectional));
    EXPECT_TRUE(static_cast<bool>(Options.OnExporter));
}
