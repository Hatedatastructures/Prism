/**
 * @file PortOwner.cpp
 * @brief Operations HTTP listener 的独占端口行为测试。
 */

#include <Prism/Operations/HttpServer.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <utility>

#include "AuthHelp.hpp"

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;
    using Prism::Operations::HttpServer;
    using Prism::Operations::Router;
    using Prism::Testing::OperationsHttp::MakeTestBootstrap;
} // namespace

#if defined(_WIN32)
TEST(OperationsHttpServer, RejectsSecondWindowsListenerOnOccupiedPort)
{
    Net::io_context Io;
    Tcp::acceptor Occupied(Io);
    boost::system::error_code Error;
    Occupied.open(Tcp::v4(), Error);
    ASSERT_FALSE(Error);
    Occupied.set_option(Tcp::acceptor::reuse_address(true), Error);
    ASSERT_FALSE(Error);
    Occupied.bind(Tcp::endpoint(Net::ip::address_v4::loopback(), 0), Error);
    ASSERT_FALSE(Error);
    Occupied.listen(Net::socket_base::max_listen_connections, Error);
    ASSERT_FALSE(Error);

    HttpServer Server(HttpServer::Options{Io.get_executor(), Occupied.local_endpoint(),
                                          Router(Io.get_executor()), std::chrono::milliseconds{5000},
                                          std::chrono::milliseconds{5000}, MakeTestBootstrap()});
    bool Completed = false;
    bool Rejected = false;
    std::exception_ptr Failure;

    Net::co_spawn(
        Io,
        [&]() -> Net::awaitable<void>
        {
            const auto Started = co_await Server.Start();
            Rejected = !Started;
            Completed = true;
            Io.stop();
        },
        [&](std::exception_ptr ErrorPtr)
        {
            Failure = std::move(ErrorPtr);
            Io.stop();
        });
    Io.run();

    EXPECT_FALSE(Failure);
    EXPECT_TRUE(Completed);
    EXPECT_TRUE(Rejected);
}
#endif
