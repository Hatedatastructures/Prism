/** @file DrainFTest.cpp @brief Native QUIC facade 已退休后的 Drain 首因回归。 */

#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <expected>
#include <future>
#include <memory>
#include <utility>

namespace
{
    using DrainResult = std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 构造未配置 sender 的测试服务端。
     * @param Io 提供执行器的事件循环，须保持有效至服务端释放。
     * @return 持有已绑定 socket 的服务端句柄。
     */
    [[nodiscard]] auto MakeFailingServer(boost::asio::io_context& Io)
        -> std::shared_ptr<Prism::Quic::Server>
    {
        auto Socket = std::make_shared<boost::asio::ip::udp::socket>(Io);
        Socket->open(boost::asio::ip::udp::v4());
        Socket->bind({boost::asio::ip::address_v4::loopback(), 0U});
        Prism::Quic::ServerOptions Options;
        Options.Executor = Socket->get_executor();
        Options.ProtocolExecutor = Socket->get_executor();
        Options.Socket = Socket;
        Options.LocalEndpoint = Socket->local_endpoint();
        Options.TlsContext =
            std::make_shared<boost::asio::ssl::context>(boost::asio::ssl::context::tls_server);
        Options.ExternalReceive = true;
        return std::make_shared<Prism::Quic::Server>(Options);
    }

    /**
     * @brief 驱动一次服务端排空并取得结果。
     * @param Io 驱动排空任务的事件循环。
     * @param Server 按值持有的测试服务端。
     * @return 排空结果；协程异常由 future 重新抛出。
     */
    [[nodiscard]] auto DrainServerOn(boost::asio::io_context& Io, std::shared_ptr<Prism::Quic::Server> Server)
        -> DrainResult
    {
        auto Promise = std::make_shared<std::promise<DrainResult>>();
        auto Future = Promise->get_future();
        Io.restart();
        boost::asio::co_spawn(Io, Server->Drain(),
            [Promise](std::exception_ptr Error, DrainResult Result)
            {
                if (Error)
                {
                    Promise->set_exception(std::move(Error));
                    return;
                }
                Promise->set_value(std::move(Result));
            });
        Io.run();
        return Future.get();
    }
} // namespace

TEST(QuicOwnership, ServerDrainRepeatsRetiredFailure)
{
    boost::asio::io_context Io;
    auto Server = MakeFailingServer(Io);
    Server->Start();
    Io.run();
    const auto Health = Server->Health();
    ASSERT_TRUE(Health.Closed);
    ASSERT_TRUE(Health.BoundedFailure);
    const auto First = DrainServerOn(Io, Server);
    ASSERT_FALSE(First);
    EXPECT_EQ(First.error().Code, Prism::Fault::Code::InvalidArgument);
    EXPECT_TRUE(Server->IsRetired());
    const auto Second = DrainServerOn(Io, Server);
    ASSERT_FALSE(Second);
    EXPECT_EQ(Second.error().Code, First.error().Code);
}
