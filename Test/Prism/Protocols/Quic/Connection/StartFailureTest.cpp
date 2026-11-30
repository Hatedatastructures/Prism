/** @file StartFailureTest.cpp @brief Native QUIC start failure 的 Drain 首因回归。 */

#include <Prism/Protocols/Quic/Native.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <expected>
#include <future>
#include <memory>
#include <TestSupport/Prism/QuicFactory.hpp>
#include <thread>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    class IoThread final
    {
    public:
        IoThread() : Work_(Net::make_work_guard(Io_))
        {
            Thread_ = std::jthread([this] { Io_.run(); });
        }

        ~IoThread()
        {
            Work_.reset();
            Io_.stop();
            Thread_.join();
        }

        IoThread(const IoThread&) = delete;
        auto operator=(const IoThread&) -> IoThread& = delete;

        Net::io_context Io_;

    private:
        Net::executor_work_guard<Net::io_context::executor_type> Work_;
        std::jthread Thread_;
    };

    template <typename Result>
    auto AwaitOn(Net::any_io_executor Executor, Net::awaitable<Result> Work) -> Result
    {
        auto Completion = std::make_shared<std::promise<Result>>();
        auto Future = Completion->get_future();
        Net::co_spawn(Executor, std::move(Work),
            [Completion](std::exception_ptr Error, Result Value)
            {
                if (Error)
                    Completion->set_exception(Error);
                else
                    Completion->set_value(std::move(Value));
            });
        return Future.get();
    }

    [[nodiscard]] auto StartAndAwait(const std::shared_ptr<Prism::Quic::Server>& Server,
        const Net::any_io_executor& Executor) -> bool
    {
        Server->Start();
        auto WaitForStart = [Server, Executor]() -> Net::awaitable<bool>
        {
            while (true)
            {
                const auto Health = Server->Health();
                if (Health.Closed || Health.ReceiveLoopReady)
                    co_return true;
                co_await Net::post(Executor, Net::use_awaitable);
            }
        };
        return AwaitOn(Executor, WaitForStart());
    }

    struct ServerFixture final
    {
        explicit ServerFixture(const bool EnableSender)
            : Executor(Net::make_strand(Io.Io_)), Socket(std::make_shared<Udp::socket>(Executor)),
              Tls(std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server))
        {
            Socket->open(Udp::v4());
            Socket->bind({Net::ip::address_v4::loopback(), 0U});
            Prism::Quic::ServerOptions Options;
            Options.Executor = Executor;
            Options.ProtocolExecutor = Executor;
            Options.Socket = Socket;
            Options.LocalEndpoint = Socket->local_endpoint();
            Options.TlsContext = Tls;
            if (EnableSender)
                Options.Sender = Prism::Testing::Quic::MakeSender(Socket);
            Options.ExternalReceive = true;
            Server = std::make_shared<Prism::Quic::Server>(std::move(Options));
        }

        IoThread Io;
        Net::any_io_executor Executor;
        std::shared_ptr<Udp::socket> Socket;
        std::shared_ptr<Net::ssl::context> Tls;
        std::shared_ptr<Prism::Quic::Server> Server;
    };
} // namespace

TEST(QuicStartFailure, ExternalReceiveMissingSenderFailsDrain)
{
    ServerFixture Fixture(false);
    ASSERT_TRUE(StartAndAwait(Fixture.Server, Fixture.Executor));

    const auto Health = Fixture.Server->Health();
    ASSERT_TRUE(Health.Closed);
    ASSERT_TRUE(Health.BoundedFailure);
    const std::array<std::byte, 1> Packet{};
    EXPECT_FALSE(
        Fixture.Server->ReceivePacket(Packet, Udp::endpoint(Net::ip::address_v4::loopback(), 4433U)));

    const auto Drained = AwaitOn(Fixture.Executor, Fixture.Server->Drain());
    ASSERT_FALSE(Drained);
    EXPECT_EQ(Drained.error().Code, Prism::Fault::Code::InvalidArgument);
}

TEST(QuicStartFailure, ExternalReceiveHealthyStartStillDrainsSuccessfully)
{
    ServerFixture Fixture(true);
    ASSERT_TRUE(StartAndAwait(Fixture.Server, Fixture.Executor));

    const auto Health = Fixture.Server->Health();
    EXPECT_FALSE(Health.Closed);
    EXPECT_FALSE(Health.BoundedFailure);

    const auto Drained = AwaitOn(Fixture.Executor, Fixture.Server->Drain());
    ASSERT_TRUE(Drained);
    EXPECT_TRUE(Fixture.Server->IsRetired());
}
