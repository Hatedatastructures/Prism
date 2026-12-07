/** @file StartFTest.cpp @brief 原生 QUIC 启动失败后的排空首因测试。 */

#include <Prism/Protocols/Transport/Quic/Quic.hpp>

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
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <thread>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    /** @brief 在独立线程驱动测试事件循环。 */
    class IoThread final
    {
    public:
        /** @brief 创建工作守卫并启动事件循环线程。 */
        IoThread() : Work_(Net::make_work_guard(Io_))
        {
            Thread_ = std::jthread([this] { Io_.run(); });
        }

        /** @brief 停止事件循环并等待线程退出。 */
        ~IoThread()
        {
            Work_.reset();
            Io_.stop();
            Thread_.join();
        }

        IoThread(const IoThread&) = delete;

        auto operator=(const IoThread&) -> IoThread& = delete;

        /** @brief 测试使用的事件循环。 */
        Net::io_context Io_;

    private:
        /** @brief 保持事件循环存活的工作守卫。 */
        Net::executor_work_guard<Net::io_context::executor_type> Work_;
        /** @brief 事件循环线程。 */
        std::jthread Thread_;
    };

    /**
     * @brief 投递测试协程并等待结果。
     * @tparam Result 协程返回的结果类型。
     * @param Executor 驱动协程的执行器。
     * @param Work 待运行的协程。
     * @return 协程结果；协程异常重新抛出。
     */
    template <typename Result>
    auto AwaitOn(Net::any_io_executor Executor, Net::awaitable<Result> Work)
        -> Result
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

    /**
     * @brief 启动服务端并等待关闭或接收循环就绪。
     * @param Server 待启动的服务端共享句柄。
     * @param Executor 轮询状态使用的执行器。
     * @return 观察到关闭或接收循环就绪时返回 true。
     */
    [[nodiscard]] auto StartAndAwait(const std::shared_ptr<Prism::Quic::Server>& Server,
        const Net::any_io_executor& Executor)
        -> bool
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

    /** @brief 管理启动失败测试的事件循环、socket、TLS 上下文和服务端。 */
    struct ServerFixture final
    {
        /**
         * @brief 创建使用外部接收模式的服务端。
         * @param EnableSender 是否为服务端提供数据报发送器。
         */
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

        /** @brief 驱动服务端操作的事件循环线程。 */
        IoThread Io;
        /** @brief 服务端和 socket 使用的串行执行器。 */
        Net::any_io_executor Executor;
        /** @brief 绑定到本机临时端口的数据报 socket。 */
        std::shared_ptr<Udp::socket> Socket;
        /** @brief 服务端 TLS 上下文。 */
        std::shared_ptr<Net::ssl::context> Tls;
        /** @brief 接收启动和排空请求的服务端。 */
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
