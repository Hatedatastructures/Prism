/**
 * @file RetirePost.cpp
 * @brief SOCKS5 UDP_ASSOCIATE 回收投递拒绝后的重试测试。
 */

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/Socks5/Packet/Association.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Socks5 = Prism::Socks5;
    using Tcp = Net::ip::tcp;
    using Failure = Prism::Fault::Failure;
    using RunResult = std::expected<void, Failure>;

    /** @brief 保存回收投递重试所需的关联和排空观察。 */
    struct ReclaimerPostRetryScenario final
    {
        /** @brief 待关闭和回收的 UDP 关联。 */
        std::shared_ptr<Socks5::UdpAssoc> Association;
        /** @brief 用于观察关联排空和退休的活动回执。 */
        std::shared_ptr<Prism::Contract::TransportAction> Activity;
        /** @brief 测试保留的客户端 TCP 控制连接。 */
        std::shared_ptr<Tcp::socket> ClientControl;
        /** @brief 首次排空的结果；尚未执行时为空。 */
        std::optional<RunResult> FirstDrain;
        /** @brief 第二次排空的结果；尚未执行时为空。 */
        std::optional<RunResult> SecondDrain;
        /** @brief 首次排空结束后观察到的退休状态。 */
        bool RetiredAfterFirstDrain{false};
    };

    /**
     * @brief 创建供 UdpAssoc 回收测试使用的本地 TCP 连接对。
     * @param Io 驱动连接和接收操作的事件循环。
     * @return 等待本地连接完成，返回客户端和服务端套接字；I/O 失败通过协程异常报告。
     */
    auto MakeTcpPair(Net::io_context& Io)
        -> Net::awaitable<std::pair<Tcp::socket, Tcp::socket>>
    {
        Tcp::acceptor Acceptor(Io, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Client(Io.get_executor());
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Server = co_await Acceptor.async_accept(Net::use_awaitable);
        co_return std::pair{std::move(Client), std::move(Server)};
    }

    /**
     * @brief 驱动一次协程并向测试转交其异常。
     * @param Io 驱动协程的事件循环；调用方须确保其处于可运行状态。
     * @param Coroutine 按值移交并运行的协程。
     */
    auto RunCoroutine(Net::io_context& Io, Net::awaitable<void> Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(Io, std::move(Coroutine),
            [&Exception](std::exception_ptr Value) { Exception = std::move(Value); });
        Io.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 创建尚未启动 Run 的关联供投递重试测试。
     * @param Io 驱动测试连接的事件循环。
     * @param[out] Scenario 接收关联及控制连接，须保持有效至协程结束。
     * @return 等待测试连接和关联创建结束；I/O 失败通过协程异常报告。
     */
    auto BuildReclaimerPostRetryScenario(Net::io_context& Io, ReclaimerPostRetryScenario& Scenario)
        -> Net::awaitable<void>
    {
        auto [Client, Server] = co_await MakeTcpPair(Io);
        Scenario.ClientControl = std::make_shared<Tcp::socket>(std::move(Client));
        auto Carrier = std::make_shared<Prism::Transport::Reliable>(std::move(Server));
        auto Connection = std::make_shared<Socks5::Conn<>>(std::move(Carrier));
        Socks5::UdpAssocOptions Options;
        Options.IdleTimeout = std::chrono::milliseconds::zero();
        Scenario.Association =
            std::make_shared<Socks5::UdpAssoc>(Io.get_executor(), std::move(Connection), std::move(Options));
        Scenario.Activity = Scenario.Association->Activity();
        co_return;
    }

    /**
     * @brief 重启 executor 后重试退役并记录两次 Drain 结果。
     * @param[in,out] Scenario 接收排空结果和退休状态，须保持有效至协程结束。
     * @return 等待两次排空及退休状态采样结束；结果保存在 Scenario 中。
     */
    auto RetryReclaimerPostScenario(ReclaimerPostRetryScenario& Scenario)
        -> Net::awaitable<void>
    {
        Scenario.FirstDrain = co_await Scenario.Activity->Drain();
        Scenario.RetiredAfterFirstDrain = Scenario.Activity->IsRetired();
        Scenario.SecondDrain = co_await Scenario.Activity->Drain();
        co_return;
    }

    /** @brief 验证 executor 停止导致回收投递被拒后可以重试。 */
    TEST(Socks5UdpAssocRetirement, RetriesAfterStoppedExecutorRejectsReclaimerPost)
    {
        Net::io_context Io;
        ReclaimerPostRetryScenario Scenario;
        RunCoroutine(Io, BuildReclaimerPostRetryScenario(Io, Scenario));
        ASSERT_TRUE(Scenario.Association);
        ASSERT_TRUE(Scenario.Activity);
        ASSERT_TRUE(Io.stopped());

        Scenario.Association->Close();
        EXPECT_FALSE(Scenario.Activity->IsRetired());

        Io.restart();
        RunCoroutine(Io, RetryReclaimerPostScenario(Scenario));

        ASSERT_TRUE(Scenario.FirstDrain.has_value());
        ASSERT_FALSE(*Scenario.FirstDrain);
        EXPECT_EQ(Scenario.FirstDrain->error().Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Scenario.RetiredAfterFirstDrain);
        ASSERT_TRUE(Scenario.SecondDrain.has_value());
        EXPECT_TRUE(*Scenario.SecondDrain);
        EXPECT_TRUE(Scenario.Activity->IsRetired());

        boost::system::error_code ErrorCode;
        Scenario.ClientControl->close(ErrorCode);
        EXPECT_FALSE(ErrorCode);
    }
} // namespace
