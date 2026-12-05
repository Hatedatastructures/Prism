/**
 * @file LimitTest.cpp
 * @brief TcpListen 连接配额（Runtime.MaxConnections）行为契约。
 * @details 观察配额用满后的工厂调用次数。
 */

#include <Prism/Net/Services/DialEgress.hpp>
#include "ListenHelp.hpp"

#include <TestSupport/Fixtures/StreamFact.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <vector>

namespace
{

    /**
     * @brief 阻塞在长定时器上的 accept 处理，使会话在测试期间持续持有准入配额。
     * @param 1 未使用的接入信息。
     * @return 等待定时器结束；取消时返回 Canceled，否则返回 Timeout。
     */
    auto BlockOnAccept(Prism::Contract::StreamAcceptInput)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        Net::steady_timer Timer(co_await Net::this_coro::executor);
        Timer.expires_after(std::chrono::hours(1));
        boost::system::error_code Error;
        co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled, Error});
        }
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
    }

    /** @brief 建立真实会话并在其存活期间持有 listener 连接配额。 */
    struct CapacitySessionFactory final
    {
        /** @brief 借用的工作组，须在工厂调用期间有效。 */
        Prism::Runtime::WorkGroup* Workers{};
        /** @brief 借用的工厂调用计数器，须在工厂调用期间有效。 */
        std::atomic<int>* FactoryCalls{};

        /**
         * @brief 增加工厂调用计数并构造阻塞接纳的真实会话。
         * @param Admission 按值接收的来源、代次和工作线程信息。
         * @return 使用对应工作线程字节池的共享会话。
         */
        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> std::shared_ptr<Prism::Runtime::Session>
        {
            FactoryCalls->fetch_add(1, std::memory_order_relaxed);
            Prism::Runtime::SessionOptions Options;
            Options.SourceIp = std::move(Admission.SourceIp);
            Options.Services->Generation = Admission.Generation;
            Options.Services->Bytes =
                RequireWorkerBytePool(Workers, static_cast<std::size_t>(Admission.Worker.Value() - 1U));
            Options.Services->AcceptProtocol =
                std::make_shared<Prism::Testing::StreamFact>(&BlockOnAccept);
            return std::make_shared<Prism::Runtime::Session>(std::move(Options));
        }
    };

    /**
     * @brief 每隔 5 毫秒检查谓词，直到成立或期限结束。
     * @param IoContext 定时器使用的事件循环，借用至协程结束。
     * @param Predicate 待检查的谓词，借用至协程结束。
     * @param Limit 最长轮询时长。
     * @return 谓词在轮询或期限后的最后一次检查中成立时返回 true，否则返回 false。
     */
    auto PumpUntil(Net::io_context& IoContext, const std::function<bool()>& Predicate,
                   const std::chrono::milliseconds Limit)
        -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + Limit;
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (Predicate())
            {
                co_return true;
            }
            Net::steady_timer Tick(IoContext);
            Tick.expires_after(std::chrono::milliseconds(5));
            co_await Tick.async_wait(Net::use_awaitable);
        }
        co_return Predicate();
    }

    /** @brief 提供连接容量测试使用的监听器、计数器和数量。 */
    struct CapacityRequest final
    {
        /** @brief 借用的场景事件循环。 */
        Net::io_context& IoContext;
        /** @brief 借用的待启动监听器。 */
        Prism::Runtime::TcpListen& Listener;
        /** @brief 借用的会话工厂调用计数器。 */
        std::atomic<int>& FactoryCalls;
        /** @brief 计划保持的上限内连接数。 */
        int Limit{0};
        /** @brief 额外尝试的连接数。 */
        int Overflow{0};
    };

    /**
     * @brief 用满配额后继续建连，检查会话工厂的调用次数。
     * @param Request 场景参数；其中的事件循环、监听器和计数器借用至协程结束。
     * @return 等待场景断言和已持有连接的关闭请求结束；监听端口为零时提前返回。
     */
    auto RunCapacityScenario(CapacityRequest Request)
        -> Net::awaitable<void>
    {
        const auto Started = co_await Request.Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(Started, Prism::Fault::Code::Success);
        const auto Port = Request.Listener.LocalEndpoint().port();
        if (Port == 0)
        {
            co_return;
        }

        std::vector<Prism::SharedIoCarrier> Held;
        Held.reserve(static_cast<std::size_t>(Request.Limit));
        for (int Index = 0; Index < Request.Limit; ++Index)
        {
            Prism::Network::DialEgress Dialer(
                {Request.IoContext.get_executor(), {}, std::chrono::seconds(10)});
            auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Port});
            if (Dialed)
            {
                Held.push_back(std::move(*Dialed));
            }
        }
        EXPECT_EQ(Held.size(), static_cast<std::size_t>(Request.Limit));

        const auto Saturated = co_await PumpUntil(
            Request.IoContext,
            [&Request] { return Request.FactoryCalls.load(std::memory_order_acquire) >= Request.Limit; },
            std::chrono::seconds(5));
        EXPECT_TRUE(Saturated) << "上限内的会话未在期限内进入工厂";

        for (int Index = 0; Index < Request.Overflow; ++Index)
        {
            Prism::Network::DialEgress Dialer(
                {Request.IoContext.get_executor(), {}, std::chrono::seconds(10)});
            auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Port});
            if (Dialed)
            {
                (void)(*Dialed)->Close();
            }
        }

        // 越过上限的连接必须在进入工厂前被拒绝；这里只推进事件循环，不等待任何成功条件。
        const auto Settled =
            co_await PumpUntil(Request.IoContext, [] { return false; }, std::chrono::milliseconds(200));
        EXPECT_FALSE(Settled);
        EXPECT_EQ(Request.FactoryCalls.load(std::memory_order_acquire), Request.Limit)
            << "超额连接穿过了连接配额进入会话工厂";

        for (auto& Connection : Held)
        {
            (void)Connection->Close();
        }
    }

} // namespace

TEST(TcpListener, MaxConnectionsRejectsAdmissionBeforeSessionFactory)
{
    Net::io_context Ioc;
    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{61};
    ProcessOptions.Generation = Prism::GenerationId{71};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    ProcessOptions.WorkerCount = 1;
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    WorkerGroupRunner WorkerRunner(ProcessValue.Workers());

    std::atomic<int> FactoryCalls{0};
    Prism::Runtime::TcpListen::Options ListenerOptions;
    ListenerOptions.Executor = Ioc.get_executor();
    ListenerOptions.Workers = &ProcessValue.Workers();
    ListenerOptions.Publication = ProcessOptions.Publication;
    ListenerOptions.MaxConnections = 2;
    ListenerOptions.Factory = CapacitySessionFactory{&ProcessValue.Workers(), &FactoryCalls};
    Prism::Runtime::TcpListen Listener(std::move(ListenerOptions));
    EXPECT_EQ(Listener.MaxConnections(), std::size_t{2});

    RunCoro(Ioc, RunCapacityScenario(CapacityRequest{Ioc, Listener, FactoryCalls, 2, 3}));
}
