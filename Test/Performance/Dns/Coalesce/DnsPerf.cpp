/**
 * @file DnsPerf.cpp
 * @brief DNS benchmark cache、message、loopback 与 CLI 编排。
 */

#include <Prism/Network/Dns/Message/QueryKey.hpp>

#include <utility>

#include "../Runtime/DnsRuntime.hpp"

namespace Net = boost::asio;
using DnsPerf::NowNs;
using Prism::Network::Dns::Cache;
using Prism::Network::Dns::CacheOptions;
using Prism::Network::Dns::QType;

namespace DnsPerf
{
    /**
     * @brief 执行 single-flight、取消和缓存预检。
     * @return 三项预检均通过时为 true，否则为 false。
     */
    [[nodiscard]] auto RunDnsPreflight()
        -> bool;

    /**
     * @brief 独立检查取消一轮合并查询后的退出回执与线程收尾。
     * @return 取消和收尾均符合预期时返回真。
     */
    [[nodiscard]] auto RunRoundCancellationPreflight()
        -> bool;

    /**
     * @brief 执行合并查询对照的预检及多 owner 轮次。
     * @return 预检和所有组均有效时返回 0，否则返回 1。
     */
    [[nodiscard]] auto RunCoalescerCompare()
        -> int;

    /**
     * @brief 构造固定缓存并测量重复命中路径。
     * @return 全部查询命中且非空结果的首地址与预期一致时为 true，否则为 false。
     */
    [[nodiscard]] auto RunCacheBenchmark()
        -> bool
    {
        CacheOptions Options;
        Options.MaxEntries = 4096;
        Cache CacheValue(Options);
        constexpr std::size_t KeyCount = 1000;
        std::vector<std::string> Keys;
        Keys.reserve(KeyCount);
        for (std::size_t Index = 0; Index < KeyCount; ++Index)
        {
            auto Domain = "host" + std::to_string(Index) + ".example.com";
            Prism::Network::Dns::PutInput Input;
            Input.Domain = Domain;
            Input.QType = 1;
            Input.Ips.assign(1, Net::ip::make_address("10.0.0.1"));
            Input.Ttl = std::chrono::seconds(3600);
            CacheValue.Put(Input);
            Keys.push_back(std::move(Domain));
        }
        std::mt19937 RandomGenerator(1U);
        const auto ExpectedIp = Net::ip::make_address("10.0.0.1");
        constexpr std::size_t OperationCount = 200000;
        const auto Start = NowNs();
        std::uint64_t Hits = 0;
        for (std::size_t Index = 0; Index < OperationCount; ++Index)
        {
            const auto& Key = Keys[RandomGenerator() % KeyCount];
            if (auto Hit = CacheValue.Get(Key, 1))
            {
                ++Hits;
                if (!Hit->empty() && (*Hit)[0] != ExpectedIp)
                {
                    std::printf("[FAIL] 缓存值不一致\n");
                    return false;
                }
            }
        }
        const auto Nanoseconds = NowNs() - Start;
        if (Hits != OperationCount)
        {
            std::printf("[FAIL] 缓存命中率 < 100%%：%llu/%llu\n", static_cast<unsigned long long>(Hits),
                OperationCount);
            return false;
        }
        std::printf("1. Cache 命中路径      : %8llu ns/op （%llu 次全命中）\n",
            static_cast<unsigned long long>(Nanoseconds / OperationCount), OperationCount);
        return true;
    }

    /**
     * @brief 重复校验 DNS 应答并检查末次结果。
     * @param Wire 同步借用的 DNS 消息。
     * @param OperationCount 校验次数，须大于零。
     * @return 总耗时，单位为纳秒。
     * @note 计时包含循环后的结果校验；校验失败时退出进程。
     */
    [[nodiscard]] auto RunCheckedAnswer(const std::vector<std::uint8_t>& Wire,
        const std::size_t OperationCount)
        -> std::uint64_t
    {
        Prism::Memory::BytePool Pool({.BlockSize = 64 * 1024, .BlockCount = 2});
        auto Domain = Prism::Network::DomainName::Parse("bench.example.com");
        if (!Domain)
        {
            std::printf("[FAIL] DNS benchmark domain invalid\n");
            std::exit(1);
        }
        const Prism::Network::Dns::QueryKey Identity(std::move(*Domain), {.Id = 0x1234, .Type = QType::A});
        const auto Start = NowNs();
        std::expected<Prism::Network::Dns::AnswerSet, Prism::Fault::Failure> Last{
            std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock, {}})};
        for (std::size_t Index = 0; Index < OperationCount; ++Index)
        {
            Last = Prism::Network::Dns::CheckAnswers(Wire, {Identity, Pool});
        }
        if (!Last || Last->Ips.Size() != 1 || Last->Ips[0] != Net::ip::make_address("9.8.7.6"))
        {
            std::printf("[FAIL] DNS checked answer mismatch\n");
            std::exit(1);
        }
        return NowNs() - Start;
    }

    /**
     * @brief 重复检查固定 DNS 应答并输出每次耗时。
     * @return 正常完成时返回 true；底层校验失败会终止进程。
     */
    [[nodiscard]] auto RunAnswerBenchmark()
        -> bool
    {
        const std::vector<std::uint8_t> Wire{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 5, 'b', 'e', 'n',
            'c', 'h', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1, 0xC0, 0x0C, 0, 1,
            0, 1, 0, 0, 0, 60, 0, 4, 9, 8, 7, 6};
        constexpr std::size_t OperationCount = 50000;
        const auto Nanoseconds = RunCheckedAnswer(Wire, OperationCount);
        std::printf("2. CheckedAnswer       : %8llu ns/op\n",
            static_cast<unsigned long long>(Nanoseconds / OperationCount));
        return true;
    }

    /** @brief 保存回环 DNS 查询参数；借用对象须保持至查询协程退出。 */
    struct LoopbackQueryRequest final
    {
        /** @brief 借用的 DNS 解析器。 */
        Prism::Network::Dns::Resolver& Resolver;
        /** @brief 借用的客户端事件循环。 */
        Net::io_context& IoContext;
        /** @brief 用于构造查询域名的序号。 */
        std::size_t Index{0};
        /** @brief 计划完成的查询总数。 */
        std::size_t QueryCount{0};
        /** @brief 借用的完成查询计数。 */
        std::size_t& Done;
        /** @brief 借用的成功查询计数。 */
        std::size_t& Succeeded;
    };

    /**
     * @brief 执行一次回环解析并更新完成和成功计数。
     * @param Request 按值接收的请求；其中借用对象须保持至协程结束。
     * @return 解析完成并更新计数后完成；达到总数时请求停止客户端事件循环。
     */
    auto RunLoopbackQuery(LoopbackQueryRequest Request)
        -> Net::awaitable<void>
    {
        const auto Addresses =
            co_await Request.Resolver.AsyncResolve("q" + std::to_string(Request.Index) + ".perf.example.com");
        if (Addresses && Addresses->Size() == 1)
        {
            ++Request.Succeeded;
        }
        if (++Request.Done == Request.QueryCount)
        {
            Request.IoContext.stop();
        }
    }

    /**
     * @brief 保存一次回环协程的非空异常。
     * @param Failure 完成回调交付的异常。
     * @param[out] Observed 同步借用的异常存储；空异常不修改。
     */
    auto RecordLoopbackFailure(std::exception_ptr Failure, std::exception_ptr& Observed)
        -> void
    {
        if (Failure)
        {
            Observed = std::move(Failure);
        }
    }

    /**
     * @brief 请求关闭测试 DNS 服务端并通知等待方。
     * @param Server 同步借用的非空服务端句柄。
     * @param Closed 接收通知的同步借用 promise。
     */
    auto CloseLoopbackServer(const std::shared_ptr<PerfDnsServer>& Server, std::promise<void>& Closed)
        -> void
    {
        Server->Close();
        Closed.set_value();
    }

    /**
     * @brief 运行 DNS 回环解析并输出吞吐率。
     * @return 所有查询成功时为 true，否则为 false；协程异常会向调用方传播。
     * @note 计时从发起查询前开始，到服务端关闭并等待线程退出后结束。
     */
    [[nodiscard]] auto RunLoopbackBenchmark()
        -> bool
    {
        Net::io_context IoContext;
        Net::io_context ServerIoContext;
        auto Server = std::make_shared<PerfDnsServer>(ServerIoContext);
        Server->Start();
        std::thread ServerThread([&ServerIoContext] { ServerIoContext.run(); });

        Prism::Network::Dns::Config Config;
        Prism::Network::Dns::Server Upstream;
        Upstream.Address = "127.0.0.1";
        Upstream.Port = Server->Port();
        Upstream.TimeoutMs = 2000;
        Config.Servers.push_back(Upstream);
        Config.DisableIpv6 = true;
        Config.CacheEnabled = false;
        Prism::Network::Dns::Resolver Resolver(IoContext.get_executor(), Config);

        constexpr std::size_t QueryCount = 500;
        std::size_t Done = 0;
        std::size_t Succeeded = 0;
        std::exception_ptr Failure;
        const auto Start = NowNs();
        for (std::size_t Index = 0; Index < QueryCount; ++Index)
        {
            Net::co_spawn(IoContext,
                RunLoopbackQuery(
                    LoopbackQueryRequest{Resolver, IoContext, Index, QueryCount, Done, Succeeded}),
                [&Failure](std::exception_ptr Error) { RecordLoopbackFailure(Error, Failure); });
        }
        IoContext.run();

        std::promise<void> ClosePromise;
        auto CloseFuture = ClosePromise.get_future();
        Net::post(ServerIoContext, [Server, &ClosePromise] { CloseLoopbackServer(Server, ClosePromise); });
        CloseFuture.wait();
        ServerIoContext.stop();
        ServerThread.join();

        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        const auto Nanoseconds = NowNs() - Start;
        if (Succeeded != QueryCount)
        {
            std::printf("[FAIL] E2E 成功率 < 100%%：%llu/%llu\n", static_cast<unsigned long long>(Succeeded),
                QueryCount);
            return false;
        }
        const auto Qps = static_cast<double>(QueryCount) * (1e9 / static_cast<double>(Nanoseconds));
        std::printf("3. 回环 E2E（并发 500） : %8.0f QPS （UDP 全链路，含本地 fake Server）\n", Qps);
        return true;
    }
} // namespace DnsPerf

/**
 * @brief 选择 DNS 合并查询对照或默认预检与基准。
 * @param Argc 命令行参数数量。
 * @param Argv 同步借用的参数数组。
 * @return 对照选项返回对照结果；默认预检或基准失败返回 1，成功返回 0。
 */
auto main(int Argc, char** Argv)
    -> int
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("== preview DNS 性能基准 ==\n");
    if (Argc > 1)
    {
        const std::string_view Mode{Argv[1]};
        if (Mode == "--coalescer-compare")
        {
            return DnsPerf::RunCoalescerCompare();
        }
        if (Mode == "--coalescer-cancel")
        {
            if (!DnsPerf::RunRoundCancellationPreflight())
            {
                return 1;
            }
            return 0;
        }
    }
    if (!DnsPerf::RunDnsPreflight())
    {
        std::printf("[FAIL] DNS single-flight/cancel/cache preflight\n");
        return 1;
    }
    if (!DnsPerf::RunCacheBenchmark() || !DnsPerf::RunAnswerBenchmark() || !DnsPerf::RunLoopbackBenchmark())
    {
        return 1;
    }
    std::printf("== 门禁通过 ==\n");
    return 0;
}
