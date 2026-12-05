/**
 * @file BulkTest.cpp
 * @brief MemStream 上 Prism typed throughput runner 的消费契约。
 * @details 断言往返字节、方向、速率和错误。
 */

#include <TestSupport/Fixtures/Transport.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>

#include <exception>
#include <utility>

#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Benchmark/Bench.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;

    /**
     * @brief 重启事件循环并驱动吞吐测量协程，循环退出后传播异常。
     * @param Context 驱动协程的事件循环。
     * @param Operation 待执行的协程。
     */
    auto RunCoro(Net::io_context &Context, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        Context.restart();
        Net::co_spawn(Context, std::move(Operation), [&Failure](std::exception_ptr Error)
                      { Failure = std::move(Error); });
        Context.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 使用 16 MiB 总量和 64 KiB 块测量内存传输。
     * @param Pair 测试传输端点，须保持有效直至协程完成。
     * @param[out] Result 接收测量结果，须保持有效直至协程完成。
     * @return 等待吞吐测量完成后写入结果。
     */
    auto RunMemoryThroughput(Prism::Testing::OwnedTransportPair &Pair,
                             Prism::PrismBenchResult &Result)
        -> Net::awaitable<void>
    {
        Prism::BenchOptions Options;
        Options.Total = 16 * 1024 * 1024;
        Options.Block = 64 * 1024;
        Result = co_await Prism::BenchPrismThroughput(*Pair.FirstOwner, *Pair.SecondOwner, Options);
    }
}

TEST(Transport, BenchThroughputMemory)
{
    Net::io_context Io;
    auto Pair = Prism::Testing::MakeOwnedTransportPair(Io.get_executor());
    Prism::PrismBenchResult Result{};
    RunCoro(Io, RunMemoryThroughput(Pair, Result));
    EXPECT_EQ(Result.Report.Bytes, 16U * 1024U * 1024U);
    EXPECT_TRUE(Result.BytesWritten == Result.Report.Bytes &&
                Result.BytesRead == Result.Report.Bytes);
    EXPECT_GT(Result.Report.MiBPerSecond, 0.0);
    EXPECT_TRUE(Result.Failure.Succeeded());
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Io, Pair.FirstOwner));
    Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Io, Pair.SecondOwner));
}
