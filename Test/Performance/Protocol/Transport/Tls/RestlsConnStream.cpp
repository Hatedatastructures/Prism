/**
 * @file RestlsConnStream.cpp
 * @brief ReSTLS 生产 Conn 的批量 record 写基准。
 */

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Restls/Detail/Session.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Restls = Prism::Restls;

    using Clock = std::chrono::steady_clock;

    constexpr std::size_t MeasuredRecords{65536U};
    constexpr std::size_t WarmupRecords{2048U};

    /** @brief 统计已写入的线缆字节并计算校验值。 */
    class HashingSink final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建使用指定执行器的计数写入桩。
         * @param Executor 按值交给基类的执行器。
         */
        explicit HashingSink(Net::any_io_executor Executor) : Prism::IoTransport(std::move(Executor))
        {
        }

        /** @brief 清零字节数和写调用数，并恢复校验值初始状态。 */
        auto ResetStats() noexcept
            -> void
        {
            Bytes_ = 0;
            Writes_ = 0;
            Checksum_ = 1469598103934665603ULL;
        }

        /**
         * @brief 查询累计线缆字节数。
         * @return 测量窗口内写入缓冲长度之和。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> std::size_t
        {
            return Bytes_;
        }

        /**
         * @brief 查询写入调用数。
         * @return 测量窗口内写入调用次数。
         */
        [[nodiscard]] auto Writes() const noexcept
            -> std::size_t
        {
            return Writes_;
        }

        /**
         * @brief 查询写入数据的滚动校验值。
         * @return 自上次清零后的校验值。
         */
        [[nodiscard]] auto Checksum() const noexcept
            -> std::uint64_t
        {
            return Checksum_;
        }

    protected:
        /**
         * @brief 投递已取消的读取结果。
         * @param 1 未使用的读取缓冲。
         * @param Handler 接收 Canceled 结果的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::Canceled}});
        }

        /**
         * @brief 同步累计写入数据并投递成功结果。
         * @param Buffer 同步读取的输入缓冲。
         * @param Handler 接收缓冲长度及成功结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Writes_;
            Bytes_ += Buffer.size();
            for (const auto Byte : Buffer)
                Checksum_ = (Checksum_ * 1099511628211ULL) ^ std::to_integer<std::uint8_t>(Byte);
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 投递成功的写半关闭结果。
         * @param Handler 接收结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {}});
        }

        /**
         * @brief 模拟成功的关闭动作。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 模拟成功的取消动作。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 累计写入的线缆字节数。 */
        std::size_t Bytes_{0};
        /** @brief 累计写入调用数。 */
        std::size_t Writes_{0};
        /** @brief 写入数据的滚动校验值。 */
        std::uint64_t Checksum_{1469598103934665603ULL};
    };

    /**
     * @brief 生成固定的测试服务端随机字节。
     * @return 按索引递增填充的 32 字节数组。
     */
    [[nodiscard]] auto MakeRandom()
        -> std::array<std::uint8_t, 32>
    {
        std::array<std::uint8_t, 32> Random{};
        for (std::size_t Index = 0; Index < Random.size(); ++Index)
            Random[Index] = static_cast<std::uint8_t>(0x40U + Index);
        return Random;
    }

    /**
     * @brief 生成固定模式和最大数据长度的负载。
     * @return 拥有测试字节的负载向量。
     */
    [[nodiscard]] auto MakePayload()
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(Restls::MaxDataLength);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::uint8_t>((Index * 131U + 29U) & 0xFFU);
        return Payload;
    }

    /**
     * @brief 预热并测量 ReSTLS record 批量写入。
     * @return 握手或写入检查失败时提前完成；正常路径报告结果并关闭、排空连接。
     * @note 测量时间包含每次写入后的断言及失败检查。
     */
    auto RunConnBulk()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Sink = std::make_shared<HashingSink>(Executor);
        auto Connection = std::make_shared<Restls::Detail::RestlsSession<>>(Sink, "restls-record-stream");
        const auto ServerRandom = MakeRandom();
        const auto Handshake = co_await Connection->WriteHandshake(ServerRandom);
        EXPECT_TRUE(Handshake);
        if (!Handshake)
            co_return;

        const auto Payload = MakePayload();
        const auto Bytes =
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Payload.data()), Payload.size());
        for (std::size_t Index = 0; Index < WarmupRecords; ++Index)
        {
            const auto Written = co_await Connection->WriteSome(Bytes);
            EXPECT_FALSE(Written.Failure.Failed());
            EXPECT_EQ(Written.Bytes, Payload.size());
            if (Written.Failure.Failed() || Written.Bytes != Payload.size())
                co_return;
        }

        Sink->ResetStats();
        // 计时包含每次写入后的断言和失败检查。
        const auto Begin = Clock::now();
        for (std::size_t Index = 0; Index < MeasuredRecords; ++Index)
        {
            const auto Written = co_await Connection->WriteSome(Bytes);
            EXPECT_FALSE(Written.Failure.Failed());
            EXPECT_EQ(Written.Bytes, Payload.size());
            if (Written.Failure.Failed() || Written.Bytes != Payload.size())
                co_return;
        }
        const auto Elapsed = Clock::now() - Begin;
        const auto Seconds = std::chrono::duration<double>(Elapsed).count();
        const auto MiB = static_cast<double>(Payload.size()) * MeasuredRecords / (1024.0 * 1024.0);
        std::printf("RESTLS_RECORD_STREAM_PERF packets=%zu payload_bytes=%zu elapsed_ns=%lld "
                    "mib_per_second=%.6f ns_per_packet=%.3f writes=%zu wire_bytes=%zu checksum=%llu\n",
            MeasuredRecords, Payload.size(),
            static_cast<long long>(std::chrono::duration_cast<std::chrono::nanoseconds>(Elapsed).count()),
            MiB / Seconds,
            std::chrono::duration<double, std::nano>(Elapsed).count() / static_cast<double>(MeasuredRecords),
            Sink->Writes(), Sink->Bytes(), static_cast<unsigned long long>(Sink->Checksum()));
        EXPECT_EQ(Sink->Writes(), MeasuredRecords);
        EXPECT_GT(Sink->Bytes(), MeasuredRecords * Payload.size());
        EXPECT_TRUE(Connection->Close());
        EXPECT_TRUE(co_await Connection->Activity()->Drain());
    }

    TEST(RestlsConnStreamPerf, BulkRecordWrite)
    {
        Net::io_context IoContext;
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, RunConnBulk(),
            [&Failure, &IoContext](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                IoContext.stop();
            });
        IoContext.run();
        if (Failure)
            std::rethrow_exception(Failure);
    }
} // namespace
