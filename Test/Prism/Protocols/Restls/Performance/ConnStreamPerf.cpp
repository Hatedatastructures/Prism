/**
 * @file ConnStreamPerf.cpp
 * @brief ReSTLS 生产 Conn 的批量 record 写基准。
 */

#include <Prism/Protocols/Restls/Detail/Conn.hpp>
#include <Prism/Transport/Transmission.hpp>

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

    class HashingSink final : public Prism::Transmission
    {
    public:
        explicit HashingSink(Net::any_io_executor Executor) : Prism::Transmission(std::move(Executor))
        {
        }

        auto ResetStats() noexcept -> void
        {
            Bytes_ = 0;
            Writes_ = 0;
            Checksum_ = 1469598103934665603ULL;
        }

        [[nodiscard]] auto Bytes() const noexcept -> std::size_t
        {
            return Bytes_;
        }
        [[nodiscard]] auto Writes() const noexcept -> std::size_t
        {
            return Writes_;
        }
        [[nodiscard]] auto Checksum() const noexcept -> std::uint64_t
        {
            return Checksum_;
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Prism::Fault::Code::Canceled}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            ++Writes_;
            Bytes_ += Buffer.size();
            for (const auto Byte : Buffer)
                Checksum_ = (Checksum_ * 1099511628211ULL) ^ std::to_integer<std::uint8_t>(Byte);
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {}});
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return {};
        }
        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return {};
        }

    private:
        std::size_t Bytes_{0};
        std::size_t Writes_{0};
        std::uint64_t Checksum_{1469598103934665603ULL};
    };

    [[nodiscard]] auto MakeRandom() -> std::array<std::uint8_t, 32>
    {
        std::array<std::uint8_t, 32> Random{};
        for (std::size_t Index = 0; Index < Random.size(); ++Index)
            Random[Index] = static_cast<std::uint8_t>(0x40U + Index);
        return Random;
    }

    [[nodiscard]] auto MakePayload() -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(Restls::MaxDataLength);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::uint8_t>((Index * 131U + 29U) & 0xFFU);
        return Payload;
    }

    auto RunConnBulk() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Sink = std::make_shared<HashingSink>(Executor);
        auto Connection = std::make_shared<Restls::Detail::Conn<>>(Sink, "restls-record-stream");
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
