/**
 * @file DgramBuf.cpp
 * @brief VMess UDP ciphertext owner 的池化分配与发送循环性能探针。
 */

#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/IdlePool.hpp>
#include <Prism/Protocols/Vmess/ChunkCodec.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnChunk.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnIo.hpp>
#include <Prism/Protocols/Vmess/Connection/ConnSess.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <memory>
#include <memory_resource>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Vmess = Prism::Vmess;

    /** @brief 保存内存池请求及上游分配指标。 */
    struct PoolMetrics final
    {
        std::uint64_t RequestedAllocations{0};
        std::uint64_t RequestedDeallocations{0};
        std::uint64_t RequestedBytes{0};
        std::uint64_t RequestedOutstandingBytes{0};
        std::uint64_t UpstreamAllocations{0};
        std::uint64_t UpstreamOutstandingBytes{0};
        std::size_t MaximumRequestBytes{0};
    };

    /** @brief 记录内存资源上游的申请、释放和在用量。 */
    class CountingUpstream final : public std::pmr::memory_resource
    {
    public:
        auto Reset() noexcept
            -> void
        {
            Allocations_ = 0U;
            OutstandingBytes_ = 0U;
        }

        [[nodiscard]] auto Allocations() const noexcept
            -> std::uint64_t
        {
            return Allocations_;
        }

        [[nodiscard]] auto OutstandingBytes() const noexcept
            -> std::uint64_t
        {
            return OutstandingBytes_;
        }

    private:
        auto do_allocate(const std::size_t Bytes, const std::size_t Alignment)
            -> void* override
        {
            auto* Result = std::pmr::new_delete_resource()->allocate(Bytes, Alignment);
            ++Allocations_;
            OutstandingBytes_ += Bytes;
            return Result;
        }

        auto do_deallocate(void* Pointer, const std::size_t Bytes, const std::size_t Alignment)
            -> void override
        {
            OutstandingBytes_ -= Bytes;
            std::pmr::new_delete_resource()->deallocate(Pointer, Bytes, Alignment);
        }

        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept
            -> bool override
        {
            return this == &Other;
        }

        std::uint64_t Allocations_{0};
        std::uint64_t OutstandingBytes_{0};
    };

    /** @brief 以 worker 同形的 IdlePool 提供 VMess 会话容器和逐帧缓冲。 */
    class PooledMemory final
    {
    public:
        template <typename Type>
        using Buffer = std::pmr::vector<Type>;

        using DynamicString = std::pmr::string;

        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer
        {
            return &Arena_;
        }

        [[nodiscard]] auto Metrics() const noexcept
            -> PoolMetrics
        {
            return PoolMetrics{
                .RequestedAllocations = RequestedAllocations_,
                .RequestedDeallocations = RequestedDeallocations_,
                .RequestedBytes = RequestedBytes_,
                .RequestedOutstandingBytes = RequestedOutstandingBytes_,
                .UpstreamAllocations = Upstream_.Allocations(),
                .UpstreamOutstandingBytes = Upstream_.OutstandingBytes(),
                .MaximumRequestBytes = MaximumRequestBytes_,
            };
        }

        auto ResetMetrics() noexcept
            -> void
        {
            RequestedAllocations_ = 0U;
            RequestedDeallocations_ = 0U;
            RequestedBytes_ = 0U;
            RequestedOutstandingBytes_ = 0U;
            MaximumRequestBytes_ = 0U;
            Upstream_.Reset();
        }

        template <typename Type>
        [[nodiscard]] auto MakeVector()
            -> Buffer<Type>
        {
            return Buffer<Type>(&Arena_);
        }

        template <typename Type>
        [[nodiscard]] auto MakeBuffer(const std::size_t Count)
            -> Buffer<Type>
        {
            const auto Bytes = Count * sizeof(Type);
            ++RequestedAllocations_;
            RequestedBytes_ += Bytes;
            RequestedOutstandingBytes_ += Bytes;
            MaximumRequestBytes_ = (std::max)(MaximumRequestBytes_, Bytes);
            Buffer<Type> Result(&RequestedResource_);
            Result.resize(Count);
            return Result;
        }

        [[nodiscard]] auto MakeString(std::string_view Source)
            -> DynamicString
        {
            return DynamicString(Source, &Arena_);
        }

    private:
        auto OnRequestedDeallocation(const std::size_t Bytes) noexcept
            -> void
        {
            ++RequestedDeallocations_;
            RequestedOutstandingBytes_ -= Bytes;
        }

        /** @brief 将申请和释放转交给所属池的统计资源。 */
        class RequestedResource final : public std::pmr::memory_resource
        {
        public:
            explicit RequestedResource(PooledMemory& Owner) : Owner_(Owner)
            {
            }

        private:
            auto do_allocate(const std::size_t Bytes, const std::size_t Alignment)
                -> void* override
            {
                return Owner_.Pool_.allocate(Bytes, Alignment);
            }

            auto do_deallocate(void* Pointer, const std::size_t Bytes, const std::size_t Alignment)
                -> void override
            {
                Owner_.OnRequestedDeallocation(Bytes);
                Owner_.Pool_.deallocate(Pointer, Bytes, Alignment);
            }

            [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept
                -> bool override
            {
                return this == &Other;
            }

            PooledMemory& Owner_;
        };

        CountingUpstream Upstream_{};
        Prism::Memory::IdlePool Pool_{{}, &Upstream_};
        RequestedResource RequestedResource_{*this};
        std::pmr::monotonic_buffer_resource Arena_{std::pmr::new_delete_resource()};
        std::uint64_t RequestedAllocations_{0};
        std::uint64_t RequestedDeallocations_{0};
        std::uint64_t RequestedBytes_{0};
        std::uint64_t RequestedOutstandingBytes_{0};
        std::size_t MaximumRequestBytes_{0};
    };

    /** @brief 消费发送数据并记录底层写入量。 */
    class SinkTransport final : public Prism::IoCarrier
    {
    public:
        explicit SinkTransport(Net::any_io_executor Executor) : IoCarrier(std::move(Executor))
        {
        }

        [[nodiscard]] auto Writes() const noexcept
            -> std::uint64_t
        {
            return Writes_;
        }

        [[nodiscard]] auto Bytes() const noexcept
            -> std::uint64_t
        {
            return Bytes_;
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Writes_;
            Bytes_ += Buffer.size();
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::uint64_t Writes_{0};
        std::uint64_t Bytes_{0};
    };

    /** @brief 从预置字节重放接收数据并记录底层读取。 */
    class ReplayTransport final : public Prism::IoCarrier
    {
    public:
        ReplayTransport(Net::any_io_executor Executor, std::vector<std::byte> Input)
            : IoCarrier(std::move(Executor)), Input_(std::move(Input))
        {
        }

        [[nodiscard]] auto Reads() const noexcept
            -> std::uint64_t
        {
            return Reads_;
        }

        [[nodiscard]] auto BytesRead() const noexcept
            -> std::uint64_t
        {
            return BytesRead_;
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            const auto Count = (std::min)(Buffer.size(), Input_.size() - Offset_);
            if (Count != 0U)
            {
                std::memcpy(Buffer.data(), Input_.data() + Offset_, Count);
                Offset_ += Count;
                ++Reads_;
                BytesRead_ += Count;
            }
            Prism::Fault::Failure Failure;
            if (Count == 0U)
            {
                Failure.Code = Prism::Fault::Code::Eof;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Count, Failure});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::vector<std::byte> Input_;
        std::size_t Offset_{0};
        std::uint64_t Reads_{0};
        std::uint64_t BytesRead_{0};
    };

    /** @brief 记录数据报发送耗时、写入量、内存指标及失败数。 */
    struct SampleResult final
    {
        double NanosecondsPerDatagram{0};
        std::uint64_t Datagrams{0};
        std::uint64_t LowerWrites{0};
        std::uint64_t WireBytes{0};
        PoolMetrics Memory{};
        std::uint64_t Failures{0};
    };

    /** @brief 记录数据报接收耗时、读取量及缓冲使用情况。 */
    struct ReceiveSampleResult final
    {
        double NanosecondsPerDatagram{0};
        std::uint64_t Datagrams{0};
        std::uint64_t LowerReads{0};
        std::uint64_t LowerBytes{0};
        std::uint64_t WireBytes{0};
        std::size_t OutputCapacity{0};
        std::uint64_t Failures{0};
    };

    [[nodiscard]] auto RunSample(const std::size_t PayloadBytes, const std::size_t WarmupIterations,
                                 const std::size_t MeasuredIterations)
        -> Net::awaitable<SampleResult>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Raw = std::make_shared<SinkTransport>(Executor);
        Vmess::detail::ConnSess<PooledMemory> Session({}, {}, {});
        Session.Reset(Raw, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<PooledMemory> Io(Session, Executor);
        Vmess::detail::ConnChunk<PooledMemory> Chunk(Session, Io);

        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 16> Nonce{};
        Key.fill(0x51);
        Nonce.fill(0x31);
        const auto Options = static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength);
        Chunk.Configure({Key, Nonce, Key, Nonce, Options});
        std::vector<std::uint8_t> Payload(PayloadBytes, 0x5A);

        SampleResult Result;
        const auto Send = [&Chunk, &Payload, &Result]() -> Net::awaitable<void>
        {
            const auto Sent = co_await Chunk.AsyncSendDatagram(Payload);
            if (Sent.Failure.Failed() || Sent.PayloadBytes != Payload.size())
            {
                ++Result.Failures;
            }
        };

        for (std::size_t Index = 0; Index < WarmupIterations; ++Index)
        {
            co_await Send();
        }
        Session.Mem_.ResetMetrics();

        const auto WritesBefore = Raw->Writes();
        const auto BytesBefore = Raw->Bytes();
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < MeasuredIterations; ++Index)
        {
            co_await Send();
        }
        const auto Elapsed = std::chrono::steady_clock::now() - Start;

        Result.NanosecondsPerDatagram = std::chrono::duration<double, std::nano>(Elapsed).count() /
            static_cast<double>(MeasuredIterations);
        Result.Datagrams = MeasuredIterations;
        Result.LowerWrites = Raw->Writes() - WritesBefore;
        Result.WireBytes = Raw->Bytes() - BytesBefore;
        Result.Memory = Session.Mem_.Metrics();

        (void)Session.Close();
        if (const auto Activity = Raw->Activity())
        {
            (void)co_await Activity->Drain();
        }
        co_return Result;
    }

    [[nodiscard]] auto RunOneSample(const std::size_t PayloadBytes, const std::size_t WarmupIterations,
                                    const std::size_t MeasuredIterations)
        -> SampleResult
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        SampleResult Result;
        Net::co_spawn(Io, RunSample(PayloadBytes, WarmupIterations, MeasuredIterations),
                      [&Failure, &Result](std::exception_ptr Error, SampleResult Value)
                      {
                          Failure = std::move(Error);
                          Result = Value;
                      });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        return Result;
    }

    /** @brief 保存 VMess 数据报测试使用的密钥、nonce 和选项。 */
    struct DatagramKeys final
    {
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 16> Nonce{};
        std::uint8_t Options{static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength)};
    };

    [[nodiscard]] auto BuildDatagramWire(const std::size_t PayloadBytes, const std::size_t Datagrams,
                                         const DatagramKeys& Keys)
        -> std::vector<std::byte>
    {
        const auto FrameBytes = PayloadBytes + Vmess::ChunkEncryptor::Overhead;
        std::vector<std::byte> Result;
        Result.reserve(FrameBytes * Datagrams);
        const std::vector<std::uint8_t> Plain(PayloadBytes, 0xA5U);
        Vmess::ChunkEncryptor Encoder(Keys.Key, Keys.Nonce, Keys.Options);
        for (std::size_t Index = 0; Index < Datagrams; ++Index)
        {
            std::vector<std::uint8_t> Frame(FrameBytes);
            const auto Encoded = Encoder.Seal(Plain, Frame);
            if (Encoded != FrameBytes)
            {
                throw std::runtime_error("VMess datagram wire pre-encoding failed.");
            }
            const auto Bytes = std::as_bytes(std::span(Frame));
            Result.insert(Result.end(), Bytes.begin(), Bytes.end());
        }
        return Result;
    }

    template <typename Received>
    [[nodiscard]] auto HasInvalidReceive(const Received& Value, const std::size_t PayloadBytes,
                                         const std::vector<std::uint8_t>& Payload)
        -> bool
    {
        const auto ExpectedWireBytes = PayloadBytes + Vmess::ChunkEncryptor::Overhead;
        return Value.Failure.Failed() || Value.PayloadBytes != PayloadBytes ||
            Value.WireBytes != ExpectedWireBytes || Payload.size() != PayloadBytes;
    }

    [[nodiscard]] auto RunReceiveSample(const std::size_t PayloadBytes, const std::size_t WarmupIterations,
                                        const std::size_t MeasuredIterations)
        -> Net::awaitable<ReceiveSampleResult>
    {
        const auto Executor = co_await Net::this_coro::executor;
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, 16> Nonce{};
        Key.fill(0x51);
        Nonce.fill(0x31);
        const auto Options = static_cast<std::uint8_t>(Vmess::Option::AuthenticatedLength);
        auto Input = BuildDatagramWire(PayloadBytes, WarmupIterations + MeasuredIterations,
                                       DatagramKeys{Key, Nonce, Options});
        auto Raw = std::make_shared<ReplayTransport>(Executor, std::move(Input));

        Vmess::detail::ConnSess<PooledMemory> Session({}, {}, {});
        Session.Reset(Raw, true);
        Session.Handshaken_ = true;
        Vmess::detail::ConnIo<PooledMemory> Io(Session, Executor);
        Vmess::detail::ConnChunk<PooledMemory> Chunk(Session, Io);
        Chunk.Configure({Key, Nonce, Key, Nonce, Options});

        ReceiveSampleResult Result;
        std::vector<std::uint8_t> Payload;
        const auto Receive = [&Chunk, &Payload, PayloadBytes, &Result]() -> Net::awaitable<void>
        {
            const auto Received = co_await Chunk.AsyncReceiveDatagram(Payload);
            if (HasInvalidReceive(Received, PayloadBytes, Payload))
            {
                Result.Failures += 1U;
            }
            Result.WireBytes += Received.WireBytes;
        };

        for (std::size_t Index = 0; Index < WarmupIterations; ++Index)
        {
            co_await Receive();
        }
        Result.WireBytes = 0U;

        const auto ReadsBefore = Raw->Reads();
        const auto BytesBefore = Raw->BytesRead();
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < MeasuredIterations; ++Index)
        {
            co_await Receive();
        }
        const auto Elapsed = std::chrono::steady_clock::now() - Start;

        const std::vector<std::uint8_t> Expected(PayloadBytes, 0xA5U);
        if (Payload != Expected)
        {
            ++Result.Failures;
        }
        Result.NanosecondsPerDatagram = std::chrono::duration<double, std::nano>(Elapsed).count() /
            static_cast<double>(MeasuredIterations);
        Result.Datagrams = MeasuredIterations;
        Result.LowerReads = Raw->Reads() - ReadsBefore;
        Result.LowerBytes = Raw->BytesRead() - BytesBefore;
        Result.OutputCapacity = Payload.capacity();

        (void)Session.Close();
        if (const auto Activity = Raw->Activity())
        {
            (void)co_await Activity->Drain();
        }
        co_return Result;
    }

    [[nodiscard]] auto RunOneReceiveSample(const std::size_t PayloadBytes, const std::size_t WarmupIterations,
                                           const std::size_t MeasuredIterations)
        -> ReceiveSampleResult
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        ReceiveSampleResult Result;
        Net::co_spawn(Io, RunReceiveSample(PayloadBytes, WarmupIterations, MeasuredIterations),
                      [&Failure, &Result](std::exception_ptr Error, ReceiveSampleResult Value)
                      {
                          Failure = std::move(Error);
                          Result = Value;
                      });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        return Result;
    }

    TEST(VmessDatagramBufferPerf, PooledCiphertextOwnership)
    {
        constexpr std::size_t PayloadBytes = 512U;
        constexpr std::size_t WarmupIterations = 8'192U;
        constexpr std::size_t MeasuredIterations = 65'536U;
        for (std::size_t Repetition = 1; Repetition <= 3U; ++Repetition)
        {
            const auto Result = RunOneSample(PayloadBytes, WarmupIterations, MeasuredIterations);
            std::cout << "T449_RESULT {\"repetition\":" << Repetition << ",\"payloadBytes\":" << PayloadBytes
                      << ",\"datagrams\":" << Result.Datagrams << ",\"lowerWrites\":" << Result.LowerWrites
                      << ",\"wireBytes\":" << Result.WireBytes
                      << ",\"nsPerDatagram\":" << Result.NanosecondsPerDatagram
                      << ",\"requestedAllocations\":" << Result.Memory.RequestedAllocations
                      << ",\"requestedDeallocations\":" << Result.Memory.RequestedDeallocations
                      << ",\"requestedBytes\":" << Result.Memory.RequestedBytes
                      << ",\"requestedOutstandingBytes\":" << Result.Memory.RequestedOutstandingBytes
                      << ",\"upstreamAllocations\":" << Result.Memory.UpstreamAllocations
                      << ",\"upstreamOutstandingBytes\":" << Result.Memory.UpstreamOutstandingBytes
                      << ",\"maximumRequestBytes\":" << Result.Memory.MaximumRequestBytes
                      << ",\"failures\":" << Result.Failures << "}\n";
            EXPECT_EQ(Result.Failures, 0U);
            EXPECT_EQ(Result.LowerWrites, MeasuredIterations);
            EXPECT_EQ(Result.WireBytes,
                      MeasuredIterations * (PayloadBytes + Vmess::ChunkEncryptor::Overhead));
            EXPECT_EQ(Result.Memory.RequestedOutstandingBytes, 0U);
            EXPECT_EQ(Result.Memory.UpstreamOutstandingBytes, 0U);
        }
    }

    TEST(VmessDatagramBufferPerf, ReceivePayloadOwnership)
    {
        constexpr std::size_t PayloadBytes = 512U;
        constexpr std::size_t WarmupIterations = 8'192U;
        constexpr std::size_t MeasuredIterations = 65'536U;
        for (std::size_t Repetition = 1; Repetition <= 3U; ++Repetition)
        {
            const auto Result = RunOneReceiveSample(PayloadBytes, WarmupIterations, MeasuredIterations);
            std::cout << "T450_RECEIVE_RESULT {\"repetition\":" << Repetition
                      << ",\"payloadBytes\":" << PayloadBytes << ",\"datagrams\":" << Result.Datagrams
                      << ",\"lowerReads\":" << Result.LowerReads << ",\"lowerBytes\":" << Result.LowerBytes
                      << ",\"wireBytes\":" << Result.WireBytes
                      << ",\"outputCapacity\":" << Result.OutputCapacity
                      << ",\"nsPerDatagram\":" << Result.NanosecondsPerDatagram
                      << ",\"failures\":" << Result.Failures << "}\n";
            EXPECT_EQ(Result.Failures, 0U);
            EXPECT_EQ(Result.LowerReads, MeasuredIterations * 2U);
            EXPECT_EQ(Result.LowerBytes,
                      MeasuredIterations * (PayloadBytes + Vmess::ChunkEncryptor::Overhead));
            EXPECT_EQ(Result.WireBytes,
                      MeasuredIterations * (PayloadBytes + Vmess::ChunkEncryptor::Overhead));
            EXPECT_GE(Result.OutputCapacity, PayloadBytes);
        }
    }
} // namespace
