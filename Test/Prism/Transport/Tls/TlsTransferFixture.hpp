/** @file TlsTransferFixture.hpp @brief TLS 测试流的双向传输与内容校验夹具。 */
#pragma once
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <chrono>
#include <stdexcept>
#include <string>
#include <vector>
#include "TlsFixture.hpp"

namespace Prism::Test::TlsTransferFixture
{
    namespace Net = boost::asio;
    namespace Cost = Prism::Test::TlsFixture;
    using Net::experimental::awaitable_operators::operator&&;
    constexpr std::size_t FullCheckEveryChunks = 256;

    struct TransferCounters final
    {
        std::size_t Bytes{0};
        std::size_t LogicalChunks{0};
        std::size_t WriteAttempts{0};
        std::size_t WritePartials{0};
        std::size_t ReadAttempts{0};
        std::size_t ReadPartials{0};
    };

    struct TransferObservation final
    {
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
    };

    struct MeasurementEvidence final
    {
        const TransferObservation& Observation;
        const Cost::TlsMetadata& Metadata;
        const std::string& SocketOptions;
    };

    struct TransferRequest final
    {
        std::size_t Bytes{0};
        bool FullVerify{false};
        bool Timed{true};
    };

    struct TransferPlan final
    {
        TransferRequest Request;
        const char* Label{""};
    };

    template <typename WriteStream, typename ReadStream>
    struct TransferStreams final
    {
        TransferStreams(WriteStream& WriteValue, ReadStream& ReadValue) : Write(WriteValue), Read(ReadValue)
        {
        }

        WriteStream& Write;
        ReadStream& Read;
    };

    class ChunkVerifier final
    {
    public:
        ChunkVerifier(const std::vector<std::byte>& Template, const bool FullVerify, const char* Label)
            : Expected_(Template), FullVerify_(FullVerify), Label_(Label)
        {
        }

        auto Check(const std::vector<std::byte>& Received, const std::size_t Offset) -> void
        {
            Cost::SetChunkOffset(Expected_, Offset);
            if (FullVerify_ || (Offset / Cost::WriteBytes) % FullCheckEveryChunks == 0)
            {
                if (!Cost::MatchesChunk(Expected_, Received))
                    throw std::runtime_error(std::string{Label_} + " peer plaintext mismatch");
            }
            else if (!Cost::MatchesChunkHeader(Received, Offset))
            {
                throw std::runtime_error(std::string{Label_} + " peer offset mismatch");
            }
        }

    private:
        std::vector<std::byte> Expected_;
        bool FullVerify_{false};
        const char* Label_{nullptr};
    };

    template <typename StreamType>
    auto WriteSomeLoop(StreamType& Stream, const TransferPlan& Plan, TransferCounters& Counters)
        -> Net::awaitable<void>
    {
        auto Chunk = Cost::MakeChunkTemplate(0x75C1ULL);
        for (std::size_t Offset = 0; Offset < Plan.Request.Bytes; Offset += Cost::WriteBytes)
        {
            Cost::SetChunkOffset(Chunk, Offset);
            std::size_t Written = 0;
            while (Written != Chunk.size())
            {
                const auto Remaining = Chunk.size() - Written;
                ++Counters.WriteAttempts;
                const auto [Error, Count] = co_await Stream.async_write_some(
                    Net::buffer(Chunk.data() + Written, Remaining), Net::as_tuple(Net::use_awaitable));
                if (Error || Count == 0)
                    throw std::runtime_error(std::string{Plan.Label} + " async_write_some failed");
                if (Count > Remaining)
                    throw std::runtime_error(std::string{Plan.Label} + " write returned more than requested");
                if (Count < Remaining)
                    ++Counters.WritePartials;
                Written += Count;
            }
            ++Counters.LogicalChunks;
        }
    }

    template <typename StreamType>
    auto ReadSomeLoop(StreamType& Stream, const TransferPlan& Plan, TransferCounters& Counters)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Received(Cost::WriteBytes);
        ChunkVerifier Verifier{Cost::MakeChunkTemplate(0x75C1ULL), Plan.Request.FullVerify, Plan.Label};
        for (std::size_t Offset = 0; Offset < Plan.Request.Bytes; Offset += Cost::WriteBytes)
        {
            std::size_t ReadBytes = 0;
            while (ReadBytes != Received.size())
            {
                const auto Remaining = Received.size() - ReadBytes;
                ++Counters.ReadAttempts;
                const auto [Error, Count] = co_await Stream.async_read_some(
                    Net::buffer(Received.data() + ReadBytes, Remaining), Net::as_tuple(Net::use_awaitable));
                if (Error || Count == 0)
                    throw std::runtime_error(std::string{Plan.Label} + " async_read_some failed");
                if (Count > Remaining)
                    throw std::runtime_error(std::string{Plan.Label} + " read returned more than requested");
                if (Count < Remaining)
                    ++Counters.ReadPartials;
                ReadBytes += Count;
            }
            Verifier.Check(Received, Offset);
            Counters.Bytes += Cost::WriteBytes;
        }
    }

    template <typename WriteStream, typename ReadStream>
    auto TransferSome(TransferStreams<WriteStream, ReadStream> Streams, const TransferPlan& Plan,
        TransferCounters& Counters) -> Net::awaitable<TransferObservation>
    {
        if (!Plan.Request.Timed)
        {
            co_await (
                WriteSomeLoop(Streams.Write, Plan, Counters) && ReadSomeLoop(Streams.Read, Plan, Counters));
            co_return TransferObservation{};
        }
        const auto CpuStart = Cost::ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        co_await (WriteSomeLoop(Streams.Write, Plan, Counters) && ReadSomeLoop(Streams.Read, Plan, Counters));
        const auto WallEnd = std::chrono::steady_clock::now();
        const auto CpuEnd = Cost::ProcessCpuNanoseconds();
        const auto CpuDelta = CpuStart != 0 && CpuEnd >= CpuStart ? CpuEnd - CpuStart : 0;
        co_return TransferObservation{
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
            CpuDelta};
    }

} // namespace Prism::Test::TlsTransferFixture
