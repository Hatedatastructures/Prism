/** @file Transfer.hpp @brief TLS 测试流的双向传输与内容校验夹具。 */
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
    /** @brief 非全量校验模式下，两次完整数据校验之间的块数。 */
    constexpr std::size_t FullCheckEveryChunks = 256;

    /** @brief 记录传输字节数、逻辑块及读写尝试。 */
    struct TransferCounters final
    {
        /** @brief 已接收并校验的明文字节数。 */
        std::size_t Bytes{0};
        /** @brief 已完整发送的逻辑块数。 */
        std::size_t LogicalChunks{0};
        /** @brief 发起底层写入的次数。 */
        std::size_t WriteAttempts{0};
        /** @brief 单次写入少于请求字节数的次数。 */
        std::size_t WritePartials{0};
        /** @brief 发起底层读取的次数。 */
        std::size_t ReadAttempts{0};
        /** @brief 单次读取少于请求字节数的次数。 */
        std::size_t ReadPartials{0};
    };

    /** @brief 已计时传输的墙钟和进程 CPU 纳秒数。 */
    struct TransferObservation final
    {
        /** @brief 传输墙钟耗时，单位为纳秒。 */
        std::uint64_t WallNs{0};
        /** @brief 传输消耗的进程 CPU 时间，单位为纳秒。 */
        std::uint64_t CpuNs{0};
    };

    /** @brief 借用传输测量、TLS 元数据和 socket 配置。 */
    struct MeasurementEvidence final
    {
        /** @brief 借用的传输耗时。 */
        const TransferObservation& Observation;
        /** @brief 借用的 TLS 协商元数据。 */
        const Cost::TlsMetadata& Metadata;
        /** @brief 借用的 socket 配置说明。 */
        const std::string& SocketOptions;
    };

    /** @brief 指定传输预算、校验方式和是否计时。 */
    struct TransferRequest final
    {
        /** @brief 计划传输的数据预算，单位为字节。 */
        std::size_t Bytes{0};
        /** @brief 是否对每个数据块执行完整校验。 */
        bool FullVerify{false};
        /** @brief 是否采集传输耗时。 */
        bool Timed{true};
    };

    /** @brief 保存传输测试请求及其标签。 */
    struct TransferPlan final
    {
        /** @brief 数据量、校验和计时配置。 */
        TransferRequest Request;
        /** @brief 错误消息使用的借用标签。 */
        const char* Label{""};
    };

    /**
     * @brief 借用一对用于写入和读取的测试流。
     * @tparam WriteStream 写入流类型。
     * @tparam ReadStream 读取流类型。
     */
    template <typename WriteStream, typename ReadStream>
    struct TransferStreams final
    {
        /**
         * @brief 保存一对借用的测试流。
         * @param WriteValue 发送数据的流，须活到借用结束。
         * @param ReadValue 接收数据的流，须活到借用结束。
         */
        TransferStreams(WriteStream& WriteValue, ReadStream& ReadValue) : Write(WriteValue), Read(ReadValue)
        {
        }

        /** @brief 借用的写入流。 */
        WriteStream& Write;
        /** @brief 借用的读取流。 */
        ReadStream& Read;
    };

    /** @brief 按测试配置校验接收到的数据块。 */
    class ChunkVerifier final
    {
    public:
        /**
         * @brief 保存预期内容、校验方式和错误标签。
         * @param Template 用于复制的预期数据块。
         * @param FullVerify 是否对每个数据块完整校验。
         * @param Label 借用的错误标签，须活到本对象销毁。
         */
        ChunkVerifier(const std::vector<std::byte>& Template, const bool FullVerify, const char* Label)
            : Expected_(Template), FullVerify_(FullVerify), Label_(Label)
        {
        }

        /**
         * @brief 按配置校验收到的数据块或块头。
         * @param Received 待校验的数据块。
         * @param Offset 数据块在传输中的字节偏移。
         * @throws std::runtime_error 内容或块头不匹配时抛出。
         */
        auto Check(const std::vector<std::byte>& Received, const std::size_t Offset)
            -> void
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
        /** @brief 用于校验的预期数据块。 */
        std::vector<std::byte> Expected_;
        /** @brief 是否对每个数据块完整校验。 */
        bool FullVerify_{false};
        /** @brief 借用的错误消息标签。 */
        const char* Label_{nullptr};
    };

    /**
     * @brief 按完整数据块循环写入测试流。
     * @tparam StreamType 支持异步部分写入的流类型。
     * @param Stream 借用的写入流，须保持有效至等待结束。
     * @param Plan 借用的传输计划和标签，须保持有效至等待结束。
     * @param[in,out] Counters 借用的计数器，须保持有效至等待结束。
     * @return 等待所有数据块写完；写入失败或零进度时抛出异常。
     */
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

    /**
     * @brief 按完整数据块循环读取并校验测试流。
     * @tparam StreamType 支持异步部分读取的流类型。
     * @param Stream 借用的读取流，须保持有效至等待结束。
     * @param Plan 借用的传输计划和标签，须保持有效至等待结束。
     * @param[in,out] Counters 借用的计数器，须保持有效至等待结束。
     * @return 等待所有数据块读取并校验；读取或校验失败时抛出异常。
     */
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

    /**
     * @brief 并发驱动测试流读写并校验接收内容。
     * @tparam WriteStream 写入流类型。
     * @tparam ReadStream 读取流类型。
     * @param Streams 借用的读写流，须存活至等待结束。
     * @param Plan 借用的传输计划，及其 Label 指向的文本，须存活至等待结束。
     * @param[in,out] Counters 借用的计数器，须存活至等待结束。
     * @return 等待读写结束；计时时返回耗时，未计时时返回零值。
     * @note 传输按完整块进行，非整块预算会向上取整。
     */
    template <typename WriteStream, typename ReadStream>
    auto TransferSome(TransferStreams<WriteStream, ReadStream> Streams, const TransferPlan& Plan,
                      TransferCounters& Counters)
        -> Net::awaitable<TransferObservation>
    {
        if (!Plan.Request.Timed)
        {
            co_await (WriteSomeLoop(Streams.Write, Plan, Counters) &&
                      ReadSomeLoop(Streams.Read, Plan, Counters));
            co_return TransferObservation{};
        }
        const auto CpuStart = Cost::ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        co_await (WriteSomeLoop(Streams.Write, Plan, Counters) && ReadSomeLoop(Streams.Read, Plan, Counters));
        const auto WallEnd = std::chrono::steady_clock::now();
        const auto CpuEnd = Cost::ProcessCpuNanoseconds();
        std::uint64_t CpuDelta = 0;
        if (CpuStart != 0 && CpuEnd >= CpuStart)
        {
            CpuDelta = CpuEnd - CpuStart;
        }
        co_return TransferObservation{
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
            CpuDelta};
    }

} // namespace Prism::Test::TlsTransferFixture
