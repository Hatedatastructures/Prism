/**
 * @file CarrierRecord.hpp
 * @brief Reality carrier 的 TLS record 读写。
 * @details 负责在 Transmission 上完整读取/写入 TLS record，统一处理
 *          短读、短写、干净 EOF 和底层 I/O 错误。
 */
#pragma once

#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Reality::Detail
{

    using Bytes = std::vector<std::uint8_t>;
    namespace Net = boost::asio;

    /// 一次 TLS record 读取的完整结果；失败时 Record 为空。
    struct RecordReadOutcome final
    {
        std::span<std::uint8_t> Record;
        Prism::Fault::Failure Failure;
        bool CleanEof{false};
    };

    /**
     * @brief 读取指定长度的数据。
     * @param Transport 底层传输，所有权由调用方保留
     * @param Buffer 目标缓冲区
     * @return 保留部分字节和原生 cause 的传输结果。
     */
    [[nodiscard]] inline auto ReadExact(
        Prism::SharedTransmission &Transport,
        std::span<std::byte> Buffer,
        std::optional<Prism::Fault::Failure> &PendingTerminal)
        -> Net::awaitable<Prism::IoResult>
    {
        if (Buffer.empty())
        {
            co_return Prism::IoResult{};
        }
        if (PendingTerminal)
        {
            co_return Prism::IoResult{0, *PendingTerminal};
        }
        auto Result = co_await Prism::Protocol::Common::ReadExactIo(
            Transport,
            std::span<std::uint8_t>(reinterpret_cast<std::uint8_t *>(Buffer.data()), Buffer.size()));
        if (Result.Failure.Failed())
        {
            PendingTerminal = Result.Failure;
        }
        co_return Result;
    }

    /**
     * @brief 写入完整的数据缓冲区。
     * @param Transport 底层传输，所有权由调用方保留
     * @param Buffer 待写入的字节
     * @return 保留部分字节和原生 cause 的传输结果。
     */
    [[nodiscard]] inline auto WriteAll(Prism::SharedTransmission &Transport,
                                       std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Prism::Protocol::Common::WriteAllIo(
            Transport,
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t *>(Buffer.data()), Buffer.size()));
    }

    /**
     * @brief 读取一个完整的 TLS record。
     * @param Transport 底层传输，所有权由调用方保留
     * @param Record 复用的拥有型缓冲区
     * @return 包含五字节头的完整 record 视图；失败保留真实 Native cause 和
     *         record 边界 EOF 状态。
     */
    [[nodiscard]] inline auto ReadRecordInto(Prism::SharedTransmission& Transport,
        std::optional<Prism::Fault::Failure>& PendingTerminal, Bytes& Record)
        -> Net::awaitable<RecordReadOutcome>
    {
        Record.clear();
        std::array<std::byte, 5> Header{};
        const auto HeaderRead = co_await ReadExact(Transport, Header, PendingTerminal);
        if (HeaderRead.Failure.Failed() && HeaderRead.Bytes != Header.size())
        {
            const auto CleanEof = HeaderRead.Bytes == 0 &&
                (HeaderRead.Failure.Code == Prism::Fault::Code::Eof ||
                    HeaderRead.Failure.Code == Prism::Fault::Code::WouldBlock);
            co_return RecordReadOutcome{{}, HeaderRead.Failure, CleanEof};
        }
        const auto *BytesHeader = reinterpret_cast<const std::uint8_t *>(Header.data());
        const auto Length = static_cast<std::size_t>(BytesHeader[3]) << 8 | BytesHeader[4];
        Record.resize(5U + Length);
        std::copy(BytesHeader, BytesHeader + 5, Record.begin());
        const auto PayloadRead = co_await ReadExact(
            Transport,
            std::span<std::byte>(reinterpret_cast<std::byte *>(Record.data() + 5), Length),
            PendingTerminal);
        if (PayloadRead.Failure.Failed() && PayloadRead.Bytes != Length)
        {
            co_return RecordReadOutcome{{}, PayloadRead.Failure, false};
        }
        co_return RecordReadOutcome{std::span<std::uint8_t>(Record), {}, false};
    }

    /**
     * @brief 读取一个完整的 TLS record。
     * @details 该兼容入口返回拥有型 record；稳态调用者使用 ReadRecordInto
     *          复用缓冲区。
     */
    [[nodiscard]] inline auto ReadRecord(Prism::SharedTransmission& Transport,
        std::optional<Prism::Fault::Failure>& PendingTerminal, bool* CleanEof = nullptr)
        -> Net::awaitable<std::expected<Bytes, Prism::Fault::Failure>>
    {
        Bytes Record;
        const auto Read = co_await ReadRecordInto(Transport, PendingTerminal, Record);
        if (Read.Failure.Failed())
        {
            if (CleanEof != nullptr)
            {
                *CleanEof = Read.CleanEof;
            }
            co_return std::unexpected(Read.Failure);
        }
        if (CleanEof != nullptr)
        {
            *CleanEof = false;
        }
        co_return std::move(Record);
    }

} // namespace Prism::Reality::Detail
