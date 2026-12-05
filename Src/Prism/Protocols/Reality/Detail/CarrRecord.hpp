/**
 * @file CarrRecord.hpp
 * @brief Reality carrier 的 TLS record 读写。
 * @details 保留部分读写和底层错误。
 */
#pragma once

#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Reality::Detail
{

    using Bytes = std::vector<std::uint8_t>;
    namespace Net = boost::asio;

    /** @brief 一次 TLS record 读取的结果。 */
    struct RecordReadOutcome final
    {
        /** @brief 成功时借用调用方的完整 record 缓冲；失败时为空。 */
        std::span<std::uint8_t> Record;
        /** @brief 读取失败信息；成功时为空错误。 */
        Prism::Fault::Failure Failure;
        /** @brief 未读到帧头且遇到 EOF 或 WouldBlock 时为 true。 */
        bool CleanEof{false};
    };

    /**
     * @brief 读取指定长度的数据。
     * @param Transport 借用的底层传输，须保持有效至协程结束。
     * @param[out] Buffer 目标缓冲，须保持有效至协程结束。
     * @param[in,out] PendingTerminal 保存并重放读取失败，须保持有效至协程结束。
     * @return 等待读取结束，交付已读字节数和失败信息。
     */
    [[nodiscard]] inline auto ReadExact(Prism::SharedIoCarrier& Transport, std::span<std::byte> Buffer,
                                        std::optional<Prism::Fault::Failure>& PendingTerminal)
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
            std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(Buffer.data()), Buffer.size()));
        if (Result.Failure.Failed())
        {
            PendingTerminal = Result.Failure;
        }
        co_return Result;
    }

    /**
     * @brief 写入完整的数据缓冲区。
     * @param Transport 借用的底层传输，须保持有效至协程结束。
     * @param Buffer 待写入字节，须保持有效且不变至协程结束。
     * @return 等待写入结束，交付已写字节数和失败信息。
     */
    [[nodiscard]] inline auto WriteAll(Prism::SharedIoCarrier& Transport, std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Prism::Protocol::Common::WriteAllIo(
            Transport,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Buffer.data()),
                                          Buffer.size()));
    }

    /**
     * @brief 读取一个完整的 TLS record。
     * @param Transport 借用的底层传输，须保持有效至协程结束。
     * @param[in,out] PendingTerminal 保存并重放读取失败，须保持有效至协程结束。
     * @param[in,out] Record 复用缓冲，须保持有效至协程结束；失败时可能已部分写入。
     * @return 等待 record 读取结束，交付错误或借用 Record 的完整 record 视图。
     * @details 视图在 Record 修改或销毁时失效。
     */
    [[nodiscard]] inline auto ReadRecordInto(Prism::SharedIoCarrier& Transport,
                                             std::optional<Prism::Fault::Failure>& PendingTerminal,
                                             Bytes& Record)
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
        const auto* BytesHeader = reinterpret_cast<const std::uint8_t*>(Header.data());
        const auto Length = static_cast<std::size_t>(BytesHeader[3]) << 8 | BytesHeader[4];
        Record.resize(5U + Length);
        std::copy(BytesHeader, BytesHeader + 5, Record.begin());
        const auto PayloadRead = co_await ReadExact(
            Transport, std::span<std::byte>(reinterpret_cast<std::byte*>(Record.data() + 5), Length),
            PendingTerminal);
        if (PayloadRead.Failure.Failed() && PayloadRead.Bytes != Length)
        {
            co_return RecordReadOutcome{{}, PayloadRead.Failure, false};
        }
        co_return RecordReadOutcome{std::span<std::uint8_t>(Record), {}, false};
    }

} // namespace Prism::Reality::Detail
