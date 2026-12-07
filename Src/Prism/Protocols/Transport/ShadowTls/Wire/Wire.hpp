/**
 * @file Wire.hpp
 * @brief ShadowTLS ClientHello 构造与精确传输 I/O。
 * @details 仅包含无状态 wire 操作，不拥有连接或最终关闭权。
 */
#pragma once

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Transport/ShadowTls.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Shadowtls::Detail::Io
{
    namespace Net = boost::asio;

    /**
     * @brief 精确读取指定长度并保存同次读取终态。
     * @param Transport 底层载体句柄，须保持有效至协程结束。
     * @param[out] Buffer 输出缓冲，须保持有效至协程结束。
     * @param[in,out] PendingTerminal 保存的终态，须保持有效至协程结束。
     * @return 等待读取结束；成功返回字节数，失败返回分类和进度。
     * @details 读满时先交付字节，终态留给后续读取。
     */
    [[nodiscard]] inline auto ReadExact(const SharedIoTransport& Transport, std::span<std::uint8_t> Buffer,
        std::optional<Failure>& PendingTerminal)
        -> Net::awaitable<Result<std::size_t>>
    {
        if (Buffer.empty())
        {
            co_return std::size_t{0};
        }
        if (PendingTerminal)
        {
            co_return std::unexpected(*PendingTerminal);
        }
        auto Read = co_await Prism::Protocol::Common::ReadExactIo(Transport, Buffer);
        if (Read.Failure.Failed())
        {
            Failure Terminal;
            if (Read.Failure.Code == Prism::Fault::Code::WouldBlock)
            {
                Terminal = {Prism::Fault::Code::Eof, {}, Read.Bytes};
            }
            else
            {
                Terminal = FailureFromFault(Read.Failure, Read.Bytes);
            }
            PendingTerminal = Terminal;
            if (Read.Bytes == Buffer.size())
            {
                co_return Read.Bytes;
            }
            co_return std::unexpected(std::move(Terminal));
        }
        co_return Read.Bytes;
    }

    /**
     * @brief 读取完整 TLS record，并在同读终态前交付已完成记录。
     * @param Transport 底层载体句柄，须保持有效至协程结束。
     * @param[in,out] PendingTerminal 保存的终态，须保持有效至协程结束。
     * @return 等待读取结束；成功返回 record，失败返回分类和进度。
     */
    [[nodiscard]] inline auto ReadRecord(const SharedIoTransport& Transport,
        std::optional<Failure>& PendingTerminal)
        -> Net::awaitable<Result<std::vector<std::uint8_t>>>
    {
        std::array<std::uint8_t, TlsHdrsize> Header{};
        auto HeaderRead = co_await ReadExact(Transport, Header, PendingTerminal);
        if (!HeaderRead)
            co_return std::unexpected(HeaderRead.error());
        const auto Length = (static_cast<std::size_t>(Header[3]) << 8) | Header[4];
        if (Length != 0U && PendingTerminal)
        {
            co_return std::unexpected(*PendingTerminal);
        }
        if (Length > MaxTlsPlaintext)
        {
            co_return std::unexpected(FailureFromError(Error::BadLength, TlsHdrsize));
        }

        std::vector<std::uint8_t> Record(TlsHdrsize + Length);
        std::copy(Header.begin(), Header.end(), Record.begin());
        auto PayloadRead = co_await ReadExact(Transport, std::span<std::uint8_t>(Record).subspan(TlsHdrsize),
            PendingTerminal);
        if (!PayloadRead)
        {
            auto Cause = PayloadRead.error();
            Cause.Bytes += TlsHdrsize;
            PendingTerminal = Cause;
            co_return std::unexpected(std::move(Cause));
        }
        if (PendingTerminal)
            PendingTerminal->Bytes += TlsHdrsize;
        co_return Record;
    }

    /**
     * @brief 写出全部字节。
     * @param Transport 底层载体句柄，须保持有效至协程结束。
     * @param Data 待写字节，须保持有效且不变至协程结束。
     * @return 等待写入结束；成功返回字节数，失败返回分类和进度。
     */
    [[nodiscard]] inline auto SendBytes(const SharedIoTransport& Transport,
        std::span<const std::uint8_t> Data)
        -> Net::awaitable<Result<std::size_t>>
    {
        auto Written = co_await Prism::Protocol::Common::WriteAllIo(Transport, Data);
        if (Written.Failure.Failed())
        {
            if (Written.Failure.Code == Prism::Fault::Code::WouldBlock)
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::IoError, {}, Written.Bytes});
            }
            co_return std::unexpected(FailureFromFault(Written.Failure, Written.Bytes));
        }
        co_return Written.Bytes;
    }
} // namespace Prism::Shadowtls::Detail::Io

namespace Prism::Shadowtls::Detail::Wire
{
    /**
     * @brief 构造简化 ClientHello 模板。
     * @param ClientRandom 客户端随机数；不足 32 字节时不复制。
     * @return 包含占位 SessionId 的 record 模板字节。
     */
    [[nodiscard]] inline auto BuildClientHello(std::span<const std::uint8_t> ClientRandom)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Hello(TlsHdrsize + SessionIdStart + TlsSessionIdSz + 16, 0);
        Hello[0] = 0x16;
        Hello[TlsHdrsize] = HsTypeClienthello;
        Hello[TlsHdrsize + SessionIdStart - 1] = TlsSessionIdSz;
        if (ClientRandom.size() >= TlsRndSize)
        {
            std::memcpy(Hello.data() + TlsHdrsize + 1 + 3 + 2, ClientRandom.data(), TlsRndSize);
        }
        return Hello;
    }
} // namespace Prism::Shadowtls::Detail::Wire
