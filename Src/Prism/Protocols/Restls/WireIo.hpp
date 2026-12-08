/**
 * @file WireIo.hpp
 * @brief Restls 记录面 typed wire I/O：精确读、整段写与记录帧读取。
 */
#pragma once

#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Restls.hpp>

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

namespace Prism::Restls::Detail
{
    namespace Net = boost::asio;

    /**
     * @brief 原生错误 → Restls 分类；Native 仍由 WireFailure 原样保存。
     * @param ErrorCode 待分类的原生错误码。
     * @return 无错误返回 None；EOF、取消和超时分别返回对应分类，其余返回 IoError。
     */
    [[nodiscard]] inline auto MapWireError(const std::error_code& ErrorCode) noexcept
        -> Prism::Error
    {
        if (!ErrorCode)
            return Prism::Error::None;
        const auto Code = Prism::Fault::ToCode(ErrorCode);
        if (Code == Prism::Fault::Code::Eof)
            return Prism::Error::UnexpectedEof;
        if (Code == Prism::Fault::Code::Canceled ||
            ErrorCode == std::make_error_code(std::errc::operation_canceled))
            return Prism::Error::Canceled;
        if (Code == Prism::Fault::Code::Timeout || ErrorCode == std::make_error_code(std::errc::timed_out))
            return Prism::Error::Timeout;
        return Prism::Error::IoError;
    }

    /**
     * @brief 映射 Restls 分类，并仅保留输入携带的原生 I/O cause。
     * @param Value 待分类的失败信息。
     * @param Bytes 已处理的 wire 字节数。
     * @return 包含映射分类、原生原因和进度的 Restls 失败。
     */
    [[nodiscard]] inline auto WireFailure(const Prism::Fault::Failure& Value,
        const std::size_t Bytes = 0) noexcept
        -> Failure
    {
        const auto Classification = Prism::Fault::ToNative(Value);
        return {MapWireError(Classification), Value.Native, Bytes};
    }

    /**
     * @brief 将零进度或越界 wire 行为归类为 I/O 失败。
     * @param Bytes 已处理的 wire 字节数。
     * @return 带 I/O 错误和指定进度的 Restls 失败。
     */
    [[nodiscard]] inline auto InvalidProgress(const std::size_t Bytes = 0) noexcept
        -> Failure
    {
        return {Prism::Error::IoError, std::make_error_code(std::errc::io_error), Bytes};
    }

    /**
     * @brief 精确读取指定字节数；底层失败完整保留原生 cause。
     * @param Transport 读取 owner 的共享引用，须保持有效至协程结束。
     * @param[out] Buffer 接收数据，须保持有效至协程结束。
     * @param[in,out] PendingTerminal 保存的终态，须保持有效至协程结束。
     * @return 等待读取结束；失败返回 Restls 分类和原生原因。
     * @details 读满时先交付数据，终态留给后续读取。
     */
    [[nodiscard]] inline auto ReadExactWire(const SharedIoTransport& Transport,
        std::span<std::uint8_t> Buffer, std::optional<Failure>& PendingTerminal)
        -> Net::awaitable<Result<void>>
    {
        if (Buffer.empty())
        {
            co_return Result<void>{};
        }
        if (PendingTerminal)
        {
            auto FailureValue = *PendingTerminal;
            FailureValue.Bytes = 0;
            co_return std::unexpected(std::move(FailureValue));
        }
        const auto Read = co_await Prism::Protocol::Common::ReadExactIo(Transport, Buffer);
        if (Read.Failure.Failed())
        {
            Failure FailureValue;
            if (Read.Failure.Code == Prism::Fault::Code::WouldBlock)
            {
                FailureValue = {Prism::Error::UnexpectedEof, {}, Read.Bytes};
            }
            else
            {
                FailureValue = WireFailure(Read.Failure, Read.Bytes);
            }
            PendingTerminal = FailureValue;
            if (Read.Bytes == Buffer.size())
            {
                co_return Result<void>{};
            }
            co_return std::unexpected(std::move(FailureValue));
        }
        co_return Result<void>{};
    }

    /**
     * @brief 循环短写直至全部字节发出；不使用 out-error 或 bool 双结果。
     * @param Transport 写入 owner 的共享引用；协程期间保持有效。
     * @param Buffer 待写字节，须保持有效且不变至协程结束。
     * @return 等待写入结束；失败返回分类和原生原因。
     */
    [[nodiscard]] inline auto SendAllWire(const SharedIoTransport& Transport,
        std::span<const std::uint8_t> Buffer)
        -> Net::awaitable<Result<void>>
    {
        const auto Written = co_await Prism::Protocol::Common::WriteAllIo(Transport, Buffer);
        if (Written.Failure.Failed())
        {
            if (Written.Failure.Code == Prism::Fault::Code::WouldBlock)
            {
                co_return std::unexpected(InvalidProgress(Written.Bytes));
            }
            co_return std::unexpected(WireFailure(Written.Failure, Written.Bytes));
        }
        co_return Result<void>{};
    }

    /**
     * @brief 将一条记录帧读入调用方复用缓冲；TLS alert 映射为 UnexpectedEof。
     * @param Transport 读取 owner 的共享引用，须保持有效至协程结束。
     * @param[out] Wire 接收完整记录的复用缓冲；失败时清空。
     * @param[in,out] PendingTerminal 保存的终态，须保持有效至协程结束。
     * @return 等待读取结束；成功无值，失败返回分类和进度。
     */
    [[nodiscard]] inline auto ReadRecordWireInto(const SharedIoTransport& Transport,
        std::vector<std::uint8_t>& Wire, std::optional<Failure>& PendingTerminal)
        -> Net::awaitable<Result<void>>
    {
        Wire.clear();
        if (PendingTerminal)
        {
            co_return std::unexpected(*PendingTerminal);
        }
        std::array<std::uint8_t, TlsHdrlen> Header{};
        const auto HeaderResult = co_await ReadExactWire(Transport, Header, PendingTerminal);
        if (!HeaderResult)
        {
            co_return std::unexpected(HeaderResult.error());
        }
        if (Header[0] == 0x15)
        {
            co_return std::unexpected(Failure{Prism::Error::UnexpectedEof, {}, Header.size()});
        }

        const auto PayloadLength = (static_cast<std::size_t>(Header[3]) << 8U) | Header[4];
        const auto HasApplicationAuthenticationHeader =
            Header[0] == TlsApplicationData && PayloadLength < AuthHdrlen;
        if (HasApplicationAuthenticationHeader || PayloadLength > MaxRecordPayload)
        {
            co_return std::unexpected(Failure{Prism::Error::BadLength, {}, Header.size()});
        }

        Wire.resize(TlsHdrlen + PayloadLength);
        std::copy(Header.begin(), Header.end(), Wire.begin());
        const auto PayloadResult = co_await ReadExactWire(Transport,
            std::span<std::uint8_t>(Wire).subspan(TlsHdrlen), PendingTerminal);
        if (!PayloadResult)
        {
            auto FailureValue = PayloadResult.error();
            FailureValue.Bytes += Header.size();
            PendingTerminal = FailureValue;
            Wire.clear();
            co_return std::unexpected(std::move(FailureValue));
        }
        if (PendingTerminal)
        {
            PendingTerminal->Bytes = 0;
        }
        co_return Result<void>{};
    }

    /**
     * @brief 读取一条记录帧；TLS alert 映射为 UnexpectedEof。
     * @param Transport 读取 owner 的共享引用，须保持有效至协程结束。
     * @param[in,out] PendingTerminal 保存的终态，须保持有效至协程结束。
     * @return 等待读取结束；成功返回 record，失败返回分类和进度。
     */
    [[nodiscard]] inline auto ReadRecordWire(const SharedIoTransport& Transport,
        std::optional<Failure>& PendingTerminal)
        -> Net::awaitable<Result<std::vector<std::uint8_t>>>
    {
        std::vector<std::uint8_t> Wire;
        const auto ReadResult = co_await ReadRecordWireInto(Transport, Wire, PendingTerminal);
        if (!ReadResult)
        {
            co_return std::unexpected(ReadResult.error());
        }
        co_return Wire;
    }
} // namespace Prism::Restls::Detail
