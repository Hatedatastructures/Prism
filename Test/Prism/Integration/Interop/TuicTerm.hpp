/**
 * @file TuicTerm.hpp
 * @brief TUIC 互操作的 stream echo 和完整响应读取契约。
 */
#pragma once

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <limits>
#include <span>

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Testing::TuicInterop::Detail
{
    namespace Net = boost::asio;

    /** @brief 记录已交付字节以及本次操作观察到的终止状态。 */
    struct EchoCompletion final
    {
        /** @brief 已回写或读取的字节数。 */
        std::size_t Bytes{0};
        /** @brief 完整交付时同时观察到的终止状态。 */
        Prism::Fault::Failure Terminal{};
    };

    /**
     * @brief 回写读取的字节，直至读到 EOF。
     * @param Carrier 借用的传输，须保持有效直至协程完成。
     * @param Buffer 读写共用的缓冲，须保持有效且不被外部修改直至协程完成。
     * @return EOF 时返回已回写字节和终止状态；读写失败或无进展时返回错误。
     * @details 同次读出的字节先于读终态处理。
     */
    [[nodiscard]] inline auto EchoPeerStream(
        Prism::IoCarrier& Carrier,
        std::span<std::byte> Buffer)
        -> Net::awaitable<std::expected<EchoCompletion, Prism::Fault::Failure>>
    {
        std::size_t EchoedBytes = 0;
        while (true)
        {
            const auto Read = co_await Carrier.ReadSome(Buffer);
            if (Read.Bytes > Buffer.size())
            {
                co_return std::unexpected(Prism::Fault::Failure{
                    Prism::Fault::Code::InvalidArgument, Read.Failure.Native});
            }

            std::size_t Offset = 0;
            while (Offset < Read.Bytes)
            {
                const auto Remaining = Read.Bytes - Offset;
                const auto WriteWindow = std::span<const std::byte>(Buffer).subspan(
                    Offset, Remaining);
                const auto Written = co_await Carrier.WriteSome(WriteWindow);
                if (Written.Bytes > Remaining)
                {
                    co_return std::unexpected(Prism::Fault::Failure{
                        Prism::Fault::Code::InvalidArgument, Written.Failure.Native});
                }
                Offset += Written.Bytes;
                if (Written.Failure.Failed())
                {
                    co_return std::unexpected(Written.Failure);
                }
                if (Written.Bytes == 0)
                {
                    co_return std::unexpected(
                        Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                }
            }

            if (Read.Bytes > (std::numeric_limits<std::size_t>::max)() - EchoedBytes)
            {
                co_return std::unexpected(Prism::Fault::Failure{
                    Prism::Fault::Code::InvalidArgument});
            }
            EchoedBytes += Read.Bytes;
            if (Read.Failure.Failed())
            {
                if (Read.Failure.Code == Prism::Fault::Code::Eof)
                {
                    co_return EchoCompletion{EchoedBytes, Read.Failure};
                }
                co_return std::unexpected(Read.Failure);
            }
            if (Read.Bytes == 0)
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
        }
    }

    /**
     * @brief 读取指定长度的响应。
     * @param Carrier 借用的传输，须保持有效直至协程完成。
     * @param Payload 接收缓冲，须保持有效且不被外部修改直至协程完成。
     * @return 读满且无错或同次 EOF 时返回字节数及终态；其他终态或无进展时返回错误。
     * @details 完整负载与 EOF 可一并交付。
     */
    [[nodiscard]] inline auto ReadExpectedPayload(
        Prism::IoCarrier& Carrier,
        std::span<std::byte> Payload)
        -> Net::awaitable<std::expected<EchoCompletion, Prism::Fault::Failure>>
    {
        std::size_t Offset = 0;
        while (Offset < Payload.size())
        {
            const auto Window = Payload.subspan(Offset);
            const auto Read = co_await Carrier.ReadSome(Window);
            if (Read.Bytes > Window.size())
            {
                co_return std::unexpected(Prism::Fault::Failure{
                    Prism::Fault::Code::InvalidArgument, Read.Failure.Native});
            }
            Offset += Read.Bytes;
            if (Read.Failure.Failed())
            {
                if (Read.Failure.Code == Prism::Fault::Code::Eof &&
                    Offset == Payload.size())
                {
                    co_return EchoCompletion{Offset, Read.Failure};
                }
                co_return std::unexpected(Read.Failure);
            }
            if (Read.Bytes == 0)
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
        }
        co_return EchoCompletion{Offset, {}};
    }
}
