/**
 * @file TlsProbe.hpp
 * @brief Reality TLS record 测试的分段读写与完成观察。
 */
#pragma once

#include <Prism/Protocols/Transport/Reality/Session/TlsStream.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace
{
    /** @brief 测试写入协程借用的连接、载荷和结果。 */
    struct BufferedWriteRequest final
    {
        /** @brief 借用的写入端共享句柄。 */
        std::shared_ptr<Prism::Reality::Detail::TlsStream>& Writer;
        /** @brief 失败时需要取消的读取端共享句柄。 */
        std::shared_ptr<Prism::Reality::Detail::TlsStream>& Reader;
        /** @brief 借用的待写入载荷。 */
        std::vector<std::byte>& Payload;
        /** @brief 接收写半关闭是否成功的标志。 */
        bool& WriterPassed;
        /** @brief 接收失败诊断的字符串。 */
        std::string& Diagnostics;
    };

    /**
     * @brief 写入测试载荷并执行写半关闭。
     * @param Request 借用的测试状态，须保持有效至协程结束。
     * @return 等待写入尝试及可能的半关闭结束，结果保存在 Request 中。
     * @note 写入失败或短写时请求取消两端。
     */
    auto WriteBufferedRecords(BufferedWriteRequest Request)
        -> boost::asio::awaitable<void>
    {
        auto& Writer = Request.Writer;
        auto& Reader = Request.Reader;
        auto& Payload = Request.Payload;
        auto& WriterPassed = Request.WriterPassed;
        auto& Diagnostics = Request.Diagnostics;
        const auto Written = co_await Writer->WriteExact(Payload);
        if (Written.Failure.Failed() || Written.Bytes != Payload.size())
        {
            Diagnostics += " write=" + std::to_string(static_cast<int>(Written.Failure.Code)) +
                " bytes=" + std::to_string(Written.Bytes);
            (void)Writer->Cancel();
            (void)Reader->Cancel();
            co_return;
        }
        const auto Shutdown = co_await Writer->WriteShutdown();
        WriterPassed = Shutdown.has_value();
        if (!WriterPassed)
        {
            Diagnostics += " shutdown=" + std::to_string(static_cast<int>(Shutdown.error().Code));
        }
    }

    /** @brief 测试读取协程借用的连接、缓冲和结果。 */
    struct BufferedReadRequest final
    {
        /** @brief 失败时需要取消的写入端共享句柄。 */
        std::shared_ptr<Prism::Reality::Detail::TlsStream>& Writer;
        /** @brief 借用的读取端共享句柄。 */
        std::shared_ptr<Prism::Reality::Detail::TlsStream>& Reader;
        /** @brief 接收分段明文的缓冲。 */
        std::vector<std::byte>& Actual;
        /** @brief 接收读取终态是否为 EOF 的标志。 */
        bool& ReaderPassed;
        /** @brief 接收失败诊断的字符串。 */
        std::string& Diagnostics;
    };

    /**
     * @brief 分段读取测试载荷并检查后续 EOF。
     * @param Request 借用的测试状态，须保持有效至协程结束。
     * @return 等待读取尝试及可能的 EOF 检查结束，结果保存在 Request 中。
     * @note 分段读取失败、零进度或越界时请求取消两端。
     */
    auto ReadBufferedRecords(BufferedReadRequest Request)
        -> boost::asio::awaitable<void>
    {
        auto& Writer = Request.Writer;
        auto& Reader = Request.Reader;
        auto& Actual = Request.Actual;
        auto& ReaderPassed = Request.ReaderPassed;
        auto& Diagnostics = Request.Diagnostics;
        std::size_t Offset = 0;
        while (Offset < Actual.size())
        {
            const auto Requested = (std::min)(std::size_t{257U}, Actual.size() - Offset);
            const auto Read =
                co_await Reader->ReadSome(std::span<std::byte>(Actual).subspan(Offset, Requested));
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Requested)
            {
                Diagnostics += " read=" + std::to_string(static_cast<int>(Read.Failure.Code)) +
                    " bytes=" + std::to_string(Read.Bytes) + " requested=" + std::to_string(Requested);
                (void)Writer->Cancel();
                (void)Reader->Cancel();
                co_return;
            }
            Offset += Read.Bytes;
        }
        std::array<std::byte, 1> Extra{};
        const auto Eof = co_await Reader->ReadSome(Extra);
        ReaderPassed = Eof.Bytes == 0 && Eof.Failure.Code == Prism::Fault::Code::Eof;
        if (!ReaderPassed)
        {
            Diagnostics += " eof=" + std::to_string(static_cast<int>(Eof.Failure.Code)) +
                " bytes=" + std::to_string(Eof.Bytes);
        }
    }

    /** @brief 两个测试协程共用的完成观察。 */
    struct BufferedCompletion final
    {
        /** @brief 接收首个协程异常。 */
        std::exception_ptr& Failure;
        /** @brief 已完成的协程数量。 */
        std::size_t& Completed;
        /** @brief 两个协程完成后取消的定时器。 */
        boost::asio::steady_timer& Watchdog;
    };

    /**
     * @brief 保存首个异常，并在两个协程完成后取消超时等待。
     * @param State 借用的完成观察和定时器。
     * @param Error 本次协程交付的异常，可为空。
     */
    auto CompleteBufferedRecord(BufferedCompletion State, const std::exception_ptr Error)
        -> void
    {
        if (Error && !State.Failure)
        {
            State.Failure = Error;
        }
        if (++State.Completed == 2U)
        {
            (void)State.Watchdog.cancel();
        }
    }

} // namespace
