/**
 * @file TermRead.hpp
 * @brief VMess 读取测试的缓冲终态载体。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/any_io_executor.hpp>

#include <boost/asio/associated_cancellation_slot.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>

#include <boost/asio/cancellation_signal.hpp>

#include <boost/asio/cancellation_type.hpp>

#include <boost/asio/co_spawn.hpp>

#include <boost/asio/io_context.hpp>

#include <boost/asio/post.hpp>

#include <boost/asio/this_coro.hpp>

#include <boost/asio/use_awaitable.hpp>

#include <algorithm>

#include <array>

#include <chrono>

#include <cstddef>

#include <cstdint>

#include <cstring>

#include <exception>

#include <memory>

#include <optional>

#include <span>

#include <string>

#include <system_error>

#include <utility>

#include <vector>

#include <Prism/Contract/Io/CarrAct.hpp>

#include <Prism/Foundation/Fault/Category.hpp>

#include <Prism/Foundation/Memory/Pointer.hpp>

#include <Prism/Protocols/Vmess/AuthHeader.hpp>

#include <Prism/Protocols/Vmess/AuthId.hpp>

#include <Prism/Protocols/Vmess/ChunkCodec.hpp>

#include <Prism/Protocols/Vmess/Connection/Conn.hpp>

#include <Prism/Protocols/Vmess/Connection/ConnChunk.hpp>

#include <Prism/Protocols/Vmess/Connection/ConnIo.hpp>

#include <Prism/Protocols/Vmess/Connection/ConnSess.hpp>

#include <Prism/Protocols/Vmess/ReqCodec.hpp>

#include <Prism/Protocols/Vmess/Types.hpp>

#include <Prism/Transport/IoCarrier.hpp>


namespace
{
    /** @brief 简化 VMess 读取测试中的 Asio 类型引用。 */
    namespace Net = boost::asio;

    /** @brief 简化 VMess 读取测试中的失败类型引用。 */
    namespace Fault = Prism::Fault;

    /** @brief 简化 VMess 读取测试中的协议类型引用。 */
    namespace Vmess = Prism::Vmess;

    /** @brief VMess 测试使用的会话内存策略。 */
    using Memory = Prism::Memory::SessionResource<>;

    /** @brief 使用默认内存策略的 VMess 会话类型。 */
    using Session = Vmess::detail::ConnSess<Memory>;

    /** @brief 使用默认内存策略的 VMess I/O 类型。 */
    using ConnIo = Vmess::detail::ConnIo<Memory>;

    /** @brief 使用默认内存策略的 VMess chunk 类型。 */
    using ConnChunk = Vmess::detail::ConnChunk<Memory>;

    /** @brief VMess 测试使用的 16 字节密钥。 */
    using Key = std::array<std::uint8_t, 16>;

    /** @brief VMess 测试使用的 16 字节 nonce。 */
    using Nonce = std::array<std::uint8_t, 16>;

    /** @brief 缓存 wire 和终态；调用方持有取消信号至终态读取完成。 */
    class TermRead final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建运行在指定执行器上的缓冲终态传输。
         * @param Executor 驱动读取和完成投递的执行器。
         */
        explicit TermRead(Net::any_io_executor Executor)
            : Prism::IoCarrier(std::move(Executor))
        {
        }

        /**
         * @brief 追加后续读取要交付的字节。
         * @param Bytes 调用期间借用的输入字节。
         */
        auto QueueBytes(std::span<const std::byte> Bytes)
            -> void
        {
            if (ReadOffset_ == ReadBytes_.size())
            {
                ReadBytes_.clear();
                ReadOffset_ = 0;
            }
            ReadBytes_.insert(ReadBytes_.end(), Bytes.begin(), Bytes.end());
        }

        /**
         * @brief 保存缓冲字节耗尽后交付的终态。
         * @param Failure 按值接管的读取终态。
         * @param Signal 终态完成时触发的外部取消信号。
         * @details Signal 须保持有效至终态交付。
         */
        auto QueueTerminal(
            Fault::Failure Failure,
            Net::cancellation_signal* Signal)
            -> void
        {
            Terminal_ = std::move(Failure);
            Signal_ = Signal;
        }

        /**
         * @brief 查询已启动的读取次数。
         * @return StartRead 被调用的累计次数。
         */
        [[nodiscard]] auto ReadsDone() const noexcept
            -> std::size_t
        {
            return ReadsDone_;
        }

        /**
         * @brief 查询终态完成时是否观察到取消槽。
         * @return 最近终态回调的 handler 连接了取消槽时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SawCancellationSlot() const noexcept
            -> bool
        {
            return SawCancellationSlot_;
        }

        /**
         * @brief 查询本传输是否收到过关闭请求。
         * @return OnClose 已调用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto WasClosed() const noexcept
            -> bool
        {
            return WasClosed_;
        }

    protected:
        /**
         * @brief 提交一次缓冲读取或终态回执。
         * @param[out] Buffer 借用的输出缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收字节数和读取结果的完成回调。
         * @details 无字节且无终态时异步返回 WouldBlock。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++ReadsDone_;
            const auto Remaining = ReadBytes_.size() - ReadOffset_;
            const auto Count = (std::min)(Buffer.size(), Remaining);
            if (Count != 0U)
            {
                std::memcpy(Buffer.data(), ReadBytes_.data() + ReadOffset_, Count);
                ReadOffset_ += Count;
            }

            Prism::IoResult Result{Count, {}};
            auto* Signal = static_cast<Net::cancellation_signal*>(nullptr);
            if (Terminal_ && ReadOffset_ == ReadBytes_.size())
            {
                Result.Failure = std::move(*Terminal_);
                Terminal_.reset();
                Signal = std::exchange(Signal_, nullptr);
            }
            else if (Count == 0U)
            {
                Result.Failure = {Fault::Code::WouldBlock};
            }

            Net::post(
                Executor(),
                [this, Handler = std::move(Handler), Result = std::move(Result), Signal]() mutable
                {
                    CompleteRead(std::move(Handler), std::move(Result), Signal);
                });
        }

        /**
         * @brief 异步报告完整写入成功。
         * @param Buffer 仅在本调用期间读取的输入缓冲。
         * @param Handler 接收完整字节数和成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), {Buffer.size(), {}});
        }

        /**
         * @brief 异步报告写方向半关闭成功。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 标记测试传输已经收到关闭请求。
         * @return 固定表示关闭请求接受的空值。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            WasClosed_ = true;
            return {};
        }

        /**
         * @brief 接受取消请求且不改变缓冲终态。
         * @return 固定表示取消请求接受的空值。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /**
         * @brief 观察到取消槽并交付读取结果。
         * @param Handler 接收最终读取结果的完成回调。
         * @param Result 要异步交付的字节数和结果。
         * @param Signal 可为空的取消信号，用于在交付前发出取消。
         */
        auto CompleteRead(
            Completion Handler,
            Prism::IoResult Result,
            Net::cancellation_signal* Signal)
            -> void
        {
            if (Signal != nullptr)
            {
                SawCancellationSlot_ =
                    Net::get_associated_cancellation_slot(Handler).is_connected();
                Signal->emit(Net::cancellation_type::total);
            }
            Prism::IoCarrier::PostResult(
                Executor(), std::move(Handler), std::move(Result));
        }

        /** @brief 按顺序供 StartRead 交付的缓冲字节。 */
        std::vector<std::byte> ReadBytes_;

        /** @brief ReadBytes_ 中下一个待交付字节位置。 */
        std::size_t ReadOffset_{0};

        /** @brief StartRead 被调用的累计次数。 */
        std::size_t ReadsDone_{0};

        /** @brief 缓冲耗尽后交付一次并清除的终态。 */
        std::optional<Fault::Failure> Terminal_;

        /** @brief 终态交付前触发的借用取消信号。 */
        Net::cancellation_signal* Signal_{nullptr};

        /** @brief 最近终态回调是否携带已连接取消槽。 */
        bool SawCancellationSlot_{false};

        /** @brief 是否已收到关闭请求。 */
        bool WasClosed_{false};
    };
} // namespace
