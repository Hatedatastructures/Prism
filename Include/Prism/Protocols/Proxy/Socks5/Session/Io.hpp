/**
 * @file Io.hpp
 * @brief SOCKS5 流连接的底层传输与预读缓冲。
 * @details 提供精确读写和预读终态的保存。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Socks5
{

    namespace Net = boost::asio;

    /**
     * @class ConnIo
     * @brief 保存 SOCKS5 连接的底层载体和预读缓冲。
     * @details 预读字节耗尽后才交付同次读取的终态。
     */
    class ConnIo final
    {
    public:
        /** @brief 交付一次 I/O 结果的回调类型。 */
        using Completion = Prism::IoTransport::Completion;

        /**
         * @brief 创建传输状态。
         * @param Upstream 按值持有的底层载体共享句柄。
         */
        explicit ConnIo(SharedIoTransport Upstream) : NextLayer_(std::move(Upstream))
        {
        }

        /**
         * @brief 获取底层载体的执行器。
         * @return 底层执行器；没有载体时返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 优先读取预读缓冲，否则转交底层部分读取。
         * @param Buffer 接收缓冲，保持有效至协程完成。
         * @return 等待读取结束，返回字节数和错误。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Buffered_ > 0 || PendingFailure_)
            {
                co_return TakePending(Buffer);
            }
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await NextLayer_->ReadSome(Buffer);
        }

        /**
         * @brief 发起优先使用预读缓冲的部分读取。
         * @param Buffer 接收缓冲，保持有效至 Handler 返回。
         * @param Handler 接收读取字节数和错误的完成回调。
         */
        auto ReadSome(std::span<std::byte> Buffer, Completion Handler)
            -> void
        {
            if (Buffered_ > 0 || PendingFailure_ || !NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), TakePending(Buffer));
                return;
            }
            NextLayer_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层载体发起部分写入。
         * @param Buffer 待写缓冲，保持有效且不变至协程完成。
         * @return 等待写入结束，返回实际字节数和错误。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (!NextLayer_)
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            co_return co_await NextLayer_->WriteSome(Buffer);
        }

        /**
         * @brief 向底层载体发起部分写入。
         * @param Buffer 待写缓冲，保持有效且不变至 Handler 返回。
         * @param Handler 接收写入字节数和错误的完成回调。
         */
        auto WriteSome(std::span<const std::byte> Buffer, Completion Handler)
            -> void
        {
            if (!NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层请求写半关闭。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto WriteShutdown(Completion Handler)
            -> void
        {
            if (!NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 同步尝试直接从预读缓冲消费精确字节数，命中时免去协程帧分配。
         * @param Buffer 接收缓冲。
         * @return 预读缓冲已包含足够字节并复制完成时返回 true，否则返回 false（不消费任何字节）。
         */
        [[nodiscard]] auto TryTakeBuffered(std::span<std::uint8_t> Buffer) noexcept
            -> bool
        {
            if (Buffered_ < Buffer.size())
                return false;
            if (!Buffer.empty())
            {
                std::memcpy(Buffer.data(), Buf_.data() + Offset_, Buffer.size());
                Offset_ += Buffer.size();
                Buffered_ -= Buffer.size();
                if (Buffered_ == 0U)
                    Offset_ = 0;
            }
            return true;
        }

        /**
         * @brief 精确读取指定字节数，优先消费预读缓冲。
         * @param Buffer 接收缓冲，保持有效至协程完成。
         * @return 等待缓冲填满或读取失败，返回已读字节数和错误。
         * @note 预读终态在缓存字节耗尽后交付；完整缓冲先返回成功。
         */
        [[nodiscard]] auto ReadExact(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            std::size_t Done = 0;
            while (Done < Buffer.size())
            {
                if (Buffered_ > 0)
                {
                    const auto N = std::min(Buffer.size() - Done, Buffered_);
                    std::memcpy(Buffer.data() + Done, Buf_.data() + Offset_, N);
                    Offset_ += N;
                    Buffered_ -= N;
                    if (Buffered_ == 0U)
                        Offset_ = 0;
                    Done += N;
                    continue;
                }
                if (PendingFailure_)
                {
                    co_return Prism::IoResult{Done, *PendingFailure_};
                }
                if (!NextLayer_)
                {
                    co_return Prism::IoResult{Done, {Prism::Fault::Code::IoError}};
                }
                const auto Part =
                    co_await NextLayer_->ReadSome(std::as_writable_bytes(std::span<std::uint8_t>(Buf_)));
                if (Part.Bytes > Buf_.size())
                {
                    co_return Prism::IoResult{Done,
                        {Prism::Fault::Code::InvalidArgument, Part.Failure.Native}};
                }
                if (Part.Bytes != 0U)
                {
                    Offset_ = 0;
                    Buffered_ = Part.Bytes;
                }
                if (Part.Failure.Failed())
                {
                    PendingFailure_ = Part.Failure;
                    continue;
                }
                if (Part.Bytes == 0U)
                {
                    auto Code = Prism::Fault::Code::BadMessage;
                    if (Done == 0U)
                    {
                        Code = Prism::Fault::Code::Eof;
                    }
                    co_return Prism::IoResult{Done, {Code}};
                }
            }
            co_return Prism::IoResult{Done, {}};
        }

        /**
         * @brief 向底层循环写入缓冲。
         * @param Data 待写字节，保持有效且不变至协程完成。
         * @return 等待写入结束；返回已写字节数和错误。
         */
        [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<Prism::IoResult>
        {
            co_return co_await Prism::Protocol::Common::WriteAllIo(NextLayer_, Data);
        }

        /**
         * @brief 获取底层载体的共享句柄。
         * @return 底层载体的共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> SharedIoTransport
        {
            return NextLayer_;
        }

        /**
         * @brief 从只读状态获取底层载体的共享句柄。
         * @return 底层载体的共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() const noexcept
            -> SharedIoTransport
        {
            return NextLayer_;
        }

        /**
         * @brief 从预读缓冲复制转发前缀。
         * @param Buffer 接收前缀的缓冲。
         * @return 复制的字节数；缓冲为空或没有前缀时为零。
         */
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte> Buffer) noexcept
            -> std::size_t
        {
            if (Buffer.empty())
            {
                return 0;
            }
            if (Buffered_ == 0)
            {
                return 0;
            }
            return TakePending(Buffer).Bytes;
        }

        /**
         * @brief 获取未消费预读和其后交付的终态快照。
         * @return 借用的前缀和终态；前缀只在当前同步检查或复制期间有效。
         */
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> Prism::IoTransport::TransferReadState
        {
            return {std::as_bytes(std::span(Buf_).subspan(Offset_, Buffered_)),
                PendingFailure_.value_or(Prism::Fault::Failure{}),
                Prism::IoTransport::TransferTerminalDelivery::AfterPrefix};
        }

        /** @brief 全链提交时一次性清除已移交的预读与终态。 */
        auto CommitTransferRead() noexcept
            -> void
        {
            Offset_ = 0;
            Buffered_ = 0;
            PendingFailure_.reset();
        }

        /**
         * @brief 获取底层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport*
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取只读的底层载体。
         * @return 借用指针；没有载体时为空，本对象持有载体期间有效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport*
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移交本对象持有的底层载体句柄。
         * @return 底层载体的共享句柄；没有载体时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 检查是否持有底层载体。
         * @return 存在底层载体时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasUpstream() const noexcept
            -> bool
        {
            return NextLayer_ != nullptr;
        }

        /**
         * @brief 向底层交付关闭请求。
         * @return 底层关闭请求结果；没有底层载体时返回成功。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoTransport::ControlResult
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 向底层交付取消请求。
         * @return 底层取消请求结果；没有底层载体时返回成功。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoTransport::ControlResult
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

    private:
        /**
         * @brief 消费预读缓冲或交付保存的终态。
         * @param Buffer 接收预读字节的缓冲。
         * @return 复制的字节数和错误；无预读和终态时返回 IoError。
         */
        [[nodiscard]] auto TakePending(std::span<std::byte> Buffer)
            -> Prism::IoResult
        {
            if (Buffered_ == 0U)
            {
                if (PendingFailure_)
                {
                    return {0, *PendingFailure_};
                }
                return {0, {Prism::Fault::Code::IoError}};
            }
            const auto N = std::min(Buffer.size(), Buffered_);
            std::memcpy(Buffer.data(), Buf_.data() + Offset_, N);
            Offset_ += N;
            Buffered_ -= N;
            if (Buffered_ == 0U)
                Offset_ = 0;
            return {N, {}};
        }

        /** @brief 固定预读缓冲的容量（字节）。 */
        inline static constexpr std::size_t ReadAheadSize = 512U;
        /** @brief 底层载体的共享句柄。 */
        SharedIoTransport NextLayer_;
        /** @brief 握手期间从底层读取的字节。 */
        std::array<std::uint8_t, ReadAheadSize> Buf_;
        /** @brief 下一段未消费字节在缓冲中的偏移。 */
        std::size_t Offset_{0};
        /** @brief 预读缓冲中尚未消费的字节数。 */
        std::size_t Buffered_{0};
        /** @brief 预读字节耗尽后交付的读取终态。 */
        std::optional<Prism::Fault::Failure> PendingFailure_;
    };

} // namespace Prism::Socks5
