/**
 * @file Io.hpp
 * @brief VMess 连接的底层 partial I/O owner。
 * @details 负责上游传输、精确补读和短写循环。
 */
#pragma once

#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/State.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Vmess::detail
{

    namespace Net = boost::asio;

    /**
     * @brief VMess 底层传输和 partial I/O owner。
     * @tparam Memory 会话内存策略
     * @details 上游归会话持有，本对象借用会话。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnIo final
    {
    public:
        using Session = ConnSess<Memory>;

        /**
         * @brief 借用会话并保存执行器。
         * @param SessionValue 会话状态，须在本对象存活期间保持有效。
         * @param ExecutorValue 用于无上游时投递结果的执行器。
         */
        explicit ConnIo(Session& SessionValue, Net::any_io_executor ExecutorValue)
            : Session_(SessionValue), Executor_(std::move(ExecutorValue))
        {
        }

        /**
         * @brief 获取保存的执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Executor_;
        }

        /**
         * @brief 绑定中继适配器借用的下层字节流以绕过 IoControl 异步回调栈。
         * @param Stream 借用的下层字节流；解除绑定前须保持有效。
         */
        auto AttachRelayStream(Prism::Transport::ByteStream* Stream) noexcept
            -> void
        {
            RelayStream_ = Stream;
        }

        /**
         * @brief 仅解除匹配的下层中继流绑定。
         * @param Stream 要解除的字节流指针。
         */
        auto DetachRelayStream(const Prism::Transport::ByteStream* Stream) noexcept
            -> void
        {
            if (RelayStream_ == Stream)
                RelayStream_ = nullptr;
        }

        /** @brief 获取已绑定的中继下层字节流指针（可为空）。 */
        [[nodiscard]] auto RelayStream() const noexcept
            -> Prism::Transport::ByteStream*
        {
            return RelayStream_;
        }

        /**
         * @brief 查询是否持有上游载体。
         * @return 有上游时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasUpstream() const noexcept
            -> bool
        {
            return Session_.NextLayer_ != nullptr;
        }

        /**
         * @brief 获取上游载体的共享句柄。
         * @return 上游句柄；没有上游时为空。
         */
        [[nodiscard]] auto Underlying() noexcept
            -> Prism::SharedIoTransport
        {
            return Session_.NextLayer_;
        }

        /**
         * @brief 获取上游载体的共享句柄。
         * @return 上游句柄；没有上游时为空。
         */
        [[nodiscard]] auto Underlying() const noexcept
            -> Prism::SharedIoTransport
        {
            return Session_.NextLayer_;
        }

        /**
         * @brief 借用上游载体。
         * @return 上游指针；释放或替换上游后不得继续使用，没有上游时为空。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport*
        {
            return Session_.NextLayer_.get();
        }

        /**
         * @brief 借用只读上游载体。
         * @return 上游指针；释放或替换上游后不得继续使用，没有上游时为空。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport*
        {
            return Session_.NextLayer_.get();
        }

        /**
         * @brief 移出会话保存的上游载体。
         * @return 原共享句柄；没有上游时为空。
         */
        [[nodiscard]] auto Release() noexcept
            -> Prism::SharedIoTransport
        {
            return Session_.Release();
        }

        /**
         * @brief 请求关闭上游载体。
         * @return 上游关闭结果；没有上游时返回成功。
         * @note 活动退出需要另行排空。
         */
        [[nodiscard]] auto Close() noexcept
            -> Prism::IoTransport::ControlResult
        {
            return Session_.Close();
        }

        /**
         * @brief 请求取消上游 I/O。
         * @return 上游取消结果；没有上游时返回成功。
         * @note 成功不表示连接已关闭。
         */
        [[nodiscard]] auto Cancel() noexcept
            -> Prism::IoTransport::ControlResult
        {
            return Session_.Cancel();
        }

        /** @brief 开始一次新握手时清除旧上游的终止读结果。 */
        auto ResetReadTerminal() noexcept
            -> void
        {
            ReadTerminal_.reset();
        }

        /**
         * @brief 查询待读取终态。
         * @return 借用的终态引用；本对象销毁后失效。
         */
        [[nodiscard]] auto ReadTerminal() const noexcept
            -> const std::optional<Prism::Fault::Failure>&
        {
            return ReadTerminal_;
        }

        /**
         * @brief 保存预读操作的终态并检查进度。
         * @param Result 底层读取结果。
         * @param Capacity 本次提供的缓冲容量，单位为字节。
         * @return 进度合法时返回原结果；超出容量时返回零字节及参数错误。
         */
        [[nodiscard]] auto RememberReadResult(Prism::IoResult Result, const std::size_t Capacity) noexcept
            -> Prism::IoResult
        {
            if (Result.Bytes > Capacity)
            {
                ReadTerminal_ =
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Result.Failure.Native};
                return {0, *ReadTerminal_};
            }
            if (Result.Failure.Failed())
                ReadTerminal_ = Result.Failure;
            return Result;
        }

        /**
         * @brief 向上游转交写半关闭请求。
         * @param Handler 接收半关闭结果；没有上游时投递 I/O 错误。
         */
        auto WriteShutdown(Prism::IoTransport::Completion Handler)
            -> void
        {
            if (!Session_.NextLayer_)
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                    Prism::IoResult{0, {Prism::Fault::Code::IoError}});
                return;
            }
            Session_.NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 为握手精确读取字节。
         * @param Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @return 等待读取结束，返回累计字节和失败；满缓冲时将伴随终态留给后续读取。
         */
        [[nodiscard]] auto ReadExactIo(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            Prism::IoResult Result;
            if (ReadTerminal_)
            {
                Result.Failure = *ReadTerminal_;
                co_return Result;
            }
            if (!Session_.NextLayer_)
            {
                Result.Failure = {Prism::Fault::Code::IoError};
                co_return Result;
            }
            while (Result.Bytes < Buffer.size())
            {
                const auto Part =
                    co_await Session_.NextLayer_->ReadSome(Prism::AsBytes(Buffer.subspan(Result.Bytes)));
                if (Part.Bytes > Buffer.size() - Result.Bytes)
                {
                    ReadTerminal_ =
                        Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                    Result.Failure = *ReadTerminal_;
                    co_return Result;
                }
                Result.Bytes += Part.Bytes;
                if (Part.Failure.Failed())
                {
                    ReadTerminal_ = Part.Failure;
                    if (Result.Bytes == Buffer.size())
                    {
                        co_return Result;
                    }
                    Result.Failure = Part.Failure;
                    co_return Result;
                }
                if (Part.Bytes == 0)
                {
                    Result.Failure = {Prism::Fault::Code::WouldBlock};
                    co_return Result;
                }
            }
            co_return Result;
        }

        /**
         * @brief 为握手写出全部字节。
         * @param Data 借用的输入缓冲，须保持有效且不变至协程结束。
         * @return 等待写入结束，返回实际字节数和失败。
         */
        [[nodiscard]] auto WriteAllIo(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<Prism::IoResult>
        {
            Prism::IoResult Result;
            if (!RelayStream_ && !Session_.NextLayer_)
            {
                Result.Failure = {Prism::Fault::Code::IoError};
                co_return Result;
            }
            while (Result.Bytes < Data.size())
            {
                const auto Slice = Prism::AsBytes(Data.subspan(Result.Bytes));
                Prism::IoResult Part;
                if (RelayStream_)
                {
                    if (const auto SyncPart = RelayStream_->TryWriteSomeSync(Slice))
                        Part = *SyncPart;
                    else
                        Part = co_await RelayStream_->WriteSome(Slice);
                }
                else
                {
                    Part = co_await Session_.NextLayer_->WriteSome(Slice);
                }
                if (Part.Bytes > Data.size() - Result.Bytes)
                {
                    Result.Failure = {Prism::Fault::Code::IoError, Part.Failure.Native};
                    co_return Result;
                }
                Result.Bytes += Part.Bytes;
                Result.Failure = Part.Failure;
                if (Result.Failure.Failed())
                {
                    co_return Result;
                }
                if (Part.Bytes == 0)
                {
                    Result.Failure = {Prism::Fault::Code::WouldBlock};
                    co_return Result;
                }
            }
            co_return Result;
        }

        /**
         * @brief 写出 VMess 包块字节。
         * @param Data 借用的帧缓冲，须保持有效且不变至协程结束。
         * @return 等待写入结束，返回实际字节数和失败。
         */
        [[nodiscard]] auto SendDatagramBytes(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<Prism::IoResult>
        {
            Prism::IoResult Result;
            if (!Session_.NextLayer_)
            {
                Result.Failure = {Prism::Fault::Code::IoError};
                co_return Result;
            }
            while (Result.Bytes < Data.size())
            {
                const auto Remaining = Data.size() - Result.Bytes;
                const auto Part =
                    co_await Session_.NextLayer_->WriteSome(Prism::AsBytes(Data.subspan(Result.Bytes)));
                if (Part.Bytes > Remaining)
                {
                    Result.Failure = {Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                    co_return Result;
                }
                Result.Bytes += Part.Bytes;
                Result.Failure = Part.Failure;
                if (Result.Failure.Failed())
                    co_return Result;
                if (Part.Bytes == 0)
                {
                    Result.Failure = {Prism::Fault::Code::WouldBlock};
                    co_return Result;
                }
            }
            co_return Result;
        }

        /**
         * @brief 读取 VMess 包块字节并保存终态。
         * @param Buffer 借用的输出缓冲，须保持有效至协程结束。
         * @param[in,out] FrameStarted 记录本帧是否已有字节，须保持有效至协程结束。
         * @return 等待读取结束，返回实际字节数和失败；满缓冲时将伴随终态留给后续读取。
         */
        [[nodiscard]] auto ReadDatagramBytes(std::span<std::uint8_t> Buffer, bool& FrameStarted)
            -> Net::awaitable<Prism::IoResult>
        {
            Prism::IoResult Result;
            if (ReadTerminal_)
            {
                Result.Failure = *ReadTerminal_;
                co_return Result;
            }
            if (!Session_.NextLayer_)
            {
                Result.Failure = {Prism::Fault::Code::IoError};
                co_return Result;
            }
            while (Result.Bytes < Buffer.size())
            {
                const auto Remaining = Buffer.size() - Result.Bytes;
                const auto Part =
                    co_await Session_.NextLayer_->ReadSome(Prism::AsBytes(Buffer.subspan(Result.Bytes)));
                if (Part.Bytes > Remaining)
                {
                    ReadTerminal_ =
                        Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                    Result.Failure = *ReadTerminal_;
                    co_return Result;
                }
                const bool FrameBoundaryNoProgress = !FrameStarted && Result.Bytes == 0U && Part.Bytes == 0U;
                Result.Bytes += Part.Bytes;
                FrameStarted = FrameStarted || Part.Bytes != 0U;
                if (Part.Failure.Failed())
                {
                    if (FrameBoundaryNoProgress && Part.Failure.Code == Prism::Fault::Code::WouldBlock)
                    {
                        Result.Failure = Part.Failure;
                        co_return Result;
                    }
                    ReadTerminal_ = Part.Failure;
                    if (Result.Bytes == Buffer.size())
                    {
                        co_return Result;
                    }
                    Result.Failure = Part.Failure;
                    co_return Result;
                }
                if (Part.Bytes == 0)
                {
                    if (FrameBoundaryNoProgress)
                    {
                        Result.Failure = {Prism::Fault::Code::WouldBlock};
                        co_return Result;
                    }
                    if (FrameStarted)
                    {
                        ReadTerminal_ = Prism::Fault::Failure{Prism::Fault::Code::BadMessage};
                    }
                    else
                    {
                        ReadTerminal_ = Prism::Fault::Failure{Prism::Fault::Code::Eof};
                    }
                    Result.Failure = *ReadTerminal_;
                    co_return Result;
                }
            }
            co_return Result;
        }

    private:
        /** @brief 借用的会话状态。 */
        Session& Session_;
        /** @brief 构造时保存的执行器。 */
        const Net::any_io_executor Executor_;
        /** @brief 可选中继适配器借用的下层字节流。 */
        Prism::Transport::ByteStream* RelayStream_{nullptr};
        /** @brief 后续读取需要交付的终态。 */
        std::optional<Prism::Fault::Failure> ReadTerminal_{};
    };

} // namespace Prism::Vmess::detail
