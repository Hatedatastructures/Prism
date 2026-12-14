/**
 * @file Stream.hpp
 * @brief WebSocket 消息到部分读写的流适配。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/WebSocket/Frame/Close.hpp>
#include <Prism/Protocols/WebSocket/Frame/Parsing.hpp>
#include <Prism/Protocols/WebSocket/Session/Session.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <optional>
#include <span>
#include <system_error>
#include <vector>

namespace Prism::Ws::Detail
{

    namespace Net = boost::asio;

    /**
     * @class ConnStream
     * @brief WebSocket 应用数据流 owner。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnStream final
    {
    public:
        /**
         * @brief 借用帧和关闭 owner 建立应用数据流适配器。
         * @param Session 会话状态，须比本对象存活更久。
         * @param Frame 帧构建与解析 owner，须比本对象存活更久。
         * @param Close 关闭状态 owner，须比本对象存活更久。
         */
        ConnStream(Session<Memory>& Session, ConnFrame<Memory>& Frame, ConnClose<Memory>& Close)
            : Session_(Session), Frame_(Frame), Close_(Close)
        {
        }

        /**
         * @brief 禁止复制流适配器及其借用状态。
         * @param 1 不可复制的流适配器。
         */
        ConnStream(const ConnStream&) = delete;

        /**
         * @brief 禁止复制赋值流适配器及其借用状态。
         * @param 1 不可复制的流适配器。
         * @return 此赋值操作被禁用，不产生结果。
         */
        auto operator=(const ConnStream&) -> ConnStream& = delete;

        /**
         * @brief 清除已重组读取缓冲、偏移和读取终态。
         */
        auto Reset()
            -> void
        {
            RxPayload_.clear();
            RxOffset_ = 0;
            ReadTerminal_.reset();
        }

        /**
         * @brief 非阻塞排空已重组的 WebSocket 载荷缓冲或已记录终态。
         * @param[out] Buffer 接收缓冲。
         * @return 有已缓冲字节或终态时返回结果，否则返回空值。
         */
        [[nodiscard]] auto TryReadPartialSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>
        {
            if (ReadTerminal_)
            {
                return Prism::IoResult{0, *ReadTerminal_};
            }
            if (!Session_.HasBytes() || !Session_.IsHandshaken() || Session_.IsClosed() ||
                !Session_.HasUpstream())
            {
                return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))};
            }
            if (Buffer.empty())
            {
                return Prism::IoResult{};
            }
            if (RxOffset_ < RxPayload_.size())
            {
                const auto Count = (std::min)(Buffer.size(), RxPayload_.size() - RxOffset_);
                std::memcpy(Buffer.data(), RxPayload_.data() + RxOffset_, Count);
                RxOffset_ += Count;
                if (RxOffset_ == RxPayload_.size())
                {
                    RxPayload_.clear();
                    RxOffset_ = 0;
                }
                return Prism::IoResult{Count, {}};
            }
            return std::nullopt;
        }

        /**
         * @brief 读取一部分已重组 WebSocket 消息。
         * @param[out] Buffer 调用方读取缓冲，须保持有效至协程结束。
         * @return 等待部分读取结束；返回本次字节数和读取失败。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (ReadTerminal_)
            {
                co_return Prism::IoResult{0, *ReadTerminal_};
            }
            if (!Session_.HasBytes())
            {
                co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))};
            }
            if (!Session_.IsHandshaken() || Session_.IsClosed() || !Session_.HasUpstream())
            {
                co_return Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))};
            }
            if (Buffer.empty())
            {
                co_return Prism::IoResult{};
            }

            while (true)
            {
                if (RxOffset_ < RxPayload_.size())
                {
                    const auto Count = (std::min)(Buffer.size(), RxPayload_.size() - RxOffset_);
                    std::memcpy(Buffer.data(), RxPayload_.data() + RxOffset_, Count);
                    RxOffset_ += Count;
                    if (RxOffset_ == RxPayload_.size())
                    {
                        RxPayload_.clear();
                        RxOffset_ = 0;
                    }
                    co_return Prism::IoResult{Count, {}};
                }

                RxPayload_.clear();
                RxOffset_ = 0;
                std::size_t DirectBytes = 0;
                std::error_code ErrorCode;
                if (!co_await Frame_.ReadNextDataFrameInto({Buffer, DirectBytes, RxPayload_}, ErrorCode))
                {
                    if (ErrorCode)
                    {
                        auto Failure = Prism::Fault::FromNative(ErrorCode);
                        const auto* Pending = Frame_.PendingReadFailure();
                        if (Pending != nullptr && Prism::Fault::ToNative(*Pending) == ErrorCode)
                        {
                            Failure = *Pending;
                        }
                        if (Failure.Failed())
                        {
                            ReadTerminal_ = Failure;
                            co_return Prism::IoResult{0, Failure};
                        }
                    }
                    co_return Prism::IoResult{};
                }
                if (DirectBytes != 0U)
                {
                    co_return Prism::IoResult{DirectBytes, {}};
                }
            }
        }

        /**
         * @brief 将应用数据构建为 binary 帧并完整发送。
         * @param Buffer 借用的只读载荷，须有效且保持不变至协程结束。
         * @param[out] ErrorCode 接收发送错误；成功时为空。
         * @return 等待发送结束；成功返回载荷字节数，失败返回零。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>
        {
            if (!Session_.HasBytes())
            {
                ErrorCode = make_error_code(Error::NotOpen);
                co_return 0;
            }
            if (!Session_.IsHandshaken() || Session_.WriteClosed() || Close_.CloseStarted() ||
                !Session_.HasUpstream())
            {
                ErrorCode = make_error_code(Error::NotOpen);
                co_return 0;
            }
            ErrorCode.clear();
            if (Buffer.empty())
            {
                co_return 0;
            }
            if (Buffer.size() > ConnFrame<Memory>::MaxFramePayload)
            {
                ErrorCode = make_error_code(Error::BadLength);
                co_return 0;
            }
            if (co_await Frame_.SendFrame(Opcode::Binary, Buffer, ErrorCode))
            {
                const auto CloseResult = Close_.Terminate();
                if (!CloseResult && !ErrorCode)
                {
                    ErrorCode = Prism::Fault::ToNative(CloseResult.error());
                }
                co_return 0;
            }
            co_return Buffer.size();
        }

        /**
         * @brief 发送有序 WebSocket close 帧，保留读取方向。
         * @return 等待 close 帧发送结束；成功无值，在途时返回 Blocked，失败时返回原因。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<Prism::IoTransport::ControlResult>
        {
            if (Close_.CloseSent())
                co_return Prism::IoTransport::ControlResult{};
            if (Close_.CloseStarted())
            {
                const auto Failure = Close_.CloseFailure();
                if (Failure.Failed())
                {
                    co_return std::unexpected(Failure);
                }
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            if (!Session_.IsHandshaken() || !Session_.HasUpstream())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            Close_.BeginClose();

            /** @brief 关闭操作未完成时记录 I/O 失败。 */
            struct CloseGuard final
            {
                /** @brief 接收关闭完成状态的借用 owner。 */
                ConnClose<Memory>& Close;
                /** @brief CompleteClose 是否已正常调用。 */
                bool Complete{false};

                /** @brief 未正常完成时补记 I/O 失败。 */
                ~CloseGuard()
                {
                    if (!Complete)
                        Close.CompleteClose({Prism::Fault::Code::IoError});
                }
            } Guard{Close_};

            std::error_code ErrorCode;
            const auto Failed = co_await Frame_.SendFrame(Opcode::Close, {}, ErrorCode);
            /** @brief 发送失败或原生错误都需要记录失败。 */
            const bool HasSendFailure = Failed || static_cast<bool>(ErrorCode);
            Prism::Fault::Failure Failure;
            if (HasSendFailure)
            {
                std::error_code Cause;
                if (ErrorCode)
                {
                    Cause = ErrorCode;
                }
                else
                {
                    Cause = std::make_error_code(std::errc::io_error);
                }
                Failure = Prism::Fault::FromNative(Cause);
            }
            Close_.CompleteClose(Failure);
            Guard.Complete = true;
            if (Failure.Failed())
                co_return std::unexpected(Failure);
            co_return Prism::IoTransport::ControlResult{};
        }

        /**
         * @brief 在连接执行器启动写半关闭并交付一次结果。
         * @param Owner 保持连接存活至半关闭结束的共享 owner。
         * @param Handler 在 close 帧发送结束或失败后接收一次结果。
         */
        auto StartWriteShutdown(std::shared_ptr<Prism::IoTransport> Owner,
            Prism::IoTransport::Completion Handler)
            -> void
        {
            boost::asio::co_spawn(Session_.Executor(), ShutdownOwned(std::move(Owner), this),
                [Handler = std::move(Handler)](std::exception_ptr Error, Prism::IoResult Result) mutable
                {
                    if (Error)
                        Result = {0, {Prism::Fault::Code::IoError}};
                    std::move(Handler)(std::move(Result));
                });
        }

    private:
        /**
         * @brief 持有连接 executor 并执行本次写半关闭。
         * @param Owner 保持连接和本流存活至协程结束的共享 owner。
         * @param Stream 由 Owner 间接保活的流适配器。
         * @return 等待 close 帧发送结束；返回零字节及成功或失败状态。
         */
        [[nodiscard]] static auto ShutdownOwned(std::shared_ptr<Prism::IoTransport> Owner, ConnStream* Stream)
            -> Net::awaitable<Prism::IoResult>
        {
            (void)Owner;
            const auto Result = co_await Stream->ShutdownWrite();
            if (!Result)
            {
                co_return Prism::IoResult{0, Result.error()};
            }
            co_return Prism::IoResult{};
        }

        /** @brief 借用且不拥有的 WebSocket 会话状态。 */
        Session<Memory>& Session_;
        /** @brief 借用且不拥有的帧构建与解析 owner。 */
        ConnFrame<Memory>& Frame_;
        /** @brief 借用且不拥有的关闭状态 owner。 */
        ConnClose<Memory>& Close_;
        /** @brief 当前完整 WebSocket 消息的剩余读取字节。 */
        std::vector<std::byte> RxPayload_;
        /** @brief RxPayload_ 中下一次交付的起始偏移。 */
        std::size_t RxOffset_{0};
        /** @brief 首次读取失败；后续读取重复交付同一终态。 */
        std::optional<Prism::Fault::Failure> ReadTerminal_;
    };

} // namespace Prism::Ws::Detail
