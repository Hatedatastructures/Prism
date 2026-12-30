/**
 * @file State.hpp
 * @brief 多路复用会话的流状态和公开会话操作。
 */

#pragma once

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Multiplex/Session/Session.hpp>
#include <Prism/Telemetry/Diagnostic/LogOptions.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Mux
{
    /**
     * @brief 按帧头的已读字节和活动流数区分空闲复位与中途断流。
     * @param Read 本次帧头读取的字节数和终态。
     * @param Streams 读取结束时仍由该会话持有的流数。
     * @return 半帧或活动流复位保留警告，空闲复位记为信息，正常结束或取消记为调试。
     */
    [[nodiscard]] inline auto FrameHeaderLogLevel(const Prism::IoResult& Read,
        const std::size_t Streams) noexcept
        -> Diagnose::LogLevel
    {
        if (Read.Bytes != 0U)
        {
            return Diagnose::LogLevel::Warn;
        }
        const auto Code = Read.Failure.Code;
        if (Code == Fault::Code::Eof || Code == Fault::Code::Canceled)
        {
            return Diagnose::LogLevel::Debug;
        }
        if (Code == Fault::Code::ConnectionReset && Streams == 0U)
        {
            return Diagnose::LogLevel::Info;
        }
        return Diagnose::LogLevel::Warn;
    }

    /**
     * @brief 唯一 writer 队列中的帧请求。
     * @tparam C 帧构建与解析策略。
     * @tparam Memory 会话内存策略。
     * @details 生产者和 writer 共享请求节点。
     */
    template <typename C, Prism::Memory::Restrict Memory>
    struct Session<C, Memory>::WriteRequest
    {
        /**
         * @brief 接管待写帧并创建完成通道。
         * @param Ex 通道执行器。
         * @param FrameValue 移交的帧字节。
         */
        explicit WriteRequest(Net::any_io_executor Ex, std::vector<std::uint8_t> FrameValue)
            : Frame(std::move(FrameValue)), Completion(Ex, 1)
        {
        }

        /** @brief 待写帧字节。 */
        std::vector<std::uint8_t> Frame;
        /** @brief 交付写入结果的通道。 */
        Net::experimental::channel<void(boost::system::error_code, ProtocolEc)> Completion;
        /** @brief 写请求是否已被生产者或会话取消。 */
        bool Canceled{false};
        /** @brief 此请求占用的写入预算是否已归还。 */
        bool BudgetReleased{false};
        /** @brief 是否已尝试交付本请求的完成结果。 */
        bool CompletionSent{false};
        /** @brief 是否有调用方等待本请求的完成通道。 */
        bool HasWaiter{false};
    };

    /**
     * @brief 持有会话并提交关闭操作。
     * @tparam C 帧构建与解析策略。
     * @tparam Memory 会话内存策略。
     */
    template <typename C, Prism::Memory::Restrict Memory>
    struct Session<C, Memory>::CloseCommand final
    {
        /**
         * @brief 持有待关闭的会话。
         * @param Value 共享会话。
         */
        explicit CloseCommand(std::shared_ptr<Session> Value) : Owner(std::move(Value))
        {
        }

        /**
         * @brief 移交关闭命令。
         * @param 1 移入的命令。
         */
        CloseCommand(CloseCommand&&) noexcept = default;

        /** @brief 命令未交付即销毁时保留关闭失败。 */
        ~CloseCommand() noexcept;

        /** @brief 在执行域启动会话退休。 */
        auto operator()() noexcept
            -> void;

        /** @brief 隔离未执行的命令并记录不可用。 */
        auto OnQuarantine() noexcept
            -> void;

        /** @brief 保活关闭过程的会话。 */
        std::shared_ptr<Session> Owner;
        /** @brief 本次回调或关闭命令是否已处理。 */
        bool Invoked{false};
    };

    /**
     * @brief 保活会话并处理关闭操作的完成状态。
     * @tparam C 帧构建与解析策略。
     * @tparam Memory 会话内存策略。
     */
    template <typename C, Prism::Memory::Restrict Memory>
    struct Session<C, Memory>::CloseCompletion final
    {
        /**
         * @brief 持有关闭协程的会话。
         * @param Value 共享会话。
         */
        explicit CloseCompletion(std::shared_ptr<Session> Value) : Owner(std::move(Value))
        {
        }

        /**
         * @brief 移交关闭完成回调。
         * @param 1 移入的回调。
         */
        CloseCompletion(CloseCompletion&&) noexcept = default;

        /** @brief 完成回调丢失时记录失败或交由提交方处理。 */
        ~CloseCompletion() noexcept;

        /** @brief 保活关闭过程的会话。 */
        std::shared_ptr<Session> Owner;

        /**
         * @brief 保存关闭结果并保留未退休会话。
         * @param Error 协程异常，可为空。
         * @param Result 关闭结果。
         */
        auto operator()(std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void;

        /** @brief 本次回调或关闭命令是否已处理。 */
        bool Invoked{false};
    };

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::TaskContextForStream(const std::uint32_t Id) const noexcept
        -> Prism::Lifecycle::TaskContext
    {
        auto Context = Prism::Lifecycle::FromParent(Identity_);
        Context.StreamId = Prism::StreamId{Id};
        return Context;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::OpenStream() -> Net::awaitable<std::shared_ptr<StreamHandle<Memory>>>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        if (SessionClosed_ || PeerGoaway_ || !Raw_ || !Raw_->IsOpen())
        {
            co_return nullptr;
        }
        const auto Id = AllocateId();
        if (Id == 0)
        {
            if (StreamIdExhausted_)
            {
                ProtocolErrorTeardown();
            }
            co_return nullptr;
        }
        auto Handle = std::make_shared<StreamHandle<Memory>>(
            StreamOptions{Id, Opt_.MaxStreamRxBytes, TaskContextForStream(Id)}, this->shared_from_this());
        Streams_[Id] = Handle;
        InitializeLocalFlow(Id);
        if (co_await RawWrite(C::BuildOpen(Id)))
        {
            RemoveStream(Id);
            co_return nullptr;
        }
        co_return Handle;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::AcceptStream() -> Net::awaitable<std::shared_ptr<StreamHandle<Memory>>>
    {
        return Net::co_spawn(Ex_, AcceptOnExecutor(), Net::use_awaitable);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::AcceptOnExecutor()
        -> Net::awaitable<std::shared_ptr<StreamHandle<Memory>>>
    {
        while (Raw_ && Raw_->IsOpen())
        {
            if (Canceled_)
            {
                Canceled_ = false;
                co_return nullptr;
            }
            if (!Incoming_.empty())
            {
                auto Handle = Incoming_.front();
                Incoming_.pop_front();
                co_return Handle;
            }
            if (SessionClosed_)
            {
                co_return nullptr;
            }
            boost::system::error_code Error;
            co_await AcceptNotify_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error && Error != Net::experimental::error::channel_closed)
                throw boost::system::system_error(Error);
        }
        co_return nullptr;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::PushData(const std::uint32_t StreamId,
        const std::span<const std::uint8_t> Data) -> Net::awaitable<ProtocolEc>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        if (SessionClosed_ || !Raw_ || !Raw_->IsOpen())
        {
            co_return make_error_code(Error::BrokenPipe);
        }
        std::size_t Chunk;
        if (C::MaxPayloadLen > 0)
        {
            Chunk = C::MaxPayloadLen;
        }
        else
        {
            Chunk = Data.size();
        }
        std::size_t Done = 0;
        while (Done < Data.size())
        {
            std::size_t N = (std::min)(Chunk, Data.size() - Done);
            if constexpr (UsesFlowControl())
            {
                while (N != 0 && (N = ReserveSendWindow(StreamId, N)) == 0)
                {
                    if (!co_await WaitForSendWindow(StreamId))
                    {
                        co_return make_error_code(Error::BrokenPipe);
                    }
                    N = (std::min)(Chunk, Data.size() - Done);
                }
                if (N == 0)
                {
                    co_return make_error_code(Error::BrokenPipe);
                }
            }
            auto Frame = Pools_.AcquireTx();
            C::BuildDataInto(StreamId, Data.subspan(Done, N), Frame);
            const auto Ec = co_await RawWrite(std::move(Frame));
            if (Ec)
            {
                if constexpr (UsesFlowControl())
                {
                    ReturnSendWindow(StreamId, N);
                }
                // 数据面写失败必须上抛：静默丢弃会让流进入假活状态。
                co_return Ec;
            }
            Done += N;
        }
        co_return boost::system::error_code{};
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::SendFin(const std::uint32_t StreamId) -> Net::awaitable<ProtocolEc>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        if (!Raw_ || !Raw_->IsOpen())
        {
            co_return make_error_code(Error::BrokenPipe);
        }
        co_return co_await RawWrite(C::BuildFin(StreamId), true);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::SendRst(const std::uint32_t StreamId) -> Net::awaitable<void>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        // 重置路径 best-effort：本端已丢弃该流。
        if (Raw_ && Raw_->IsOpen())
        {
            (void)co_await RawWrite(C::BuildRst(StreamId), true);
        }
        co_return;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RecycleRxBuffer(std::vector<std::uint8_t>&& Buffer) noexcept -> void
    {
        if (!SessionClosed_)
        {
            Pools_.RecycleRx(std::move(Buffer));
        }
    }

    template <typename C, Prism::Memory::Restrict Memory>
    inline auto Session<C, Memory>::RemoveStream(const std::uint32_t StreamId) -> void
    {
        if (const auto It = Streams_.find(StreamId); It != Streams_.end())
        {
            if (It->second)
            {
                It->second->DetachSession();
            }
            Streams_.erase(It);
        }
        RemoveFlow(StreamId);
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::IsOpen() const -> bool
    {
        return !SessionClosed_ && Raw_ && Raw_->IsOpen();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::Executor() const -> Net::any_io_executor
    {
        return Ex_;
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::StreamCount() const -> std::size_t
    {
        return Streams_.size();
    }

    template <typename C, Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Session<C, Memory>::Tasks() const noexcept
        -> std::shared_ptr<Prism::Lifecycle::TaskRegistry>
    {
        return Tasks_;
    }

} // namespace Prism::Mux
