/** @file TlsPlane.cpp @brief relay 独占期 TLS 密文 I/O 同步驱动的读写与半关闭实现。 */
#include <Prism/Transport/Detail/TlsPlane.hpp>
#include <Prism/Transport/Detail/TlsDirect.hpp>
#include <Prism/Transport/Detail/TlsInput.hpp>

#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <exception>
#include <new>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace Prism::Transport::Detail
{
    namespace
    {
        namespace Net = boost::asio;

        /**
         * @brief 判断叶 socket 的即时操作是否需要异步等待。
         * @param Error 即时操作返回的原生错误。
         * @return would_block、try_again 或 interrupted 时为 true，否则为 false。
         */
        [[nodiscard]] auto NeedsAsyncWait(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again ||
                Error == Net::error::interrupted;
        }
    } // namespace

    /** @brief 独立持有空闲聚合；回调只访问自身，可在 plane 销毁后安全完成。 */
    struct TlsPlane::IdleAggregateState final : std::enable_shared_from_this<IdleAggregateState>
    {
        /**
         * @brief 创建空闲聚合缓冲的延迟归还状态。
         * @param Executor 计时器使用的执行器。
         */
        explicit IdleAggregateState(Net::any_io_executor Executor) : Timer(std::move(Executor))
        {
        }

        /** @brief 释放当前持有的空闲缓冲并清零容量。 */
        auto Release() noexcept
            -> void
        {
            Buffer.reset();
            Capacity = 0;
        }

        /** @brief 有空闲缓冲且未安排任务时启动延迟归还计时。 */
        auto Schedule() noexcept
            -> void
        {
            if (Scheduled || !Buffer)
                return;
            try
            {
                const auto Started = Generation;
                Timer.expires_after(std::chrono::seconds(2));
                Scheduled = true;
                Timer.async_wait(
                    [Weak = weak_from_this(), Started](const boost::system::error_code Error)
                    {
                        if (const auto State = Weak.lock())
                            State->Complete(Started, Error);
                    });
            }
            catch (...)
            {
                Scheduled = false;
                Release();
            }
        }

        /**
         * @brief 处理延迟归还计时器的完成结果。
         * @param Started 计时器启动时的缓冲代次。
         * @param Error 计时器完成时的原生错误。
         * @note 计时成功且代次变化时重新计时，其他情况释放缓冲。
         */
        auto Complete(const std::uint64_t Started, const boost::system::error_code Error) noexcept
            -> void
        {
            Scheduled = false;
            if (!Error && Generation != Started)
                Schedule();
            else
                Release();
        }

        /** @brief 驱动空闲缓冲延迟归还的计时器。 */
        Net::steady_timer Timer;
        /** @brief 暂时持有的空闲聚合缓冲。 */
        std::unique_ptr<std::byte[]> Buffer;
        /** @brief 空闲聚合缓冲的容量，单位为字节。 */
        std::size_t Capacity{0};
        /** @brief 每次移交空闲聚合时更新的代次。 */
        std::uint64_t Generation{0};
        /** @brief 是否已经安排延迟归还计时。 */
        bool Scheduled{false};
    };

    TlsPlane::TlsPlane(Input Value)
        : Engine_(Value.Engine), Owner_(std::move(Value.Owner)), Activity_(std::move(Value.Activity)),
          Leaf_(std::move(Value.Leaf)), Executor_(std::move(Value.Executor)), Lease_(std::move(Value.Lease)),
          DirectView_(dynamic_cast<TlsDirect*>(Lease_.get())), Scratch_(Value.Scratch)
    {
        if (!Owner_ || !Activity_)
            throw std::invalid_argument("TLS data plane requires an activity owner");
        const auto ScratchBytes = Scratch_[0].size() + Scratch_[1].size();
        if (Scratch_[0].size() == 0 || Scratch_[1].size() == 0 || ScratchBytes >= ReadCapacity)
            throw std::invalid_argument("invalid TLS scratch buffers");
        InputTailCapacity_ = ReadCapacity - ScratchBytes;
        if (Value.PendingInput.size() > InputTailCapacity_)
            throw std::invalid_argument("TLS pending input exceeds scratch tail");
        if (!Value.PendingInput.empty())
        {
            InputStage_.assign(Value.PendingInput.begin(), Value.PendingInput.end());
            InputEnd_ = InputStage_.size();
            PendingInput_ = true;
        }
    }

    auto TlsPlane::Executor() const
        -> boost::asio::any_io_executor
    {
        return Executor_;
    }

    auto TlsPlane::ReserveOperation()
        -> ReservationResult
    {
        std::shared_ptr<void> Token;
        try
        {
            Token = DirectView_->AcquireOperationLease();
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            return std::unexpected(Fault::Failure{Fault::Code::IoError});
        }
        if (!Token)
        {
            if (Leaf_->IsOpen())
            {
                return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            }
            return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        }
        auto Reservation = Activity_->TryAcquire(Owner_);
        if (!Reservation)
            return std::unexpected(Reservation.error());
        Reservation->AttachChildPin(std::move(Token));
        Reservation->DeferRetirement();
        return std::move(*Reservation);
    }

    auto TlsPlane::CanRetryReservation(const Fault::Failure Failure) const noexcept
        -> bool
    {
        return (Failure.Code == Fault::Code::Blocked || Failure.Code == Fault::Code::ResourceUnavailable) &&
            Activity_->CanReclaimReturned();
    }

    auto TlsPlane::RetryReservation(ReservationResult& Result)
        -> boost::asio::awaitable<void>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        // 已返回的原域任务仍保有父子预约。先让出当前 completion 栈，不能原地释放它们。
        co_await Net::post(Executor_, Net::use_awaitable);
        if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
        {
            Result.error() = {Fault::Code::Canceled};
            co_return;
        }
        auto Retry = ReserveOperation();
        if (Retry)
            Result.emplace(std::move(*Retry));
        else
            Result.error() = Retry.error();
    }

    auto TlsPlane::ReadSome(std::span<std::byte> Buffer)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Fault::Code::Canceled}};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        auto Reservation = ReserveOperation();
        if (!Reservation && CanRetryReservation(Reservation.error()))
            co_await RetryReservation(Reservation);
        if (!Reservation)
            co_return Prism::IoResult{0, Reservation.error()};
        Prism::IoResult Result;
        try
        {
            Result = co_await ReadCore(Buffer);
        }
        catch (const boost::system::system_error& Error)
        {
            Result.Failure = Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (...)
        {
            Result.Failure = {Fault::Code::IoError};
        }
        Reservation->Returned();
        co_return Result;
    }

    auto TlsPlane::WriteSome(std::span<const std::byte> Buffer)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Fault::Code::Canceled}};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        auto Reservation = ReserveOperation();
        if (!Reservation && CanRetryReservation(Reservation.error()))
            co_await RetryReservation(Reservation);
        if (!Reservation)
            co_return Prism::IoResult{0, Reservation.error()};
        Prism::IoResult Result;
        ++OutputUsers_;
        try
        {
            Result = co_await WriteCore(Buffer);
        }
        catch (const boost::system::system_error& Error)
        {
            Result.Failure = Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (...)
        {
            Result.Failure = {Fault::Code::IoError};
        }
        --OutputUsers_;
        OutputReturned();
        Reservation->Returned();
        co_return Result;
    }

    auto TlsPlane::ShutdownWrite()
        -> boost::asio::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        if (WriteShutdown_)
            co_return ControlResult{};
        auto Reservation = ReserveOperation();
        if (!Reservation && CanRetryReservation(Reservation.error()))
            co_await RetryReservation(Reservation);
        if (!Reservation)
            co_return std::unexpected(Reservation.error());
        ControlResult Result;
        ++OutputUsers_;
        try
        {
            Result = co_await ShutdownCore();
        }
        catch (const boost::system::system_error& Error)
        {
            Result = std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (...)
        {
            Result = std::unexpected(Fault::Failure{Fault::Code::IoError});
        }
        --OutputUsers_;
        OutputReturned();
        Reservation->Returned();
        co_return Result;
    }

    auto TlsPlane::EnsureAggregate(const std::size_t Required) noexcept
        -> bool
    {
        if (!Aggregate_ && IdleAggregate_)
        {
            Aggregate_ = std::move(IdleAggregate_->Buffer);
            AggregateCapacity_ = std::exchange(IdleAggregate_->Capacity, 0U);
        }
        const auto Desired = (std::min)(AggregateSize, (std::max)(SmallAggregateSize, Required));
        if (Desired > AggregateCapacity_ && !FlushActive_ && AggregateUsed_ == 0)
        {
            std::unique_ptr<std::byte[]> Storage(new (std::nothrow) std::byte[Desired]);
            if (Storage)
            {
                Aggregate_ = std::move(Storage);
                AggregateCapacity_ = Desired;
            }
        }
        return static_cast<bool>(Aggregate_);
    }

    auto TlsPlane::StagedInput() const noexcept
        -> boost::asio::const_buffer
    {
        const auto Remaining = InputEnd_ - InputOffset_;
        if (PendingInput_)
            return Net::buffer(InputStage_.data() + InputOffset_, Remaining);
        auto Offset = InputOffset_;
        for (const auto Buffer : Scratch_)
        {
            if (Offset < Buffer.size())
            {
                const auto Count = (std::min)(Remaining, Buffer.size() - Offset);
                return Net::buffer(static_cast<const std::byte*>(Buffer.data()) + Offset, Count);
            }
            Offset -= Buffer.size();
        }
        return Net::buffer(InputStage_.data() + Offset, Remaining);
    }

    auto TlsPlane::FillInput()
        -> Prism::IoResult
    {
        // 短读只使用旧 core 的两个空闲缓冲；填满后再启用尾段扩大后续读取。
        // 新读只在上一次余量全部喂入 BIO 后发生，故各段可安全复用。
        const auto ScratchCapacity = Scratch_[0].size() + Scratch_[1].size();
        if (UseInputTail_)
        {
            if (InputStage_.size() < InputTailCapacity_)
                InputStage_.resize(InputTailCapacity_);
        }
        std::size_t TailSize = 0;
        if (UseInputTail_)
        {
            TailSize = InputTailCapacity_;
        }
        const std::array<Net::mutable_buffer, 3> Buffers{Scratch_[0], Scratch_[1],
                                                         Net::buffer(InputStage_.data(), TailSize)};
        boost::system::error_code Error;
        const auto Count = Leaf_->NativeSocket().read_some(Buffers, Error);
        if (NeedsAsyncWait(Error))
            return {0, {}};
        if (Error || Count == 0)
        {
            auto Terminal = Error;
            if (!Error && Count == 0)
                Terminal = boost::asio::error::eof;
            if (Terminal == boost::asio::error::eof)
            {
                auto* Ssl = Engine_.native_handle();
                if (Ssl && (::SSL_get_shutdown(Ssl) & SSL_RECEIVED_SHUTDOWN) == 0)
                    Terminal = boost::system::error_code(boost::asio::ssl::error::stream_truncated,
                                                         boost::asio::ssl::error::get_stream_category());
            }
            return {0, Prism::Fault::FromNative(static_cast<std::error_code>(Terminal))};
        }
        InputOffset_ = 0;
        InputEnd_ = Count;
        PendingInput_ = false;
        UseInputTail_ = Count >= ScratchCapacity;
        const auto First = StagedInput();
        const auto Rest = Engine_.put_input(First);
        InputOffset_ = First.size() - Rest.size();
        return {Count, {}};
    }

    auto TlsPlane::ReleaseIdleBuffers() noexcept
        -> void
    {
        if (InputOffset_ == InputEnd_)
        {
            std::vector<std::byte>{}.swap(InputStage_);
            UseInputTail_ = false;
        }
        const bool CanReleaseAggregate = OutputUsers_ == 0 && !FlushActive_ && AggregateUsed_ == 0;
        if (CanReleaseAggregate)
        {
            Aggregate_.reset();
            AggregateCapacity_ = 0;
            if (IdleAggregate_)
                IdleAggregate_->Release();
        }
    }

    auto TlsPlane::OutputReturned() noexcept
        -> void
    {
        ScheduleIdleAggregate(&MakeIdleAggregate);
    }

    auto TlsPlane::MakeIdleAggregate(Net::any_io_executor Executor)
        -> std::shared_ptr<IdleAggregateState>
    {
        return std::make_shared<IdleAggregateState>(std::move(Executor));
    }

    auto TlsPlane::ScheduleIdleAggregate(const IdleAggregateFactory Factory) noexcept
        -> void
    {
        const bool CanSchedule =
            InputWaiting_ && Aggregate_ && OutputUsers_ == 0 && !FlushActive_ && AggregateUsed_ == 0;
        if (!CanSchedule)
            return;
        try
        {
            if (!IdleAggregate_)
                IdleAggregate_ = Factory(Executor_);
        }
        catch (...)
        {
            Aggregate_.reset();
            AggregateCapacity_ = 0;
            return;
        }
        // 只有已排空且无借用者的聚合可以移交；下一次写会在 EnsureAggregate 取回。
        IdleAggregate_->Buffer = std::move(Aggregate_);
        IdleAggregate_->Capacity = std::exchange(AggregateCapacity_, 0U);
        ++IdleAggregate_->Generation;
        IdleAggregate_->Schedule();
    }

    auto TlsPlane::RetainedAggregateCapacity() const noexcept
        -> std::size_t
    {
        if (IdleAggregate_)
        {
            return AggregateCapacity_ + IdleAggregate_->Capacity;
        }
        return AggregateCapacity_;
    }

    auto TlsPlane::WaitAndFillInput()
        -> boost::asio::awaitable<Prism::IoResult>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        ReleaseIdleBuffers();
        InputWaiting_ = true;

        /** @brief 离开读等待作用域时清除等待标志。 */
        struct WaitScope final
        {
            /** @brief 指示读协程是否正在等待底层可读的标志。 */
            bool& Waiting;

            /** @brief 离开读取等待作用域时清除等待标志。 */
            ~WaitScope()
            {
                Waiting = false;
            }
        } Scope{InputWaiting_};

        boost::system::error_code WaitError;
        co_await Leaf_->NativeSocket().async_wait(Net::socket_base::wait_read,
                                                  Net::redirect_error(Net::use_awaitable, WaitError));
        InputWaiting_ = false;
        if (WaitError)
        {
            co_return Prism::IoResult{0, Prism::Fault::FromNative(static_cast<std::error_code>(WaitError))};
        }
        if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        co_return FillInput();
    }

    auto TlsPlane::DrainAvailableOutput()
        -> bool
    {
        while (AggregateUsed_ < AggregateCapacity_)
        {
            const auto Target =
                Net::buffer(Aggregate_.get() + AggregateUsed_, AggregateCapacity_ - AggregateUsed_);
            const auto Drained = Engine_.get_output(Target);
            if (Drained.size() == 0)
                return true;
            AggregateUsed_ += Drained.size();
        }
        return false;
    }

    auto TlsPlane::DrainEngineOutput()
        -> boost::asio::awaitable<Prism::IoResult>
    {
        if (!EnsureAggregate(SmallAggregateSize))
            co_return Prism::IoResult{0, {Prism::Fault::Code::ResourceUnavailable}};
        std::size_t Delivered = 0;
        while (!DrainAvailableOutput())
        {
            const auto Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
            Delivered += Flushed.Bytes;
            if (Flushed.Failure.Failed())
                co_return Prism::IoResult{Delivered, Flushed.Failure};
        }
        co_return Prism::IoResult{Delivered, {}};
    }

    auto TlsPlane::WriteCore(std::span<const std::byte> Buffer)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        if (WriteShutdown_ || Failed_)
            co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
        if (!DirectView_ || !DirectView_->IsDuplexValid())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        std::size_t Required = AggregateSize;
        if (Buffer.size() < RecordLimit)
        {
            Required = Buffer.size() + RecordOverheadAllowance;
        }
        if (!EnsureAggregate(Required))
            co_return Prism::IoResult{0, {Prism::Fault::Code::ResourceUnavailable}};

        std::size_t Accepted = 0;
        while (Accepted < Buffer.size())
        {
            if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
                co_return Prism::IoResult{Accepted, {Prism::Fault::Code::Canceled}};
            const auto Chunk = (std::min)(RecordLimit, Buffer.size() - Accepted);
            boost::system::error_code Error;
            std::size_t Encrypted = 0;
            const auto Want = Engine_.write(Net::buffer(Buffer.data() + Accepted, Chunk), Error, Encrypted);
            Accepted += Encrypted;
            if (!DrainAvailableOutput())
            {
                const auto Drained = co_await DrainEngineOutput();
                if (Drained.Failure.Failed())
                {
                    Failed_ = true;
                    co_return Prism::IoResult{Accepted, Drained.Failure};
                }
            }
            if (Encrypted != 0)
            {
                continue;
            }
            if (Error)
            {
                Failed_ = true;
                co_return Prism::IoResult{Accepted,
                                          Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
            }
            if (Want == boost::asio::ssl::detail::engine::want_output ||
                Want == boost::asio::ssl::detail::engine::want_output_and_retry)
                continue;
            Failed_ = true;
            co_return Prism::IoResult{Accepted, {Prism::Fault::Code::Blocked}};
        }

        const auto Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
        if (Flushed.Failure.Failed())
        {
            Failed_ = true;
            co_return Prism::IoResult{Accepted, Flushed.Failure};
        }
        co_return Prism::IoResult{Accepted, {}};
    }

    auto TlsPlane::ReadCore(std::span<std::byte> Buffer)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        if (!DirectView_ || !DirectView_->IsDuplexValid())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        // 批量解密：SSL_read 每次最多交付一条 16KiB record；调用方缓冲通常远大于此，
        // 首条即返回会把 relay 迭代次数放大 4 倍。循环解密到缓冲满或引擎无即时明文；
        // 已有交付字节时绝不挂起等输入，只有零交付才进入密文填充等待。
        std::size_t Total = 0;
        while (true)
        {
            if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
                co_return Prism::IoResult{Total, {Prism::Fault::Code::Canceled}};
            boost::system::error_code Error;
            std::size_t Decrypted = 0;
            const auto Want =
                Engine_.read(Net::buffer(Buffer.data() + Total, Buffer.size() - Total), Error, Decrypted);
            if (Decrypted != 0)
            {
                Total += Decrypted;
                if (Total >= Buffer.size())
                    co_return Prism::IoResult{Total, {}};
                continue;
            }
            if (Total != 0 && (Error || Want != boost::asio::ssl::detail::engine::want_input_and_retry))
                co_return Prism::IoResult{Total, {}};
            if (Error)
                co_return Prism::IoResult{0, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};

            if (InputOffset_ < InputEnd_)
            {
                const auto Staged = StagedInput();
                const auto Rest = Engine_.put_input(Staged);
                const auto Consumed = Staged.size() - static_cast<std::size_t>(Rest.size());
                InputOffset_ += Consumed;
                if (InputOffset_ == InputEnd_)
                    PendingInput_ = false;
                if (Consumed != 0)
                    continue;
                if (Total != 0)
                    co_return Prism::IoResult{Total, {}};
                // 暂存未喂完时绝不读取新 socket 数据：新密文必须排在暂存之后。
                // BIO pair 已满时引擎内必有至少一条完整 record，重试 SSL_read 必能消化前进，
                // 不存在死锁；本轮 continue 让上面的 read 先消费，再回到暂存填充。
                continue;
            }

            if (Total != 0)
                co_return Prism::IoResult{Total, {}};

            const bool WantsInput = Want == boost::asio::ssl::detail::engine::want_input_and_retry;
            if (Want == boost::asio::ssl::detail::engine::want_output ||
                Want == boost::asio::ssl::detail::engine::want_output_and_retry)
            {
                // TLS 1.3 处理对端 close_notify 时会产生本端 close_notify 输出。密文按序追加
                // 到共享聚合队尾（追加是无挂起的原子区间，顺序天然保留），再由串行化的
                // FlushAggregate 统一交付；活动冲刷者的 while 条件重读会自然带走本次追加。
                const auto Drained = co_await DrainEngineOutput();
                if (Drained.Failure.Failed())
                    co_return Prism::IoResult{0, Drained.Failure};
                if (!WantsInput)
                    continue;
            }
            else if (!WantsInput)
                co_return Prism::IoResult{0, {Prism::Fault::Code::Blocked}};

            if (ReadTerminal_.Failed())
                co_return Prism::IoResult{0, ReadTerminal_};
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{Total, {Prism::Fault::Code::Canceled}};
            auto Filled = FillInput();
            if (Filled.Bytes == 0 && !Filled.Failure.Failed())
                Filled = co_await WaitAndFillInput();
            if (Filled.Failure.Code == Prism::Fault::Code::Canceled)
                co_return Prism::IoResult{Total, Filled.Failure};
            if (Filled.Failure.Failed())
                ReadTerminal_ = Filled.Failure;
        }
    }

    auto TlsPlane::GenerateShutdown()
        -> ControlResult
    {
        auto* Ssl = Engine_.native_handle();
        if (::SSL_get_quiet_shutdown(Ssl))
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        ::ERR_clear_error();
        const auto Result = ::SSL_shutdown(Ssl);
        auto Reason = SSL_ERROR_NONE;
        if (Result < 0)
        {
            Reason = ::SSL_get_error(Ssl, Result);
        }
        unsigned long NativeError = 0;
        if (Reason != SSL_ERROR_NONE && Reason != SSL_ERROR_WANT_READ && Reason != SSL_ERROR_WANT_WRITE)
        {
            NativeError = ::ERR_get_error();
        }
        const auto State = ::SSL_get_shutdown(Ssl);
        if (Reason != SSL_ERROR_NONE && Reason != SSL_ERROR_WANT_READ && Reason != SSL_ERROR_WANT_WRITE)
        {
            if (NativeError == 0)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            return std::unexpected(Prism::Fault::FromNative(
                std::error_code(static_cast<int>(NativeError), boost::asio::error::get_ssl_category())));
        }
        ShutdownGenerated_ = (State & SSL_SENT_SHUTDOWN) != 0 && Reason != SSL_ERROR_WANT_WRITE;
        if (!ShutdownGenerated_ && Reason != SSL_ERROR_WANT_WRITE)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        return {};
    }

    auto TlsPlane::ShutdownCore()
        -> boost::asio::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        if (WriteShutdown_)
            co_return ControlResult{};
        if (!DirectView_ || !DirectView_->IsDuplexValid())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        if (!EnsureAggregate(SmallAggregateSize))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});

        for (;;)
        {
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (!ShutdownGenerated_)
            {
                const auto Generated = GenerateShutdown();
                if (!Generated)
                    co_return std::unexpected(Generated.error());
            }
            const auto Drained = co_await DrainEngineOutput();
            if (Drained.Failure.Failed())
                co_return std::unexpected(Drained.Failure);
            const auto Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
            if (Flushed.Failure.Failed())
                co_return std::unexpected(Flushed.Failure);
            if (ShutdownGenerated_)
            {
                WriteShutdown_ = true;
                co_return ControlResult{};
            }
            if (Drained.Bytes == 0 && Flushed.Bytes == 0)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }
    }
} // namespace Prism::Transport::Detail
