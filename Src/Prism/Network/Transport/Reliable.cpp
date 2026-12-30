/**
 * @file Reliable.cpp
 * @brief TCP socket ownership、deadline I/O 与 half-close 实现。
 */
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#endif
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Detail/IoLease.hpp>
#include <Prism/Network/Transport/Detail/Tls/Direct.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/parallel_group.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <chrono>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Transport
{
    namespace
    {
        /**
         * @brief 判断当前线程是否运行在 TCP 载体的执行域。
         * @param Executor 待检查的类型擦除执行器。
         * @return 当前线程属于受支持的 strand 或 io_context 时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRelayWorker(const Net::any_io_executor& Executor) noexcept
            -> bool
        {
            return Prism::Executor::RunningInThisThreadOrIo(Executor);
        }

        /**
         * @brief 判断即时 socket 操作是否需要转为异步等待。
         * @param Error 即时操作返回的原生错误。
         * @return would_block、try_again 或 interrupted 时为 true，否则为 false。
         */
        [[nodiscard]] auto RelayNeedsAsyncIo(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again ||
                Error == Net::error::interrupted;
        }
    } // namespace

    /** @brief 为 TCP 载体管理可撤销的中继预约。 */
    class Reliable::RelayLease final : public Detail::IoLease<IoTransport::IoSequence>
    {
    public:
        using Base = Detail::IoLease<IoTransport::IoSequence>;
        using Base::Base;
    };

    /**
     * @brief Reliable 原 worker 上的借用式 socket 数据面。
     * @details 每方向最多一项操作。
     * @note 关闭时撤销空闲预约，在途操作退出后才归还；不转移 socket 或最终关闭权。
     */
    class Reliable::RelayStream final : public ByteStream, public Detail::TlsDirect
    {
    public:
        /**
         * @brief 接管 TCP 载体的中继租约并尝试启用非阻塞模式。
         * @param Owner 中继期间持有的 TCP 载体。
         * @param Lease 管理本层预约和撤销状态的租约。
         */
        RelayStream(std::shared_ptr<Reliable> Owner, std::shared_ptr<RelayLease> Lease)
            : Owner_(std::move(Owner)), Lease_(std::move(Lease))
        {
            auto& Socket = *Owner_->Socket_;
            OriginalNonBlocking_ = Socket.non_blocking();
            OriginalNativeNonBlocking_ = Socket.native_non_blocking();
            NonBlocking_ = OriginalNonBlocking_;
            if (!OriginalNonBlocking_)
            {
                boost::system::error_code Error;
                Socket.non_blocking(true, Error);
                NonBlocking_ = !Error;
                NonBlockingChanged_ = NonBlocking_;
            }
        }

        /** @brief 清除借用标记，并在需要时尝试恢复 socket 原先的非阻塞设置。 */
        ~RelayStream() override
        {
            Owner_->RelayLease_.reset();
            if (Owner_->Socket_ && NonBlockingChanged_)
            {
                boost::system::error_code Error;
                Owner_->Socket_->non_blocking(OriginalNonBlocking_, Error);
                if (!Error && OriginalNativeNonBlocking_ && !OriginalNonBlocking_)
                    Owner_->Socket_->native_non_blocking(true, Error);
            }
            Owner_->DirectWriteBorrowed_ = false;
            Owner_->RelayBorrowed_ = false;
        }

        /**
         * @brief 从 TCP socket 读取一部分字节。
         * @param[out] Buffer 借用的接收缓冲，须保持有效至操作完成。
         * @return 等待读取后交付字节数和失败；撤销、并发读取及终态分别返回相应错误。
         * @note 非空读取成功但零字节时按 EOF 交付。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                if (!ReadFailure_)
                    ReadFailure_ = Fault::Failure{Fault::Code::Canceled};
                co_return Prism::IoResult{0, *ReadFailure_};
            }
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (ReadFailure_)
                co_return Prism::IoResult{0, *ReadFailure_};
            if (!Owner_->Socket_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            if (ReadActive_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            ReadActive_ = true;
            Lease_->Begin();
            BusyReset Reset{ReadActive_, *Lease_};
            if (Buffer.empty())
                co_return Prism::IoResult{};

            boost::system::error_code Error;
            const bool CanAttemptRead = NonBlocking_ && ImmediateReadsEnabled_ &&
                ImmediateReads_ < ImmediateIoBudget;
            if (CanAttemptRead)
            {
                const auto Bytes =
                    Owner_->Socket_->read_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
                if (!Error)
                    ++ImmediateReads_;
                if (Bytes != 0 || !RelayNeedsAsyncIo(Error))
                    co_return CompleteRead({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
                ImmediateReadsEnabled_ = false;
            }
            ImmediateReads_ = 0;
            AsyncReadPending_ = true;
            const auto Bytes = co_await Owner_->Socket_->async_read_some(
                Net::buffer(Buffer.data(), Buffer.size()), Net::redirect_error(Net::use_awaitable, Error));
            AsyncReadPending_ = false;
            if (!Error && (Bytes == Buffer.size() || Bytes >= 4096U))
                ImmediateReadsEnabled_ = true;
            co_return CompleteRead({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
        }

        /**
         * @brief 向 TCP socket 写入一部分字节。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至操作完成。
         * @return 等待写入后交付字节数和失败；撤销、并发写入及终态分别返回相应错误。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                if (!WriteFailure_)
                    WriteFailure_ = Fault::Failure{Fault::Code::Canceled};
                co_return Prism::IoResult{0, *WriteFailure_};
            }
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (WriteFailure_)
                co_return Prism::IoResult{0, *WriteFailure_};
            if (!Owner_->Socket_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            if (WriteActive_ || WriteClosed_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (Buffer.empty())
                co_return Prism::IoResult{};

            boost::system::error_code Error;
            const bool CanAttemptWrite =
                NonBlocking_ && ImmediateWritesEnabled_ && ImmediateWrites_ < ImmediateIoBudget;
            if (CanAttemptWrite)
            {
                const auto Bytes =
                    Owner_->Socket_->write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
                if (!Error)
                    ++ImmediateWrites_;
                if (Bytes != 0 || !RelayNeedsAsyncIo(Error))
                    co_return CompleteWrite({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
                ImmediateWritesEnabled_ = false;
            }
            ImmediateWrites_ = 0;
            AsyncWritePending_ = true;
            const auto Bytes = co_await Owner_->Socket_->async_write_some(
                Net::buffer(Buffer.data(), Buffer.size()), Net::redirect_error(Net::use_awaitable, Error));
            AsyncWritePending_ = false;
            if (!Error && (Bytes == Buffer.size() || Bytes >= 4096U))
                ImmediateWritesEnabled_ = true;
            co_return CompleteWrite({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
        }

        /**
         * @brief 请求关闭 TCP 写方向。
         * @return 等待操作后交付成功或失败；已经半关闭时返回成功。
         * @note 成功后读取方向仍可用。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                if (!WriteFailure_)
                    WriteFailure_ = Fault::Failure{Fault::Code::Canceled};
                co_return std::unexpected(*WriteFailure_);
            }
            if (Lease_->IsRevoked())
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            if (WriteFailure_)
                co_return std::unexpected(*WriteFailure_);
            if (!Owner_->Socket_)
                co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
            if (WriteActive_)
                co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
            if (WriteClosed_)
                co_return ControlResult{};
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            boost::system::error_code Error;
            Owner_->Socket_->shutdown(Net::ip::tcp::socket::shutdown_send, Error);
            if (Error)
            {
                WriteFailure_ = Fault::FromNative(static_cast<std::error_code>(Error));
                co_return std::unexpected(*WriteFailure_);
            }
            WriteClosed_ = true;
            co_return ControlResult{};
        }

        /**
         * @brief 获取 TCP 载体使用的执行器。
         * @return 载体的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

        /**
         * @brief 尝试同步非阻塞读取 TCP socket，免去就绪路径的协程帧分配。
         * @param[out] Buffer 借用的接收缓冲。
         * @return 同步取得数据、EOF 或终态时返回结果，否则返回 std::nullopt。
         */
        [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            if (Lease_->IsRevoked())
                return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (ReadFailure_)
                return Prism::IoResult{0, *ReadFailure_};
            if (!Owner_->Socket_)
                return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            if (ReadActive_)
                return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            if (Buffer.empty())
                return Prism::IoResult{};
            if (!NonBlocking_ || !ImmediateReadsEnabled_ || ImmediateReads_ >= ImmediateIoBudget)
            {
                ImmediateReads_ = 0;
                return std::nullopt;
            }
            ReadActive_ = true;
            Lease_->Begin();
            BusyReset Reset{ReadActive_, *Lease_};
            boost::system::error_code Error;
            const auto Bytes = Owner_->Socket_->read_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
            if (!Error)
                ++ImmediateReads_;
            if (Bytes != 0 || !RelayNeedsAsyncIo(Error))
                return CompleteRead({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
            ImmediateReadsEnabled_ = false;
            ImmediateReads_ = 0;
            return std::nullopt;
        }

        /**
         * @brief 尝试同步非阻塞写入 TCP socket，免去就绪路径的协程帧分配。
         * @param Buffer 借用的只读输入缓冲。
         * @return 同步取得写入进度或错误时返回结果，否则返回 std::nullopt。
         */
        [[nodiscard]] auto TryWriteSomeSync(std::span<const std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            if (Lease_->IsRevoked())
                return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (WriteFailure_)
                return Prism::IoResult{0, *WriteFailure_};
            if (!Owner_->Socket_)
                return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            if (WriteActive_ || WriteClosed_)
                return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            if (Buffer.empty())
                return Prism::IoResult{};
            if (!NonBlocking_ || !ImmediateWritesEnabled_ || ImmediateWrites_ >= ImmediateIoBudget)
            {
                ImmediateWrites_ = 0;
                return std::nullopt;
            }
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            boost::system::error_code Error;
            const auto Bytes = Owner_->Socket_->write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
            if (!Error)
                ++ImmediateWrites_;
            if (Bytes != 0 || !RelayNeedsAsyncIo(Error))
                return CompleteWrite({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
            ImmediateWritesEnabled_ = false;
            ImmediateWrites_ = 0;
            return std::nullopt;
        }

        /**
         * @brief 获取本次中继借用的 TCP 叶子。
         * @return 借用的 TCP 载体指针；其生命周期由本流持有。
         */
        [[nodiscard]] auto Leaf() noexcept
            -> Reliable* override
        {
            return Owner_.get();
        }

        /**
         * @brief 恢复原非阻塞设置并将中继租约调整为仅写借用。
         * @return socket 存在、租约有效且设置恢复成功时为 true，否则为 false。
         */
        [[nodiscard]] auto PrepareWriteOnlyLease() noexcept
            -> bool override
        {
            if (!Owner_->Socket_ || Lease_->IsRevoked())
                return false;
            if (NonBlocking_ && !OriginalNonBlocking_)
            {
                boost::system::error_code Error;
                Owner_->Socket_->non_blocking(OriginalNonBlocking_, Error);
                if (Error)
                    return false;
                if (OriginalNativeNonBlocking_ && !OriginalNonBlocking_)
                {
                    Owner_->Socket_->native_non_blocking(true, Error);
                    if (Error)
                        return false;
                }
                NonBlocking_ = OriginalNonBlocking_;
                NonBlockingChanged_ = false;
            }
            ImmediateReads_ = 0;
            ImmediateWrites_ = 0;
            ImmediateReadsEnabled_ = false;
            ImmediateWritesEnabled_ = false;
            Lease_->ReleaseReservation();
            Owner_->DirectWriteBorrowed_ = true;
            Owner_->RelayBorrowed_ = false;
            return true;
        }

        /**
         * @brief 尝试从仅写借用升级为双向中继借用。
         * @return 预约及非阻塞设置均取得时为 true，不满足条件或发生异常时为 false。
         * @note 活动直通操作、读取超时或已关闭的 socket 阻止升级。
         */
        [[nodiscard]] auto TryUpgradeToDuplex() noexcept
            -> bool override
        {
            try
            {
                if (!Owner_->DirectWriteBorrowed_ || Owner_->RelayBorrowed_ || !Owner_->IoIdle() ||
                    Owner_->HasActiveDirectOperation() || Owner_->Timeout_.count() > 0 || !Owner_->Socket_ ||
                    !Owner_->Socket_->is_open() || !Lease_->CanRestoreReservation())
                    return false;
                auto Reservation = Owner_->AcquireIoSequence();
                if (!Reservation)
                    return false;
                if (!NonBlocking_)
                {
                    boost::system::error_code Error;
                    Owner_->Socket_->non_blocking(true, Error);
                    if (Error)
                        return false;
                    NonBlocking_ = true;
                    NonBlockingChanged_ = !OriginalNonBlocking_;
                }
                Lease_->RestoreReservation(std::move(*Reservation));
                DuplexPinned_ = true;
                Owner_->DirectWriteBorrowed_ = false;
                Owner_->RelayBorrowed_ = true;
                return true;
            }
            catch (...)
            {
                return false;
            }
        }

        /**
         * @brief 查询双向借用和 socket 是否仍可使用。
         * @return 借用已固定且未撤销、socket 存在并打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDuplexValid() const noexcept
            -> bool override
        {
            return DuplexPinned_ && !Lease_->IsRevoked() && Owner_->Socket_ && Owner_->Socket_->is_open();
        }

        /**
         * @brief 取得一次 TCP 叶子直通操作的预约。
         * @return 成功时返回共享预约；租约撤销、socket 不可用或预约失败时为空。
         */
        [[nodiscard]] auto AcquireOperationLease()
            -> std::shared_ptr<void> override
        {
            if (Lease_->IsRevoked() || !Owner_->Socket_ || !Owner_->Socket_->is_open())
                return {};
            return Owner_->AcquireDirectOperation();
        }

        /**
         * @brief 在已固定的双向租约上零分配登记叶直通操作计数。
         * @return 双向租约有效且叶未封止时返回 true，否则返回 false。
         */
        [[nodiscard]] auto TryBeginDuplexOperation() noexcept
            -> bool override
        {
            if (!IsDuplexValid() || !IsRelayWorker(Owner_->Executor()))
                return false;
            return Owner_->TryBeginDirectOperation();
        }

        /** @brief 归还一次叶直通操作计数，必要时推进延迟关闭。 */
        auto EndDuplexOperation() noexcept
            -> void override
        {
            Owner_->ReleaseDirectOperation();
        }

    private:
        /** @brief 在操作退出时复位忙状态并通知租约。 */
        struct BusyReset final
        {
            /** @brief 本次操作占用的方向标记。 */
            bool& Active;
            /** @brief 在操作退出时通知的租约。 */
            RelayLease& Lease;

            /** @brief 清除方向占用并归还租约中的在途计数。 */
            ~BusyReset()
            {
                Active = false;
                Lease.End();
            }
        };

        /**
         * @brief 保存读取终态并将非空读取的零字节成功转为 EOF。
         * @param Result socket 读取的字节数和失败原因。
         * @return 转换后的本次读取结果。
         */
        [[nodiscard]] auto CompleteRead(Prism::IoResult Result)
            -> Prism::IoResult
        {
            if (Result.Bytes == 0 && !Result.Failure.Failed())
                Result.Failure = {Fault::Code::Eof};
            if (Result.Failure.Failed() && !ReadFailure_)
                ReadFailure_ = Result.Failure;
            return Result;
        }

        /**
         * @brief 保存首次写入失败。
         * @param Result socket 写入的字节数和失败原因。
         * @return 原样交付的本次写入结果。
         */
        [[nodiscard]] auto CompleteWrite(Prism::IoResult Result)
            -> Prism::IoResult
        {
            if (Result.Failure.Failed() && !WriteFailure_)
                WriteFailure_ = Result.Failure;
            return Result;
        }

        /** @brief 连续尝试即时读写的次数上限。 */
        static constexpr std::size_t ImmediateIoBudget = 128;
        /** @brief 中继流持有的 TCP 载体。 */
        std::shared_ptr<Reliable> Owner_;
        /** @brief 记录撤销及在途操作的中继租约。 */
        std::shared_ptr<RelayLease> Lease_;
        /** @brief 连续成功的即时读取次数。 */
        std::size_t ImmediateReads_{0};
        /** @brief 连续成功的即时写入次数。 */
        std::size_t ImmediateWrites_{0};
        /** @brief 是否允许尝试即时读取。 */
        bool ImmediateReadsEnabled_{true};
        /** @brief 是否允许尝试即时写入。 */
        bool ImmediateWritesEnabled_{true};
        /** @brief 当前是否已启用中继所需的非阻塞模式。 */
        bool NonBlocking_{false};
        /** @brief 借用前 socket 的非阻塞设置。 */
        bool OriginalNonBlocking_{false};
        /** @brief 借用前原生 socket 的非阻塞设置。 */
        bool OriginalNativeNonBlocking_{false};
        /** @brief 本流是否改变过非阻塞设置并需尝试恢复。 */
        bool NonBlockingChanged_{false};
        /** @brief 是否已固定双向中继借用。 */
        bool DuplexPinned_{false};
        /** @brief 是否有异步 socket 读取在途。 */
        bool AsyncReadPending_{false};
        /** @brief 是否有异步 socket 写入在途。 */
        bool AsyncWritePending_{false};
        /** @brief 是否有读取操作占用本方向。 */
        bool ReadActive_{false};
        /** @brief 是否有写入或写半关闭操作占用本方向。 */
        bool WriteActive_{false};
        /** @brief TCP 写方向是否已经成功半关闭。 */
        bool WriteClosed_{false};
        /** @brief 已保存的首个读取终态。 */
        std::optional<Fault::Failure> ReadFailure_{};
        /** @brief 已保存的首个写入终态。 */
        std::optional<Fault::Failure> WriteFailure_{};
    };

    /** @brief 保存连接目标和超时设置。 */
    struct Reliable::ConnectOptions final
    {
        /** @brief 待连接的 TCP 端点。 */
        Net::ip::tcp::endpoint Endpoint;
        /** @brief 连接超时；非正值表示不设截止时间。 */
        std::chrono::milliseconds Timeout;
    };

    /** @brief 保存连接操作的载体和参数。 */
    struct Reliable::ConnectInput final
    {
        /** @brief 保活连接操作所使用的 TCP 载体。 */
        std::shared_ptr<Reliable> Owner;
        /** @brief 连接端点和超时。 */
        ConnectOptions Options;
    };

    /** @brief 在活动预约内执行 TCP 连接。 */
    struct Reliable::ConnectOperation final
    {
        /**
         * @brief 启动 TCP 连接并汇总连接和计时器结果。
         * @tparam State 异步组合操作的状态类型。
         * @param Operation 接收连接结果的组合操作状态。
         * @param Input 按值持有的载体和连接参数。
         */
        template <class State>
        auto operator()(State Operation, ConnectInput Input) const
            -> void
        {
            Prism::IoTransport::ConfigureIo(Operation);
            if (!Input.Owner->Socket_)
                co_return std::tuple{IoResult{0, {Fault::Code::InvalidArgument}}};
            Net::steady_timer Timer(Input.Owner->Executor());
            if (Input.Options.Timeout.count() <= 0)
                Timer.expires_at((Net::steady_timer::time_point::max)());
            else
                Timer.expires_after(Input.Options.Timeout);
            auto [Order, Error, TimerError] =
                co_await Net::experimental::make_parallel_group(
                    Input.Owner->Socket_->async_connect(Input.Options.Endpoint, Net::deferred),
                    Timer.async_wait(Net::deferred))
                    .async_wait(Net::experimental::wait_for_one(), Net::deferred);
            auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
            if (Order[0] == 1 && !TimerError)
                Failure.Code = Fault::Code::Timeout;
            if (Failure.Failed())
            {
                boost::system::error_code CloseError;
                Input.Owner->Socket_->close(CloseError);
            }
            co_return std::tuple{IoResult{0, Failure}};
        }
    };

    /** @brief 保存连接输入并接收完成处理器。 */
    struct Reliable::ConnectWork final
    {
        /** @brief 待执行的连接载体和参数。 */
        ConnectInput Input;

        /**
         * @brief 在载体执行域启动连接操作。
         * @param Handler 接收连接结果的完成回调。
         */
        auto operator()(Completion Handler)
            -> void
        {
            const auto Executor = Input.Owner->Executor();
            Completion Routed(Detail::OriginalCompletion(Executor, std::move(Handler)));
            Net::async_initiate<Completion, void(IoResult)>(
                Net::co_composed<void(IoResult)>(ConnectOperation{}, Executor), Routed, std::move(Input));
        }
    };

    /** @brief 绑定完成处理器并发起 TCP 连接。 */
    struct Reliable::ConnectInitiation final
    {
        /** @brief 连接期间持有的 TCP 载体。 */
        std::shared_ptr<Reliable> Owner;
        /** @brief 连接端点和超时。 */
        ConnectOptions Options;
        /** @brief 回调未关联执行器时使用的执行器。 */
        ExecutorType Executor;

        /**
         * @brief 保留关联执行器并发起连接。
         * @tparam Handler 异步完成处理器类型。
         * @param Callback 接收连接结果的处理器。
         */
        template <class Handler>
        auto operator()(Handler&& Callback)
            -> void
        {
            const auto Domain = Net::get_associated_executor(Callback, Executor);
            Completion Bound(Net::bind_executor(Domain, std::forward<Handler>(Callback)));
            if (!Owner)
            {
                Prism::IoTransport::PostResult(Executor, std::move(Bound),
                    {0, {Fault::Code::InvalidArgument}});
                return;
            }
            Owner->StartOwned(ConnectWork{{Owner, Options}}, std::move(Bound));
        }
    };

    auto Reliable::AwaitConnect(ConnectInitiation Initiation)
        -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        auto Token = Net::use_awaitable;
        const auto Result =
            co_await Net::async_initiate<decltype(Token), void(IoResult)>(std::move(Initiation), Token);
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return ControlResult{};
    }

    /** @brief 汇总限时读取的结果并交付处理器。 */
    class Reliable::TimedRead final : public Detail::AssociatedCompletion<Completion>
    {
    public:
        /**
         * @brief 持有读超时计时器并接管完成回调。
         * @param Timer 限时读取使用的计时器。
         * @param Handler 接收字节数和失败原因的完成回调。
         */
        TimedRead(std::shared_ptr<Net::steady_timer> Timer, Completion Handler)
            : AssociatedCompletion(std::move(Handler)), Timer_(std::move(Timer))
        {
        }

        /**
         * @brief 汇总读取与计时器的完成结果。
         * @param Result 完成顺序、读取错误、字节数和计时器错误。
         * @note 计时器先成功完成时将领域错误标记为 Timeout。
         */
        auto operator()(std::tuple<std::array<std::size_t, 2>, boost::system::error_code, std::size_t,
            boost::system::error_code>
                Result)
            -> void
        {
            auto [Order, Error, Bytes, TimerError] = Result;
            auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
            if (Order[0] == 1 && !TimerError)
                Failure.Code = Fault::Code::Timeout;
            std::move(Handler_)(IoResult{Bytes, Failure});
        }

    private:
        /** @brief 在完成处理器执行前保活的计时器。 */
        std::shared_ptr<Net::steady_timer> Timer_;
    };

    /**
     * @brief 持有一次 TLS 直通操作的 TCP 叶活动预约。
     * @note 最后一个操作退出且已请求关闭时再次提交关闭，真实关闭仍需等待回执。
     */
    class Reliable::DirectLeaseState final
    {
    public:
        /**
         * @brief 接管 TCP 载体和操作预约。
         * @param Owner 操作期间持有的 TCP 载体。
         * @param Operation 按值移交的活动预约。
         */
        DirectLeaseState(std::shared_ptr<Reliable> Owner, IoTransport::IoSequence Operation)
            : Owner_(std::move(Owner)), Operation_(std::move(Operation))
        {
        }

        /** @brief 归还预约；最后一个操作退出时按需重新提交关闭。 */
        ~DirectLeaseState() noexcept
        {
            Operation_.reset();
            if (Owner_->EndDirectOperation())
                Owner_->RequestCloseAfterDirectRelease();
        }

    private:
        /** @brief 预约持有期间保活的 TCP 载体。 */
        std::shared_ptr<Reliable> Owner_;
        /** @brief 释放直通操作前先归还的活动预约。 */
        std::optional<IoTransport::IoSequence> Operation_;
    };

    Reliable::Reliable(Net::any_io_executor Executor) : IoTransport(Executor), Socket_(Executor)
    {
    }

    Reliable::Reliable(SocketType Socket) : IoTransport(Socket.get_executor()), Socket_(std::move(Socket))
    {
#ifdef _WIN32
        if (Socket_ && Socket_->is_open() && !Socket_->non_blocking())
        {
            boost::system::error_code Error;
            Socket_->non_blocking(true, Error);
        }
#endif
    }

    auto Reliable::Connect(const Net::ip::tcp::endpoint& Endpoint, std::chrono::milliseconds Timeout)
        -> Net::awaitable<ControlResult>
    {
        return AwaitConnect(ConnectInitiation{std::static_pointer_cast<Reliable>(weak_from_this().lock()),
            {Endpoint, Timeout}, Executor()});
    }

    auto Reliable::DataPlaneLeaf() noexcept
        -> std::shared_ptr<Reliable>
    {
        return std::static_pointer_cast<Reliable>(weak_from_this().lock());
    }

    auto Reliable::AcquireRelayStream()
        -> std::unique_ptr<ByteStream>
    {
        try
        {
            if (!IsRelayWorker(Executor()) || RelayReserved_ || RelayBorrowed_ || DirectWriteBorrowed_ ||
                HasDirectState() || Timeout_.count() > 0 || !Socket_ || !Socket_->is_open() || !IoIdle())
            {
                return {};
            }
            auto Owner = std::static_pointer_cast<Reliable>(weak_from_this().lock());
            if (!Owner)
                return {};
            auto Sequence = AcquireIoSequence();
            if (!Sequence)
                return {};
            auto Lease = std::make_shared<RelayLease>(std::move(*Sequence));
            auto Stream = std::make_unique<RelayStream>(std::move(Owner), Lease);
            RelayLease_ = Lease;
            RelayBorrowed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }

    auto Reliable::TryBeginDirectOperation() noexcept
        -> bool
    {
        auto Current = DirectState_.load(std::memory_order_acquire);
        for (;;)
        {
            if ((Current & DirectClosingFlag) != 0)
                return false;
            if (DirectState_.compare_exchange_weak(Current, Current + 1, std::memory_order_acq_rel,
                    std::memory_order_acquire))
                return true;
        }
    }

    auto Reliable::EndDirectOperation() noexcept
        -> bool
    {
        auto Current = DirectState_.load(std::memory_order_acquire);
        for (;;)
        {
            if ((Current & DirectOperationMask) == 0)
                return false;
            const auto Next = Current - 1;
            if (DirectState_.compare_exchange_weak(Current, Next, std::memory_order_acq_rel,
                    std::memory_order_acquire))
                return (Next & DirectClosingFlag) != 0 && (Next & DirectOperationMask) == 0;
        }
    }

    auto Reliable::AcquireDirectOperation()
        -> std::shared_ptr<void>
    {
        if (!IsRelayWorker(Executor()) || !Socket_ || !Socket_->is_open() || !TryBeginDirectOperation())
            return {};
        try
        {
            auto Owner = std::static_pointer_cast<Reliable>(weak_from_this().lock());
            if (!Owner)
            {
                ReleaseDirectOperation();
                return {};
            }
            auto Operation = AcquireIoSequence();
            if (!Operation)
            {
                ReleaseDirectOperation();
                return {};
            }
            return std::make_shared<DirectLeaseState>(std::move(Owner), std::move(*Operation));
        }
        catch (...)
        {
            ReleaseDirectOperation();
            return {};
        }
    }

    auto Reliable::ReleaseDirectOperation() noexcept
        -> void
    {
        if (EndDirectOperation())
            RequestCloseAfterDirectRelease();
    }

    auto Reliable::RequestCloseAfterDirectRelease() noexcept
        -> void
    {
        try
        {
            const auto Result = Close();
            if (!Result)
                DirectWakeFailure_.Record(Result.error());
        }
        catch (const std::bad_alloc&)
        {
            DirectWakeFailure_.Record(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (const boost::system::system_error& Error)
        {
            DirectWakeFailure_.Record(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            DirectWakeFailure_.Record(Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            DirectWakeFailure_.Record(Fault::Failure{Fault::Code::Blocked});
        }
    }

    auto Reliable::HasDirectState() const noexcept
        -> bool
    {
        return DirectState_.load(std::memory_order_acquire) != 0;
    }

    auto Reliable::HasActiveDirectOperation() const noexcept
        -> bool
    {
        return (DirectState_.load(std::memory_order_acquire) & DirectOperationMask) != 0;
    }

    auto Reliable::FinishClose()
        -> ControlResult
    {
        if (CloseFinished_)
            return {};
        if ((DirectState_.load(std::memory_order_acquire) & DirectOperationMask) != 0)
            return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
        if (RelayLifetime_)
        {
            RelayLifetime_->Cancel();
            const auto Failure = RelayLifetime_->CancellationFailure();
            if (Failure.Failed())
                return std::unexpected(Failure);
            // RelayLifetime_ 的物理关闭由 RelaySession/FinishTransferred 负责。
            return {};
        }
        if (RelayReserved_ && RelayRetirement_)
        {
            if (Socket_)
            {
                RelayRetirement_->TakeSocket(std::move(*Socket_));
                Socket_.reset();
                RelayRetirement_->Retired();
            }
            const auto Closed = RelayRetirement_->Close();
            if (RelayFailure_.Succeeded())
            {
                if (Closed)
                {
                    RelayFailure_ = Fault::Failure{Fault::Code::Canceled};
                }
                else
                {
                    RelayFailure_ = Closed.error();
                }
            }
            if (!Closed)
                return Closed;
            CloseFinished_ = true;
            return {};
        }
        boost::system::error_code Error;
        if (Socket_ && Socket_->is_open())
            Socket_->close(Error);
        const auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
        if ((RelayReserved_ || RelayBorrowed_ || DirectWriteBorrowed_) && RelayFailure_.Succeeded())
        {
            if (Failure.Failed())
            {
                RelayFailure_ = Failure;
            }
            else
            {
                RelayFailure_ = Fault::Failure{Fault::Code::Canceled};
            }
        }
        if (Failure.Failed())
            return std::unexpected(Failure);
        CloseFinished_ = true;
        return {};
    }

    auto Reliable::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Socket_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        if (Timeout_.count() <= 0)
        {
            if (Buffer.empty())
            {
                Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {}});
                return;
            }
#ifdef _WIN32
            static thread_local std::uint32_t SyncReadDepth = 0U;
            if (Socket_->non_blocking() && IsRelayWorker(Executor()) && SyncReadDepth < 8U)
            {
                boost::system::error_code Error;
                const auto Bytes = Socket_->read_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
                if (Bytes != 0U || !RelayNeedsAsyncIo(Error))
                {
                    struct DepthGuard final
                    {
                        std::uint32_t& Depth;
                        ~DepthGuard() noexcept
                        {
                            --Depth;
                        }
                    };
                    ++SyncReadDepth;
                    DepthGuard Guard{SyncReadDepth};
                    std::move(Handler)(
                        IoResult{Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
                    return;
                }
            }
#endif
            Socket_->async_read_some(Net::buffer(Buffer.data(), Buffer.size()),
                Detail::NativeCompletion(std::move(Handler)));
            return;
        }
        auto Timer = std::make_shared<Net::steady_timer>(Executor());
        Timer->expires_after(Timeout_);
        Net::experimental::make_parallel_group(
            Socket_->async_read_some(Net::buffer(Buffer.data(), Buffer.size()), Net::deferred),
            Timer->async_wait(Net::deferred))
            .async_wait(Net::experimental::wait_for_one(),
                Net::as_tuple(TimedRead(std::move(Timer), std::move(Handler))));
    }

    auto Reliable::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Socket_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        if (Buffer.empty())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {}});
            return;
        }
#ifdef _WIN32
        static thread_local std::uint32_t SyncWriteDepth = 0U;
        if (Socket_->non_blocking() && IsRelayWorker(Executor()) && SyncWriteDepth < 8U)
        {
            boost::system::error_code Error;
            const auto Bytes = Socket_->write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
            if (Bytes != 0U || !RelayNeedsAsyncIo(Error))
            {
                struct DepthGuard final
                {
                    std::uint32_t& Depth;
                    ~DepthGuard() noexcept
                    {
                        --Depth;
                    }
                };
                ++SyncWriteDepth;
                DepthGuard Guard{SyncWriteDepth};
                std::move(Handler)(IoResult{Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
                return;
            }
        }
#endif
        Socket_->async_write_some(Net::buffer(Buffer.data(), Buffer.size()),
            Detail::NativeCompletion(std::move(Handler)));
    }

    auto Reliable::StartWriteShutdown(Completion Handler)
        -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        boost::system::error_code Error;
        if (!Socket_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Socket_->shutdown(SocketType::shutdown_send, Error);
        Prism::IoTransport::PostResult(Executor(), std::move(Handler),
            {0, Fault::FromNative(static_cast<std::error_code>(Error))});
    }

    auto Reliable::OnClose()
        -> ControlResult
    {
        if (auto Lease = RelayLease_.lock())
            Lease->Revoke();
        const auto Previous = DirectState_.fetch_or(DirectClosingFlag, std::memory_order_acq_rel);
        if ((Previous & DirectOperationMask) == 0)
            return FinishClose();
        if (!Socket_ || !Socket_->is_open())
        {
            const auto Failure = Fault::Failure{Fault::Code::Blocked};
            DirectWakeFailure_.Record(Failure);
            return std::unexpected(Failure);
        }
        boost::system::error_code Error;
        Socket_->cancel(Error);
        if (Error)
        {
            const auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
            DirectWakeFailure_.Record(Failure);
            return std::unexpected(Failure);
        }
        return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
    }

    auto Reliable::OnCancel()
        -> ControlResult
    {
        if (RelayLifetime_)
        {
            RelayLifetime_->Cancel();
            const auto Failure = RelayLifetime_->CancellationFailure();
            if (Failure.Failed())
                return std::unexpected(Failure);
            return {};
        }
        boost::system::error_code Error;
        if (Socket_ && Socket_->is_open())
        {
#ifdef _WIN32
            if (!::CancelIoEx(reinterpret_cast<HANDLE>(static_cast<SOCKET>(Socket_->native_handle())), nullptr))
            {
                const auto Last = ::GetLastError();
                if (Last != ERROR_NOT_FOUND)
                    Error = boost::system::error_code(static_cast<int>(Last), boost::system::system_category());
            }
#else
            Socket_->cancel(Error);
#endif
        }
        const auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
        if ((RelayReserved_ || RelayBorrowed_ || DirectWriteBorrowed_) && RelayFailure_.Succeeded())
        {
            if (Failure.Failed())
            {
                RelayFailure_ = Failure;
            }
            else
            {
                RelayFailure_ = Fault::Failure{Fault::Code::Canceled};
            }
        }
        if (Failure.Failed())
            return std::unexpected(Failure);
        return {};
    }

    auto MakeReliable(Net::ip::tcp::socket Socket)
        -> SharedIoTransport
    {
        return std::make_shared<Reliable>(std::move(Socket));
    }
} // namespace Prism::Transport
