/**
 * @file TlsPlane.hpp
 * @brief relay 独占期 TLS 密文 I/O 的同步驱动 owner。
 */
#pragma once

#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/Detail/Tls/Direct.hpp>
#include <Prism/Network/Transport/Detail/Tls/Input.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl/detail/engine.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/bio.h>

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Transport
{
    class TlsStream;
}

namespace Prism::Transport::Detail
{
    class TlsInput;
    class TlsDirect;
    /** @brief 测试中访问 TLS 数据面私有状态的入口。 */
    struct TlsAccess;

    /**
     * @brief 接管已握手 TLS 引擎的稳态数据面。
     * @details 全部操作须在 TLS 引擎执行域串行发起。
     * @note 本对象保活 TLS 流但不接管 socket 关闭权；调用方须在实际 I/O 退出后销毁本对象。
     */
    class TlsPlane final : public ByteStream
    {
    public:
        /** @brief 构造输入：engine 借用、叶载体、接管点残留密文、执行域。 */
        struct Input final
        {
            /** @brief 借用的 TLS 引擎，由 Owner 保活。 */
            boost::asio::ssl::detail::engine& Engine;
            /** @brief 保活引擎的 TLS 流。 */
            std::shared_ptr<TlsStream> Owner;
            /** @brief 数据面操作使用的活动回执。 */
            std::shared_ptr<IoActivity> Activity;
            /** @brief 叶 socket 所属的共享载体，不能为空。 */
            std::shared_ptr<Reliable> Leaf;
            /** @brief 构造时复制的未消费密文。 */
            std::span<const std::byte> PendingInput;
            /** @brief TLS 引擎的串行执行器。 */
            boost::asio::any_io_executor Executor;
            /** @brief 接管完整密文链的可撤销双向租约，须支持 TlsDirect。 */
            std::unique_ptr<ByteStream> Lease;
            /** @brief 借用旧 stream_core 的两个空闲缓冲，须在数据面存活期间有效。 */
            std::array<boost::asio::mutable_buffer, 2> Scratch;
        };

        /**
         * @brief 接管数据面输入并复制剩余密文。
         * @param Value 按值移交的资源和借用缓冲；残留密文须在构造期间有效。
         * @throws std::invalid_argument owner、活动或缓冲配置无效时抛出。
         */
        explicit TlsPlane(Input Value);

        /** @brief 释放数据面状态和租约；socket 最终关闭仍由载体负责。 */
        ~TlsPlane() override;

        /**
         * @brief 禁止复制 TLS 数据面。
         * @param 1 不可复制的数据面。
         */
        TlsPlane(const TlsPlane&) = delete;

        /**
         * @brief 禁止复制赋值 TLS 数据面。
         * @param 1 不可复制的数据面。
         * @return 此操作不可调用。
         */
        auto operator=(const TlsPlane&) -> TlsPlane& = delete;

        /**
         * @brief 读取一批 TLS 明文。
         * @param Buffer 借用的可写缓冲，保持有效至操作完成。
         * @return 等待读取结束，返回明文字节数及失败原因。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> boost::asio::awaitable<Prism::IoResult> override;

        /**
         * @brief 接收并加密一批 TLS 明文。
         * @param Buffer 借用的只读缓冲，保持有效且不变至操作完成。
         * @return 等待写入尝试结束，返回引擎接收的明文字节数及失败原因。
         * @note 失败时已接收的明文不保证全部交付 socket。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> boost::asio::awaitable<Prism::IoResult> override;

        /**
         * @brief 发送本端 close_notify 并保留读取方向。
         * @return 等待写半关闭结束；成功无值，失败时返回原因。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> boost::asio::awaitable<ControlResult> override;

        /**
         * @brief 获取数据面执行器。
         * @return 构造时提供的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override;

        /**
         * @brief 尝试同步非阻塞读取已缓冲或立即可读的 TLS 明文，免去协程帧与租约堆分配。
         * @param[out] Buffer 借用的可写缓冲。
         * @return 同步取得明文、EOF 或错误时返回结果；需异步等待时返回 std::nullopt。
         */
        [[nodiscard]] auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override;

        /** @brief 查询自定义 BIO 控制请求（供 BoringSSL C 回调转发）。 */
        [[nodiscard]] auto HandleBioCtrl(int Cmd) const noexcept
            -> long;

    private:
        /** @brief 允许测试入口检查数据面私有状态。 */
        friend struct TlsAccess;
        /** @brief 单条 TLS 明文记录的字节上限。 */
        static constexpr std::size_t RecordLimit{16U * 1024U};
        /** @brief 聚合密文缓冲的最大目标容量，单位为字节。 */
        static constexpr std::size_t AggregateSize{132U * 1024U};
        /** @brief 聚合密文缓冲的最小目标容量，单位为字节。 */
        static constexpr std::size_t SmallAggregateSize{1024U};
        /** @brief 为每条记录预留的额外密文字节数。 */
        static constexpr std::size_t RecordOverheadAllowance{256U};
        /** @brief 密文读取暂存区的总容量，单位为字节。 */
        static constexpr std::size_t ReadCapacity{8U * 16640U};

        /**
         * @brief 生成并冲刷本端 TLS 关闭通知。
         * @return 等待写半关闭完成；成功无值，失败时返回原因。
         */
        [[nodiscard]] auto ShutdownCore()
            -> boost::asio::awaitable<ControlResult>;

        /**
         * @brief 同步推进本端关闭通知的生成。
         * @return 生成步骤成功时返回成功；引擎失败或无进展时返回错误。
         * @note 不执行 socket I/O，也不等待对端告警。
         */
        [[nodiscard]] auto GenerateShutdown()
            -> ControlResult;

        /** @brief 栈上持有的零堆分配数据面操作预约（同时守护叶直通计数与本层活动槽）。 */
        class OperationLease final
        {
        public:
            OperationLease(std::shared_ptr<Reliable> Leaf, TlsDirect* DirectView,
                IoActivity::Operation ActivityOp) noexcept
                : Leaf_(std::move(Leaf)), DirectView_(DirectView), ActivityOp_(std::move(ActivityOp)),
                  DirectBegun_(DirectView != nullptr)
            {
            }

            OperationLease(const OperationLease&) = delete;

            auto operator=(const OperationLease&) -> OperationLease& = delete;

            OperationLease(OperationLease&& Other) noexcept
                : Leaf_(std::move(Other.Leaf_)), DirectView_(std::exchange(Other.DirectView_, nullptr)),
                  ActivityOp_(std::move(Other.ActivityOp_)), DirectBegun_(std::exchange(Other.DirectBegun_, false))
            {
            }

            auto operator=(OperationLease&& Other) noexcept -> OperationLease&
            {
                if (this != &Other)
                {
                    ReleaseDirect();
                    ActivityOp_.reset();
                    if (Other.ActivityOp_)
                    {
                        ActivityOp_.emplace(std::move(*Other.ActivityOp_));
                        Other.ActivityOp_.reset();
                    }
                    Leaf_ = std::move(Other.Leaf_);
                    DirectView_ = std::exchange(Other.DirectView_, nullptr);
                    DirectBegun_ = std::exchange(Other.DirectBegun_, false);
                }
                return *this;
            }

            ~OperationLease() noexcept
            {
                ReleaseDirect();
                ActivityOp_.reset();
            }

            /** @brief 释放叶直通计数并标记本层活动操作已返回。 */
            auto Returned() noexcept -> void
            {
                ReleaseDirect();
                if (ActivityOp_)
                    ActivityOp_->Returned();
            }

        private:
            auto ReleaseDirect() noexcept -> void
            {
                if (DirectBegun_ && DirectView_)
                {
                    DirectBegun_ = false;
                    DirectView_->EndDuplexOperation();
                }
            }

            std::shared_ptr<Reliable> Leaf_;
            TlsDirect* DirectView_{nullptr};
            std::optional<IoActivity::Operation> ActivityOp_;
            bool DirectBegun_{false};
        };

        /** @brief 数据面操作预约或预约失败。 */
        using ReservationResult = std::expected<OperationLease, Fault::Failure>;

        /**
         * @brief 同时预约叶载体直通操作和本层活动。
         * @return 成功时返回保活叶预约的活动预约；失败时返回原因。
         */
        [[nodiscard]] auto ReserveOperation()
            -> ReservationResult;

        /**
         * @brief 判断失败的活动预约是否可以等待归还后重试。
         * @param Failure 本次预约的失败原因。
         * @return 失败可重试且存在可回收预约时为 true，否则为 false。
         */
        [[nodiscard]] auto CanRetryReservation(Fault::Failure Failure) const noexcept
            -> bool;

        /**
         * @brief 让已返回预约在原执行域退休后重试一次。
         * @param[in,out] Result 失败的预约结果，须保持有效至等待结束；重试后更新。
         * @return 等待重试步骤结束；结果通过 Result 交付。
         */
        auto RetryReservation(ReservationResult& Result)
            -> boost::asio::awaitable<void>;

        /**
         * @brief 尝试同步非阻塞冲刷全部聚合密文，免去异步冲刷协程分配。
         * @tparam Socket 支持即时写入的 socket 类型。
         * @param SocketValue 借用的叶 socket。
         * @param[out] Result 同步完成时写入已发送字节数和错误。
         * @return 已同步冲刷完毕或遇到终态错误时返回 true；需要异步等待可写时返回 false。
         */
        template <typename Socket>
        [[nodiscard]] auto TryFlushAggregateSync(Socket& SocketValue, Prism::IoResult& Result) noexcept
            -> bool;

        /**
         * @brief 将聚合密文冲刷到叶 socket，必要时等待可写。
         * @tparam Socket 支持即时写入和异步等待的 socket 类型。
         * @param SocketValue 借用的叶 socket，须保持有效至操作完成。
         * @return 等待后交付本次写入的字节数和失败原因。
         */
        template <typename Socket>
        [[nodiscard]] auto FlushAggregateWith(Socket& SocketValue)
            -> boost::asio::awaitable<Prism::IoResult>;

        /**
         * @brief 同步把引擎输出追加到聚合缓冲。
         * @return 引擎暂时无输出时为 true；聚合缓冲已满时为 false。
         * @note 调用前须确保聚合缓冲已申请。
         */
        [[nodiscard]] auto DrainAvailableOutput()
            -> bool;

        /**
         * @brief 将引擎密文输出排入聚合缓冲，必要时先冲刷。
         * @return 等待后交付冲刷到 socket 的字节数和失败原因。
         */
        [[nodiscard]] auto DrainEngineOutput()
            -> boost::asio::awaitable<Prism::IoResult>;

        /**
         * @brief 同步非阻塞读取密文并填充暂存区。
         * @return 返回读取字节数和失败；需要等待可读时返回零字节成功。
         */
        [[nodiscard]] auto FillInput()
            -> Prism::IoResult;

        /**
         * @brief 等待叶 socket 可读后填充密文暂存区。
         * @return 等待后交付读取字节数和失败原因。
         */
        [[nodiscard]] auto WaitAndFillInput()
            -> boost::asio::awaitable<Prism::IoResult>;

        /** @brief 零拷贝自定义 BIO 下的主读取循环。 */
        [[nodiscard]] auto ReadDirectLoop(std::span<std::byte> Buffer,
            boost::asio::cancellation_state Cancellation, bool SkipInitialFill = false)
            -> boost::asio::awaitable<Prism::IoResult>;

        /** @brief 同步非阻塞写入并冲刷明文，仅在底层写满时交回异步续写。 */
        [[nodiscard]] auto TryWriteDirectSync(std::span<const std::byte> Buffer, std::size_t& Accepted,
            Prism::IoResult& Result) noexcept
            -> bool;

        /** @brief 零拷贝自定义 BIO 下的主写入循环。 */
        [[nodiscard]] auto WriteDirectLoop(std::span<const std::byte> Buffer,
            boost::asio::cancellation_state Cancellation)
            -> boost::asio::awaitable<Prism::IoResult>;

        /** @brief 写聚合缓冲空闲时立即释放堆内存。 */
        auto ReleaseAggregateIfIdle() noexcept
            -> void;

        /** @brief 读暂存区已空时立即释放扩展堆内存。 */
        auto ReleaseInputStageIfEmpty() noexcept
            -> void;

        /**
         * @brief 按需申请或在空闲时扩大聚合存储。
         * @param Required 本次希望容纳的字节数。
         * @return 有聚合存储时为 true；没有可用存储时为 false。
         * @note 扩容失败时仍可能返回已有的较小缓冲。
         */
        [[nodiscard]] auto EnsureAggregate(std::size_t Required) noexcept
            -> bool;

        /**
         * @brief 获取当前尚未送入引擎的第一段连续密文。
         * @return 借用的密文窗口；暂存区变化或本对象销毁后不可继续使用。
         */
        [[nodiscard]] auto StagedInput() const noexcept
            -> boost::asio::const_buffer;

        /** @brief 由 TLS 流保活的借用引擎。 */
        boost::asio::ssl::detail::engine& Engine_;
        /** @brief 保活引擎的 TLS 流；TLS 上下文仍由调用方保活。 */
        std::shared_ptr<TlsStream> Owner_;
        /** @brief 追踪本层操作的活动回执。 */
        std::shared_ptr<IoActivity> Activity_;
        /** @brief 提供底层 socket 的 TCP 载体。 */
        std::shared_ptr<Reliable> Leaf_;
        /** @brief TLS 引擎及数据面操作使用的执行器。 */
        boost::asio::any_io_executor Executor_;
        /** @brief 持有密文链双向借用的租约。 */
        std::unique_ptr<ByteStream> Lease_;
        /** @brief 指向租约直通能力的借用视图。 */
        TlsDirect* DirectView_{nullptr};
        /** @brief 保存待冲刷 TLS 密文的聚合缓冲。 */
        std::unique_ptr<std::byte[]> Aggregate_;
        /** @brief 当前聚合缓冲容量，单位为字节。 */
        std::size_t AggregateCapacity_{0};
        /** @brief 聚合缓冲中已写入的密文字节数。 */
        std::size_t AggregateUsed_{0};
        /** @brief 已交付叶 socket 的聚合前缀，跨取消与后续冲刷保留。 */
        std::size_t AggregateSent_{0};
        /** @brief 当前使用输出缓冲的写入或半关闭操作数。 */
        std::size_t OutputUsers_{0};
        /** @brief 借用的两个读取暂存窗口。 */
        std::array<boost::asio::mutable_buffer, 2> Scratch_;
        /** @brief 当前输入批次中已送入引擎的字节偏移。 */
        std::size_t InputOffset_{0};
        /** @brief 当前输入批次的末尾字节偏移。 */
        std::size_t InputEnd_{0};
        /** @brief 两个借用窗口之外可用的输入尾段容量。 */
        std::size_t InputTailCapacity_{0};
        /** @brief 是否仍有接管时复制的密文等待送入引擎。 */
        bool PendingInput_{false};
        /** @brief 上次读取填满 scratch 时，下次读取启用尾段。 */
        bool UseInputTail_{false};
        /** @brief 与两个 core 缓冲拼成原来的四 record 读批量；余量直接保留在原位置。 */
        std::vector<std::byte> InputStage_;
        /** @brief 已保存的底层密文读取终态。 */
        Prism::Fault::Failure ReadTerminal_{};
        /** @brief 本端 close_notify 已完整生成，但聚合密文可能仍未交付 socket。 */
        bool ShutdownGenerated_{false};
        /** @brief 本端 TLS 写半关闭是否已完成。 */
        bool WriteShutdown_{false};
        /** @brief TLS 写路径是否已记录不可继续的失败。 */
        bool Failed_{false};
        /** @brief 冲刷串行化：同一时刻只允许一个协程执行 FlushAggregate 的索引变更与写循环。 */
        bool FlushActive_{false};
        /** @brief 聚合冲刷并发争用时延迟创建的事件唤醒通道，消除 100% CPU 空转。 */
        std::optional<boost::asio::experimental::channel<void(boost::system::error_code)>> FlushWaiters_;
        /** @brief 写与半关闭串行化：禁止并发进入 SSL_write / SSL_shutdown。 */
        bool WriteInFlight_{false};
        /** @brief 写或半关闭争用时延迟创建的唤醒通道。 */
        std::optional<boost::asio::experimental::channel<void(boost::system::error_code)>> WriteWaiters_;
        /** @brief 锁存已发生的 SSL 读终态（EOF 或已弹出的 SSL 错误），避免携带明文返回时丢失。 */
        Prism::Fault::Failure SslReadTerminal_{};
        /** @brief 标记自定义 BIO 写入因聚合缓冲分配失败而中止，避免 WANT_WRITE 死循环。 */
        bool BioAllocFailed_{false};
        /**
         * @brief 等待写与半关闭串行令牌。
         * @param Cancellation 调用协程的取消状态。
         * @return 获取成功返回空值；取消或承载失效返回 Canceled。
         */
        [[nodiscard]] auto AcquireWriteTurn(boost::asio::cancellation_state Cancellation)
            -> boost::asio::awaitable<Prism::Fault::Failure>;
        /** @brief 按需升级大流量连接的叶 socket 内核缓冲至 1 MiB。 */
        auto TuneBulkBuffers() noexcept
            -> void;

        /** @brief 自定义零拷贝 BoringSSL BIO 读回调：直接从暂存区向 SSL 交付密文。 */
        static auto DirectBioRead(BIO* Bio, char* Out, int OutLen) noexcept
            -> int;

        /** @brief 自定义零拷贝 BoringSSL BIO 写回调：直接把加密后的 TLS 记录写入聚合缓冲。 */
        static auto DirectBioWrite(BIO* Bio, const char* In, int InLen) noexcept
            -> int;

        /** @brief 获取进程级复用的自定义 BIO_METHOD。 */
        [[nodiscard]] static auto DirectBioMethod() noexcept
            -> const BIO_METHOD*;

        /** @brief 绑定到 SSL 的零拷贝自定义 BIO（所有权归 SSL*，析构前清除 data 指针）。 */
        BIO* DirectBio_{nullptr};
        /** @brief 本数据面累计转发字节数，用于大流量连接延迟调优内核缓冲。 */
        std::size_t TotalTransferred_{0};
        /** @brief 是否已对叶 socket 调优大流量缓冲。 */
        bool BulkBuffersTuned_{false};
    };

    template <typename Socket>
    auto TlsPlane::TryFlushAggregateSync(Socket& SocketValue, Prism::IoResult& Result) noexcept
        -> bool
    {
        if (FlushActive_)
        {
            return false;
        }
        if (AggregateSent_ >= AggregateUsed_)
        {
            AggregateUsed_ = 0;
            AggregateSent_ = 0;
            Result = {0, {}};
            return true;
        }
        std::size_t Sent = 0;
        while (AggregateSent_ < AggregateUsed_)
        {
            const auto Remaining =
                boost::asio::buffer(Aggregate_.get() + AggregateSent_, AggregateUsed_ - AggregateSent_);
            boost::system::error_code Error;
            const auto Count = SocketValue.write_some(Remaining, Error);
            if (Count > Remaining.size())
            {
                Result = {Sent, {Prism::Fault::Code::InvalidArgument}};
                return true;
            }
            if (Count != 0)
            {
                Sent += Count;
                AggregateSent_ += Count;
            }
            if (!Error && Count != 0)
            {
                continue;
            }
            if (!Error || Error == boost::asio::error::would_block ||
                Error == boost::asio::error::try_again || Error == boost::asio::error::interrupted)
            {
                if (AggregateSent_ == AggregateUsed_)
                {
                    break;
                }
                return false;
            }
            Result = {Sent, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
            return true;
        }
        AggregateUsed_ = 0;
        AggregateSent_ = 0;
        Result = {Sent, {}};
        return true;
    }

    template <typename Socket>
    auto TlsPlane::FlushAggregateWith(Socket& SocketValue)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await boost::asio::this_coro::cancellation_state;
        while (FlushActive_)
        {
            if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            if (!FlushWaiters_)
                FlushWaiters_.emplace(Executor_, 1U);
            boost::system::error_code WaitError;
            co_await FlushWaiters_->async_receive(
                boost::asio::redirect_error(boost::asio::use_awaitable, WaitError));
        }
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        FlushActive_ = true;

        /** @brief 离开冲刷作用域时清除活动标志并唤醒等待者。 */
        struct FlushGuard final
        {
            /** @brief 标记聚合冲刷是否在途的状态。 */
            bool& Active;
            /** @brief 可选的等待通知通道。 */
            std::optional<boost::asio::experimental::channel<void(boost::system::error_code)>>& Waiters;

            /** @brief 退出冲刷作用域时清除在途标志并投递一次唤醒。 */
            ~FlushGuard()
            {
                Active = false;
                if (Waiters)
                {
                    (void)Waiters->try_send(boost::system::error_code{});
                }
            }
        } Guard{FlushActive_, FlushWaiters_};

        std::size_t Sent = 0;
        while (AggregateSent_ < AggregateUsed_)
        {
            if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
                co_return Prism::IoResult{Sent, {Prism::Fault::Code::Canceled}};
            const auto Remaining =
                boost::asio::buffer(Aggregate_.get() + AggregateSent_, AggregateUsed_ - AggregateSent_);
            boost::system::error_code Error;
            const auto Count = SocketValue.write_some(Remaining, Error);
            if (Count > Remaining.size())
                co_return Prism::IoResult{Sent, {Prism::Fault::Code::InvalidArgument}};
            if (Count != 0)
            {
                Sent += Count;
                AggregateSent_ += Count;
            }
            if (!Error && Count != 0)
            {
                continue;
            }
            if (Count != 0 && AggregateSent_ == AggregateUsed_ &&
                (Error == boost::asio::error::would_block || Error == boost::asio::error::try_again ||
                    Error == boost::asio::error::interrupted))
                break;
            if (!Error || Error == boost::asio::error::would_block ||
                Error == boost::asio::error::try_again || Error == boost::asio::error::interrupted)
            {
#ifdef _WIN32
                const auto Pending =
                    boost::asio::buffer(Aggregate_.get() + AggregateSent_, AggregateUsed_ - AggregateSent_);
                boost::system::error_code WriteError;
                const auto AsyncWritten = co_await SocketValue.async_write_some(Pending,
                    boost::asio::redirect_error(boost::asio::use_awaitable, WriteError));
                if (AsyncWritten > Pending.size())
                    co_return Prism::IoResult{Sent, {Prism::Fault::Code::InvalidArgument}};
                if (AsyncWritten != 0)
                {
                    Sent += AsyncWritten;
                    AggregateSent_ += AsyncWritten;
                }
                if (WriteError)
                    co_return Prism::IoResult{Sent,
                        Prism::Fault::FromNative(static_cast<std::error_code>(WriteError))};
                continue;
#else
                boost::system::error_code WaitError;
                co_await SocketValue.async_wait(boost::asio::socket_base::wait_write,
                    boost::asio::redirect_error(boost::asio::use_awaitable, WaitError));
                if (WaitError)
                    co_return Prism::IoResult{Sent,
                        Prism::Fault::FromNative(static_cast<std::error_code>(WaitError))};
                continue;
#endif
            }
            co_return Prism::IoResult{Sent, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
        }
        AggregateUsed_ = 0;
        AggregateSent_ = 0;
        co_return Prism::IoResult{Sent, {}};
    }
} // namespace Prism::Transport::Detail
