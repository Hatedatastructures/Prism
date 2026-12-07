/** @file CancelSock.hpp @brief 真实 socket 取消测试共享夹具。 */
#pragma once
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>

#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /** @brief 限制每次真实读写，并在指定前缀完成后暂存原始回执。 */
    class GatedSocket final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建可暂存真实读写回执的 socket 装饰器。
         * @param Inner 由夹具持有的非空真实传输。
         */
        explicit GatedSocket(std::shared_ptr<Prism::Transport::Reliable> Inner)
            : IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Ready_(Executor(), 1),
              ReadStarted_(Executor(), 1)
        {
        }

        /**
         * @brief 等待门控回执就绪通知。
         * @return 等待通知交付；通道关闭时通过协程报告错误。
         */
        auto WaitReady()
            -> Net::awaitable<void>
        {
            co_await Ready_.async_receive(Net::use_awaitable);
        }

        /**
         * @brief 等待真实下层读已经进入 socket 执行域。
         * @return 等待读取启动通知；通道关闭时通过协程报告错误。
         */
        auto WaitReadStarted()
            -> Net::awaitable<void>
        {
            co_await ReadStarted_.async_receive(Net::use_awaitable);
        }

        /** @brief 标记测试已发出取消，用于统计之后的新操作。 */
        auto MarkCanceled() noexcept
            -> void
        {
            Canceled_ = true;
        }

        /**
         * @brief 配置常规门控的累计字节目标。
         * @param Count 成功回执达到该字节数时暂存回执。
         */
        auto SetGateBytes(const std::size_t Count) noexcept
            -> void
        {
            GateBytes_ = Count;
        }

        /** @brief 配置常规门控前使用完整读取。 */
        auto SetExactReadBeforeGate() noexcept
            -> void
        {
            ExactReadBeforeGate_ = true;
        }

        /**
         * @brief 首次 I/O 前启用单线程探针；活动期状态和回执必须位于指定的同一 strand。
         * @param Domain 与外层和下层执行器一致的探针串行域。
         * @return 成功启用时为 true；已启用或执行器不匹配时为 false。
         * @note 只允许一个线程驱动 io_context；冷构造及 run 退出后的只读访问可在 strand 外。
         *       本夹具不支持跨 executor 并发；域检查失败不能保证异步操作已安全退栈。
         */
        [[nodiscard]] auto EnableWriteProbe(const Net::strand<Net::any_io_executor>& Domain)
            -> bool
        {
            if (WriteProbeMode_ || Executor() != Net::any_io_executor(Domain) ||
                Inner_->Executor() != Net::any_io_executor(Domain))
                return false;
            WriteProbeDomain_.emplace(Domain);
            WriteProbeMode_ = true;
            return true;
        }

        /**
         * @brief 原执行域上开始独立写计数。
         * @param GateBytes 非零时暂存达到该累计字节数的成功写回执；零时不门控。
         * @return 探针成功启动时为 true；未启用、域不符、已启动或关闭、已有回执时为 false。
         */
        [[nodiscard]] auto BeginWriteProbe(const std::size_t GateBytes) noexcept
            -> bool
        {
            if (!WriteProbeMode_ || !InWriteProbeDomain() || WriteProbeActive_ || WriteProbeClosed_ || Held_)
                return false;
            WriteProbeActive_ = true;
            WriteProbeGateBytes_ = GateBytes;
            WriteProbeStarts_ = 0;
            WriteProbeFirstRequestBytes_ = 0;
            WriteProbeCompletions_ = 0;
            WriteProbeBytes_ = 0;
            WriteProbeHeld_ = false;
            WriteProbeGateReached_ = false;
            WriteProbeNotifyFailed_ = false;
            return true;
        }

        /**
         * @brief 查询活动探针发起的写入次数。
         * @return 探针启动后的写入次数。
         */
        [[nodiscard]] auto ProbeWriteStarts() const noexcept
            -> std::size_t
        {
            return WriteProbeStarts_;
        }

        /**
         * @brief 查询探针首次写入请求的大小。
         * @return 首次请求的字节数；尚未写入时为零。
         */
        [[nodiscard]] auto ProbeFirstRequestBytes() const noexcept
            -> std::size_t
        {
            return WriteProbeFirstRequestBytes_;
        }

        /**
         * @brief 查询活动探针收到的写入回执次数。
         * @return 探针启动后的写回执次数。
         */
        [[nodiscard]] auto ProbeWriteCompletions() const noexcept
            -> std::size_t
        {
            return WriteProbeCompletions_;
        }

        /**
         * @brief 查询活动探针收到的累计写入进度。
         * @return 写回执报告的累计字节数。
         */
        [[nodiscard]] auto ProbeWriteBytes() const noexcept
            -> std::size_t
        {
            return WriteProbeBytes_;
        }

        /**
         * @brief 查询写探针是否暂存了回执。
         * @return 存在暂存回执时为 true，否则为 false。
         */
        [[nodiscard]] auto ProbeHasHeld() const noexcept
            -> bool
        {
            return WriteProbeHeld_ && Held_.has_value();
        }

        /**
         * @brief 查询写探针的就绪通知是否失败。
         * @return 通知排队或发送失败时为 true，否则为 false。
         */
        [[nodiscard]] auto ProbeNotifyFailed() const noexcept
            -> bool
        {
            return WriteProbeNotifyFailed_;
        }

        /**
         * @brief 借用写探针暂存的回执。
         * @return 存在暂存回执时返回内部结果指针，否则返回空指针。
         * @note 结果可能随门控操作更新；夹具销毁后指针失效，访问需遵守探针的 strand 约束。
         */
        [[nodiscard]] auto ProbeHeldResult() const noexcept
            -> const Prism::IoResult*
        {
            if (ProbeHasHeld())
            {
                return &Result_;
            }
            return nullptr;
        }

        /**
         * @brief 原域放行原回执，保留处理器的关联执行器、分配器与取消槽。
         * @return 已排队交付时为 true；执行域不符或没有回执时为 false。
         */
        [[nodiscard]] auto ReleaseProbeHeld()
            -> bool
        {
            if (!InWriteProbeDomain() || !ProbeHasHeld())
                return false;
            auto Handler = std::move(*Held_);
            Held_.reset();
            WriteProbeHeld_ = false;
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Result_);
            return true;
        }

        /** @brief 停止新门控、放行已暂存回执并唤醒等待者；仅用于 opt-in 探针。 */
        auto AbortWriteProbe()
            -> void
        {
            if (!WriteProbeMode_)
                return;
            RequireWriteProbeDomain();
            WriteProbeActive_ = false;
            WriteProbeClosed_ = true;
            std::exception_ptr Failure;
            try
            {
                Ready_.close();
            }
            catch (...)
            {
                Failure = std::current_exception();
            }
            try
            {
                if (ProbeHasHeld())
                    (void)ReleaseProbeHeld();
            }
            catch (...)
            {
                if (!Failure)
                    Failure = std::current_exception();
            }
            if (Failure)
                std::rethrow_exception(Failure);
        }

        /**
         * @brief 查询标记取消之后启动的读写次数。
         * @return 标记后的读写启动总次数。
         */
        [[nodiscard]] auto StartsAfterCancel() const noexcept
            -> std::size_t
        {
            return StartsAfterCancel_;
        }

        /** @brief 同步调用暂存回执的处理器；没有回执时记录测试失败。 */
        auto ReleaseHeld()
            -> void
        {
            EXPECT_TRUE(Held_.has_value());
            if (!Held_)
                return;
            auto Handler = std::move(*Held_);
            Held_.reset();
            Handler(Result_);
        }

        /**
         * @brief 替换暂存结果的失败原因；没有回执时记录测试失败。
         * @param Failure 要写入暂存结果的失败原因。
         */
        auto SetHeldFailure(Prism::Fault::Failure Failure)
            -> void
        {
            EXPECT_TRUE(Held_.has_value());
            Result_.Failure = std::move(Failure);
        }

    private:
        /**
         * @brief 查询当前是否运行在探针串行域。
         * @return 已设置串行域且当前线程正在执行该域时为 true，否则为 false。
         */
        [[nodiscard]] auto InWriteProbeDomain() const noexcept
            -> bool
        {
            return WriteProbeDomain_ && WriteProbeDomain_->running_in_this_thread();
        }

        /** @brief 校验探针串行域；域不符时抛出逻辑错误。 */
        auto RequireWriteProbeDomain() const
            -> void
        {
            if (!InWriteProbeDomain())
                throw std::logic_error("write probe requires its original strand");
        }

        /** @brief 持有门控 socket 并转交 I/O 完成结果。 */
        class SocketCompletion final
            : public Prism::Transport::Detail::AssociatedCompletion<Prism::IoTransport::Completion>
        {
        public:
            /**
             * @brief 保存夹具所有权和原始完成处理器。
             * @param Owner 处理回执期间保持存活的门控载体。
             * @param Handler 接收原始 I/O 结果的处理器。
             */
            SocketCompletion(std::shared_ptr<GatedSocket> Owner, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Owner_(std::move(Owner))
            {
            }

            /**
             * @brief 将底层结果转交门控载体。
             * @param Result 底层 I/O 的字节数和失败原因。
             */
            auto operator()(Prism::IoResult Result)
                -> void
            {
                Owner_->Complete(std::move(Handler_), std::move(Result));
            }

        private:
            /** @brief 回执交付期间持有的门控载体。 */
            std::shared_ptr<GatedSocket> Owner_;
        };

        /** @brief 记录读写探针结果并交付完成处理器。 */
        class ProbeCompletion final
            : public Prism::Transport::Detail::AssociatedCompletion<Prism::IoTransport::Completion>
        {
        public:
            /**
             * @brief 保存夹具、原处理器和探测方向。
             * @param Owner 处理回执期间保持存活的门控载体。
             * @param Handler 接收原始 I/O 结果的处理器。
             * @param IsWrite 为 true 时按写探针统计，为 false 时直接交付读取结果。
             */
            ProbeCompletion(std::shared_ptr<GatedSocket> Owner, Completion Handler, const bool IsWrite)
                : AssociatedCompletion(std::move(Handler)), Owner_(std::move(Owner)), IsWrite_(IsWrite)
            {
            }

            /**
             * @brief 将底层结果转交探针处理。
             * @param Result 底层 I/O 的字节数和失败原因。
             */
            auto operator()(Prism::IoResult Result)
                -> void
            {
                Owner_->CompleteProbe(std::move(Handler_), std::move(Result), IsWrite_);
            }

        private:
            /** @brief 回执交付期间持有的门控载体。 */
            std::shared_ptr<GatedSocket> Owner_;
            /** @brief 是否将本次回执作为写入统计。 */
            bool IsWrite_;
        };

        /** @brief 在探针域发送就绪通知，失败时记录标志。 */
        auto NotifyProbeReady()
            -> void
        {
            RequireWriteProbeDomain();
            try
            {
                if (!Ready_.try_send(boost::system::error_code{}))
                    WriteProbeNotifyFailed_ = true;
            }
            catch (...)
            {
                WriteProbeNotifyFailed_ = true;
            }
        }

        /**
         * @brief 在探针域统计结果，必要时暂存写回执。
         * @param Handler 接收原始结果的完成处理器。
         * @param Result 底层 I/O 的字节数和失败原因。
         * @param IsWrite 为 true 时参与写入门控，为 false 时直接交付。
         */
        auto CompleteProbe(Completion Handler, Prism::IoResult Result, const bool IsWrite)
            -> void
        {
            RequireWriteProbeDomain();
            if (!IsWrite || !WriteProbeActive_)
            {
                Handler(std::move(Result));
                return;
            }
            ++WriteProbeCompletions_;
            WriteProbeBytes_ += Result.Bytes;
            const bool ShouldHold = WriteProbeGateBytes_ != 0 && !WriteProbeGateReached_ &&
                WriteProbeBytes_ >= WriteProbeGateBytes_ && Result.Bytes != 0 && Result.Failure.Succeeded();
            if (!ShouldHold)
            {
                Handler(std::move(Result));
                return;
            }
            Result_ = Result;
            Held_.emplace(std::move(Handler));
            WriteProbeHeld_ = true;
            WriteProbeGateReached_ = true;
            const auto Self = std::static_pointer_cast<GatedSocket>(shared_from_this());
            try
            {
                Net::post(Executor(), [Self] { Self->NotifyProbeReady(); });
            }
            catch (...)
            {
                WriteProbeNotifyFailed_ = true;
            }
        }

        /**
         * @brief 累计底层结果并在达到门限时暂存首次成功回执。
         * @param Handler 接收原始结果的完成处理器。
         * @param Result 底层 I/O 的字节数和失败原因。
         */
        auto Complete(Completion Handler, Prism::IoResult Result)
            -> void
        {
            CompletedBytes_ += Result.Bytes;
            if (!HeldOnce_ && CompletedBytes_ == GateBytes_ && Result.Failure.Succeeded())
            {
                HeldOnce_ = true;
                Result_ = Result;
                Held_.emplace(std::move(Handler));
                const auto Self = std::static_pointer_cast<GatedSocket>(shared_from_this());
                Net::post(Executor(), [Self] { (void)Self->Ready_.try_send(boost::system::error_code{}); });
                return;
            }
            Handler(std::move(Result));
        }

        /**
         * @brief 判断常规门控前是否还有字节需要处理。
         * @return 门控尚未触发且累计字节数低于目标时为 true，否则为 false。
         */
        [[nodiscard]] auto HasGateRemaining() const noexcept
            -> bool
        {
            return !HeldOnce_ && CompletedBytes_ < GateBytes_;
        }

        /**
         * @brief 在门控前限制本次操作，避免短读写跨过目标字节。
         * @param Size 调用方提供的缓冲字节数。
         * @return 不超过缓冲大小、两字节及门控前剩余字节数的长度。
         */
        [[nodiscard]] auto StepSize(const std::size_t Size) const noexcept
            -> std::size_t
        {
            std::size_t Remaining = 2U;
            if (HasGateRemaining())
            {
                Remaining = GateBytes_ - CompletedBytes_;
            }
            return (std::min)({Size, std::size_t{2}, Remaining});
        }

        /**
         * @brief 按当前门控模式向真实载体提交读取。
         * @param Buffer 借用的接收缓冲，须保持有效至 Handler 返回。
         * @param Handler 接收底层字节数及失败原因的处理器。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (WriteProbeMode_)
                RequireWriteProbeDomain();
            if (Canceled_)
                ++StartsAfterCancel_;
            const auto Self = std::static_pointer_cast<GatedSocket>(shared_from_this());
            if (WriteProbeMode_)
            {
                Inner_->ReadSome(Buffer, ProbeCompletion(Self, std::move(Handler), false));
                return;
            }
            auto Limited = Buffer.first(StepSize(Buffer.size()));
            if (ExactReadBeforeGate_ && !HeldOnce_)
                Inner_->ReadExact(Limited, SocketCompletion(Self, std::move(Handler)));
            else
                Inner_->ReadSome(Limited, SocketCompletion(Self, std::move(Handler)));
            Net::post(Executor(), [Self] { (void)Self->ReadStarted_.try_send(boost::system::error_code{}); });
        }

        /**
         * @brief 按当前门控模式向真实载体提交写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至 Handler 返回。
         * @param Handler 接收底层字节数及失败原因的处理器。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (WriteProbeMode_)
                RequireWriteProbeDomain();
            if (Canceled_)
                ++StartsAfterCancel_;
            const auto Self = std::static_pointer_cast<GatedSocket>(shared_from_this());
            if (WriteProbeMode_)
            {
                auto Forward = Buffer;
                if (WriteProbeActive_)
                {
                    ++WriteProbeStarts_;
                    if (WriteProbeStarts_ == 1)
                        WriteProbeFirstRequestBytes_ = Buffer.size();
                    if (!WriteProbeGateReached_ && WriteProbeGateBytes_ != 0 &&
                        WriteProbeBytes_ < WriteProbeGateBytes_)
                        Forward =
                            Buffer.first((std::min)(Buffer.size(), WriteProbeGateBytes_ - WriteProbeBytes_));
                }
                Inner_->WriteSome(Forward, ProbeCompletion(Self, std::move(Handler), true));
                return;
            }
            Inner_->WriteSome(Buffer.first(StepSize(Buffer.size())),
                SocketCompletion(Self, std::move(Handler)));
        }

        /**
         * @brief 将写半关闭请求交给真实载体。
         * @param Handler 接收底层半关闭结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 将关闭请求交给真实载体。
         * @return 返回底层关闭请求的受理结果或失败原因。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        /**
         * @brief 将取消请求交给真实载体。
         * @return 返回底层取消请求的受理结果或失败原因。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

        /** @brief 持有并执行真实读写的下层载体。 */
        std::shared_ptr<Prism::Transport::Reliable> Inner_;
        /** @brief 通知门控回执就绪的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Ready_;
        /** @brief 通知常规模式下读取已启动的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> ReadStarted_;
        /** @brief 门控期间暂存的完成处理器。 */
        std::optional<Completion> Held_;
        /** @brief 写探针状态所属的串行执行域。 */
        std::optional<Net::strand<Net::any_io_executor>> WriteProbeDomain_;
        /** @brief 与暂存处理器配对的底层结果。 */
        Prism::IoResult Result_{};
        /** @brief 常规门控目标，单位为累计字节。 */
        std::size_t GateBytes_{6U};
        /** @brief 常规模式下已完成的累计字节数。 */
        std::size_t CompletedBytes_{0};
        /** @brief 标记取消之后启动的读写次数。 */
        std::size_t StartsAfterCancel_{0};
        /** @brief 常规门控是否已暂存过首次回执。 */
        bool HeldOnce_{false};
        /** @brief 测试是否已标记取消。 */
        bool Canceled_{false};
        /** @brief 常规门控前是否使用完整读取。 */
        bool ExactReadBeforeGate_{false};
        /** @brief 是否已启用单线程写探针。 */
        bool WriteProbeMode_{false};
        /** @brief 写探针是否正在统计。 */
        bool WriteProbeActive_{false};
        /** @brief 写探针是否已停止且不能重新启动。 */
        bool WriteProbeClosed_{false};
        /** @brief 写探针是否标记有暂存回执。 */
        bool WriteProbeHeld_{false};
        /** @brief 写探针是否已经到达门限。 */
        bool WriteProbeGateReached_{false};
        /** @brief 写探针的就绪通知是否失败。 */
        bool WriteProbeNotifyFailed_{false};
        /** @brief 写探针的累计字节门限；零表示不门控。 */
        std::size_t WriteProbeGateBytes_{0};
        /** @brief 活动写探针发起写入的次数。 */
        std::size_t WriteProbeStarts_{0};
        /** @brief 活动写探针首次写入请求的字节数。 */
        std::size_t WriteProbeFirstRequestBytes_{0};
        /** @brief 活动写探针收到写回执的次数。 */
        std::size_t WriteProbeCompletions_{0};
        /** @brief 活动写探针收到的累计写入字节数。 */
        std::size_t WriteProbeBytes_{0};
    };

    /** @brief 保存完整写入取消场景的 socket、通知和结果。 */
    struct ExactWriteScenario final
    {
        /**
         * @brief 创建本地写入取消场景。
         * @param Executor socket 和完成通知使用的执行器。
         */
        explicit ExactWriteScenario(Net::any_io_executor Executor)
            : Acceptor(Executor, {Net::ip::address_v4::loopback(), 0}), Peer(Executor), Completed(Executor, 1)
        {
        }

        /** @brief 绑定回环地址和动态端口的接收器。 */
        Net::ip::tcp::acceptor Acceptor;
        /** @brief 场景使用的对端 socket。 */
        Net::ip::tcp::socket Peer;
        /** @brief 写入完成通知通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Completed;
        /** @brief 注入写入取消的信号。 */
        Net::cancellation_signal Cancellation;
        /** @brief 写入回调保存的结果。 */
        Prism::IoResult Result{};
        /** @brief 异步操作保存的 Asio 错误。 */
        boost::system::error_code AsioError;
        /** @brief 完成回调被调用的次数。 */
        std::size_t Calls{0};
    };

    /**
     * @brief 请求关闭外层载体，并在成功后等待两层载体排空及检查退休状态。
     * @param Outer 借用的外层载体句柄。
     * @param Inner 借用的内层载体句柄。
     * @return 执行关闭和排空检查的异步任务。
     * @note 两个句柄须保持有效直至任务完成；外层关闭失败时提前返回。
     */
    auto CloseExactWrite(const std::shared_ptr<GatedSocket>& Outer,
        const std::shared_ptr<Prism::Transport::Reliable>& Inner)
        -> Net::awaitable<void>
    {
        const auto Closed = Outer->Close();
        EXPECT_TRUE(Closed);
        if (!Closed)
            co_return;
        EXPECT_TRUE(co_await Outer->AwaitCloseDispatch());
        EXPECT_TRUE(co_await Inner->AwaitCloseDispatch());
        EXPECT_TRUE(co_await Outer->Activity()->Drain());
        EXPECT_TRUE(co_await Inner->Activity()->Drain());
        EXPECT_TRUE(Outer->Activity()->IsRetired());
        EXPECT_TRUE(Inner->Activity()->IsRetired());
    }

} // namespace
