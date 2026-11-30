/** @file CancellationSocketFixture.hpp @brief 真实 socket 取消测试共享夹具。 */
#pragma once
#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/Transmission.hpp>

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
    class GatedSocket final : public Prism::Transmission
    {
    public:
        explicit GatedSocket(std::shared_ptr<Prism::Transport::Reliable> Inner)
            : Transmission(Inner->Executor()), Inner_(std::move(Inner)), Ready_(Executor(), 1),
              ReadStarted_(Executor(), 1)
        {
        }

        auto WaitReady() -> Net::awaitable<void>
        {
            co_await Ready_.async_receive(Net::use_awaitable);
        }

        /** @brief 等待真实下层读已经进入 socket 执行域。 */
        auto WaitReadStarted() -> Net::awaitable<void>
        {
            co_await ReadStarted_.async_receive(Net::use_awaitable);
        }

        auto MarkCanceled() noexcept -> void
        {
            Canceled_ = true;
        }

        auto SetGateBytes(const std::size_t Count) noexcept -> void
        {
            GateBytes_ = Count;
        }

        auto SetExactReadBeforeGate() noexcept -> void
        {
            ExactReadBeforeGate_ = true;
        }

        /**
         * @brief 首次 I/O 前启用单线程探针；活动期状态和回执必须位于指定的同一 strand。
         * @note 只允许一个线程驱动 io_context；冷构造及 run 退出后的只读访问可在 strand 外。
         *       本夹具不支持跨 executor 并发；域检查失败不能保证异步操作已安全退栈。
         */
        [[nodiscard]] auto EnableWriteProbe(const Net::strand<Net::any_io_executor>& Domain) -> bool
        {
            if (WriteProbeMode_ || Executor() != Net::any_io_executor(Domain) ||
                Inner_->Executor() != Net::any_io_executor(Domain))
                return false;
            WriteProbeDomain_.emplace(Domain);
            WriteProbeMode_ = true;
            return true;
        }

        /** @brief 原 executor 上握手后开始独立写计数；非零门限暂存达到门限的真实写回执。 */
        [[nodiscard]] auto BeginWriteProbe(const std::size_t GateBytes) noexcept -> bool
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

        [[nodiscard]] auto ProbeWriteStarts() const noexcept -> std::size_t
        {
            return WriteProbeStarts_;
        }
        [[nodiscard]] auto ProbeFirstRequestBytes() const noexcept -> std::size_t
        {
            return WriteProbeFirstRequestBytes_;
        }
        [[nodiscard]] auto ProbeWriteCompletions() const noexcept -> std::size_t
        {
            return WriteProbeCompletions_;
        }
        [[nodiscard]] auto ProbeWriteBytes() const noexcept -> std::size_t
        {
            return WriteProbeBytes_;
        }
        [[nodiscard]] auto ProbeHasHeld() const noexcept -> bool
        {
            return WriteProbeHeld_ && Held_.has_value();
        }
        [[nodiscard]] auto ProbeNotifyFailed() const noexcept -> bool
        {
            return WriteProbeNotifyFailed_;
        }
        [[nodiscard]] auto ProbeHeldResult() const noexcept -> const Prism::IoResult*
        {
            return ProbeHasHeld() ? &Result_ : nullptr;
        }

        /** @brief 原域放行原回执，继续使用原 handler 的 executor、allocator 与取消槽。 */
        [[nodiscard]] auto ReleaseProbeHeld() -> bool
        {
            if (!InWriteProbeDomain() || !ProbeHasHeld())
                return false;
            auto Handler = std::move(*Held_);
            Held_.reset();
            WriteProbeHeld_ = false;
            Prism::Transmission::PostResult(Executor(), std::move(Handler), Result_);
            return true;
        }

        /** @brief 停止新门控、放行已暂存回执并唤醒等待者；仅用于 opt-in 探针。 */
        auto AbortWriteProbe() -> void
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

        [[nodiscard]] auto StartsAfterCancel() const noexcept -> std::size_t
        {
            return StartsAfterCancel_;
        }

        auto ReleaseHeld() -> void
        {
            EXPECT_TRUE(Held_.has_value());
            if (!Held_)
                return;
            auto Handler = std::move(*Held_);
            Held_.reset();
            Handler(Result_);
        }

        auto SetHeldFailure(Prism::Fault::Failure Failure) -> void
        {
            EXPECT_TRUE(Held_.has_value());
            Result_.Failure = std::move(Failure);
        }

    private:
        [[nodiscard]] auto InWriteProbeDomain() const noexcept -> bool
        {
            return WriteProbeDomain_ && WriteProbeDomain_->running_in_this_thread();
        }

        auto RequireWriteProbeDomain() const -> void
        {
            if (!InWriteProbeDomain())
                throw std::logic_error("write probe requires its original strand");
        }

        class SocketCompletion final
            : public Prism::Transport::Detail::AssociatedCompletion<Prism::Transmission::Completion>
        {
        public:
            SocketCompletion(std::shared_ptr<GatedSocket> Owner, Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Owner_(std::move(Owner))
            {
            }

            auto operator()(Prism::IoResult Result) -> void
            {
                Owner_->Complete(std::move(Handler_), std::move(Result));
            }

        private:
            std::shared_ptr<GatedSocket> Owner_;
        };

        class ProbeCompletion final
            : public Prism::Transport::Detail::AssociatedCompletion<Prism::Transmission::Completion>
        {
        public:
            ProbeCompletion(std::shared_ptr<GatedSocket> Owner, Completion Handler, const bool IsWrite)
                : AssociatedCompletion(std::move(Handler)), Owner_(std::move(Owner)), IsWrite_(IsWrite)
            {
            }

            auto operator()(Prism::IoResult Result) -> void
            {
                Owner_->CompleteProbe(std::move(Handler_), std::move(Result), IsWrite_);
            }

        private:
            std::shared_ptr<GatedSocket> Owner_;
            bool IsWrite_;
        };

        auto NotifyProbeReady() -> void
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

        auto CompleteProbe(Completion Handler, Prism::IoResult Result, const bool IsWrite) -> void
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

        auto Complete(Completion Handler, Prism::IoResult Result) -> void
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

        /** @brief 在门控前限制本次操作，避免短读写跨过目标字节。 */
        [[nodiscard]] auto StepSize(const std::size_t Size) const noexcept -> std::size_t
        {
            const auto Remaining =
                !HeldOnce_ && CompletedBytes_ < GateBytes_ ? GateBytes_ - CompletedBytes_ : 2U;
            return (std::min)({Size, std::size_t{2}, Remaining});
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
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

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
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

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

        std::shared_ptr<Prism::Transport::Reliable> Inner_;
        Net::experimental::channel<void(boost::system::error_code)> Ready_;
        Net::experimental::channel<void(boost::system::error_code)> ReadStarted_;
        std::optional<Completion> Held_;
        std::optional<Net::strand<Net::any_io_executor>> WriteProbeDomain_;
        Prism::IoResult Result_{};
        std::size_t GateBytes_{6U};
        std::size_t CompletedBytes_{0};
        std::size_t StartsAfterCancel_{0};
        bool HeldOnce_{false};
        bool Canceled_{false};
        bool ExactReadBeforeGate_{false};
        bool WriteProbeMode_{false};
        bool WriteProbeActive_{false};
        bool WriteProbeClosed_{false};
        bool WriteProbeHeld_{false};
        bool WriteProbeGateReached_{false};
        bool WriteProbeNotifyFailed_{false};
        std::size_t WriteProbeGateBytes_{0};
        std::size_t WriteProbeStarts_{0};
        std::size_t WriteProbeFirstRequestBytes_{0};
        std::size_t WriteProbeCompletions_{0};
        std::size_t WriteProbeBytes_{0};
    };

    struct ExactWriteScenario final
    {
        explicit ExactWriteScenario(Net::any_io_executor Executor)
            : Acceptor(Executor, {Net::ip::address_v4::loopback(), 0}), Peer(Executor), Completed(Executor, 1)
        {
        }

        Net::ip::tcp::acceptor Acceptor;
        Net::ip::tcp::socket Peer;
        Net::experimental::channel<void(boost::system::error_code)> Completed;
        Net::cancellation_signal Cancellation;
        Prism::IoResult Result{};
        boost::system::error_code AsioError;
        std::size_t Calls{0};
    };

    /** @brief 关闭并等待两层载体真实退休。 */
    auto CloseExactWrite(const std::shared_ptr<GatedSocket>& Outer,
        const std::shared_ptr<Prism::Transport::Reliable>& Inner) -> Net::awaitable<void>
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
