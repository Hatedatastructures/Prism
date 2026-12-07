/** @file CloseCase.hpp @brief 关闭回执和重试测试夹具。 */
#pragma once
#include <Prism/Contracts/Io/CloseAck.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/Activity/Owner.hpp>
#include <Prism/Network/Transport/Detail/IoControl.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ProtocolAction.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <future>
#include <latch>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "CloseProbe.hpp"

namespace
{
    /** @brief 关闭派发操作的成功或失败结果。 */
    using Result = std::expected<void, Prism::Fault::Failure>;

    /** @brief 协调被门控的关闭重试并记录调用。 */
    struct GatedRetryState final
    {
        /** @brief 已进入的关闭处理调用次数。 */
        std::atomic<std::size_t> Calls{0};
        /** @brief 探针载体是否仍标记为打开。 */
        std::atomic<bool> Open{true};
        /** @brief 第二次关闭处理进入后的通知。 */
        std::promise<void> RetryEntered;
        /** @brief 允许第二次关闭处理继续的通知端。 */
        std::promise<void> ReleaseRetry;
        /** @brief 第二次关闭处理等待的共享信号。 */
        std::shared_future<void> ReleaseWait;
        /** @brief 第三次关闭处理到达后的通知。 */
        std::promise<void> FinalReached;
    };

    /** @brief 第一次 WouldBlock；第二次阻塞；第三次成功，用于双重退休请求。 */
    class GatedRetryProbe final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建按调用次数门控关闭的载体。
         * @param Executor 载体和完成回调使用的执行器。
         * @param State 非空的共享门控和计数状态。
         */
        GatedRetryProbe(Net::any_io_executor Executor, std::shared_ptr<GatedRetryState> State)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), State_(std::move(State))
        {
        }

        /**
         * @brief 获取载体使用的执行器。
         * @return 构造时提供的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 获取关闭派发回执。
         * @return 载体的共享关闭回执。
         */
        [[nodiscard]] auto Receipt() const
            -> std::shared_ptr<Prism::Contract::TransportCloseAck>
        {
            return CloseReceipt();
        }

        /**
         * @brief 排队交付读取 EOF。
         * @param 1 未使用的接收缓冲。
         * @param Handler 接收零字节和 EOF 的回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0, {Prism::Fault::Code::Eof}});
        }

        /**
         * @brief 排队交付零字节写入成功。
         * @param 1 未使用的写入缓冲。
         * @param Handler 接收零字节和成功结果的回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {0, {}});
        }

        /**
         * @brief 排队交付写半关闭成功。
         * @param Handler 接收零字节和成功结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
        }

        /**
         * @brief 读取探针的打开标志。
         * @return 标记为打开时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return State_->Open.load(std::memory_order_acquire);
        }

    protected:
        /**
         * @brief 前两次返回 WouldBlock，第二次等待放行，后续标记关闭。
         * @return 前两次返回 WouldBlock；第三次及以后返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            const auto Call = State_->Calls.fetch_add(1, std::memory_order_acq_rel) + 1U;
            if (Call == 1U)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            if (Call == 2U)
            {
                State_->RetryEntered.set_value();
                State_->ReleaseWait.wait();
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            State_->Open.store(false, std::memory_order_release);
            if (Call == 3U)
                State_->FinalReached.set_value();
            return {};
        }

        /**
         * @brief 接收取消请求。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 保存构造时提供的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 共享的关闭计数和重试门控状态。 */
        std::shared_ptr<GatedRetryState> State_;
    };

    /** @brief 协调退休重试遍历并记录调用状态。 */
    struct RetryTraversalState final
    {
        /** @brief 已进入的退休请求次数。 */
        std::atomic<std::size_t> Calls{0};
        /** @brief 资源是否已标记退休。 */
        std::atomic<bool> Retired{false};
        /** @brief 首次退休请求是否抛出异常。 */
        bool ThrowFirst{false};
        /** @brief 首次退休请求进入后的通知。 */
        std::promise<void> Entered;
        /** @brief 允许首次退休请求继续的通知端。 */
        std::promise<void> Release;
        /** @brief 首次退休请求等待的共享信号。 */
        std::shared_future<void> ReleaseWait;
    };

    /** @brief 第一次退休请求阻塞，随后验证并发 Retry 会在同一遍历中重新合并。 */
    class RetryTraversalResource final : public Prism::Executor::ClosingResource
    {
    public:
        /**
         * @brief 创建可门控或注入异常的退休资源。
         * @param State 非空的共享重试状态。
         */
        explicit RetryTraversalResource(std::shared_ptr<RetryTraversalState> State) : State_(std::move(State))
        {
        }

        /** @brief 首次请求按配置抛错或等待放行，后续请求标记退休。 */
        auto RequestRetirement()
            -> void override
        {
            if (State_->Calls.fetch_add(1, std::memory_order_acq_rel) == 0U)
            {
                if (State_->ThrowFirst)
                    throw std::runtime_error("retirement request failed");
                State_->Entered.set_value();
                State_->ReleaseWait.wait();
                return;
            }
            State_->Retired.store(true, std::memory_order_release);
        }

        /**
         * @brief 查询资源是否已标记退休。
         * @return 已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return State_->Retired.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询探针是否无法派发退休请求。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return false;
        }

    private:
        /** @brief 共享的退休状态和首轮门控。 */
        std::shared_ptr<RetryTraversalState> State_;
    };

    /** @brief 统计关闭进度观察者收到的通知。 */
    class CountingProgressObserver final : public Prism::Executor::ClosingProgressObserver
    {
    public:
        /**
         * @brief 记录一次关闭进度通知。
         * @param 1 未使用的进度值。
         */
        auto OnProgress(std::uint64_t) noexcept
            -> void override
        {
            Calls.fetch_add(1U, std::memory_order_relaxed);
        }

        /** @brief 已收到的进度通知次数。 */
        std::atomic<std::size_t> Calls{0};
    };

    /** @brief 在遍历中发起一次完整重试，验证请求由当前遍历者接力。 */
    class ReentrantRetryResource final : public Prism::Executor::ClosingResource
    {
    public:
        /**
         * @brief 创建可在遍历期间重入重试的资源。
         * @param Storage 借用的关闭存储，须保持有效至资源不再使用。
         * @param Deferred 为 true 时声明不支持依赖重试。
         * @param DuringCollect 为 true 时在查询退休状态时触发重试。
         */
        ReentrantRetryResource(Prism::Executor::CloseStore& Storage, bool Deferred, bool DuringCollect)
            : Storage_(Storage), Deferred_(Deferred), DuringCollect_(DuringCollect)
        {
        }

        /** @brief 记录退休请求，满足配置时重入一次重试并标记退休。 */
        auto RequestRetirement()
            -> void override
        {
            ++Calls;
            if (!DuringCollect_ && !Deferred_ && !Triggered_)
            {
                Triggered_ = true;
                Storage_.Retry();
            }
            Retired_ = true;
        }

        /**
         * @brief 查询退休状态，按配置在首次查询时重入重试。
         * @return 已标记退休时为 true，否则为 false；重入异常会记录失败标志。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            if (DuringCollect_ && !Triggered_)
            {
                Triggered_ = true;
                try
                {
                    Storage_.Retry();
                }
                catch (...)
                {
                    Failed_ = true;
                }
            }
            return Retired_;
        }

        /**
         * @brief 查询探针是否无法派发退休请求。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 查询探针是否支持依赖重试。
         * @return 未配置为延迟时为 true，否则为 false。
         */
        [[nodiscard]] auto SupportsDependentRetry() const noexcept
            -> bool override
        {
            return !Deferred_;
        }

        /** @brief 已接收的退休请求次数。 */
        std::size_t Calls{0};
        /** @brief 查询期间重入重试是否抛出异常。 */
        mutable bool Failed_{false};

    private:
        /** @brief 借用的关闭资源存储。 */
        Prism::Executor::CloseStore& Storage_;
        /** @brief 是否声明不支持依赖重试。 */
        bool Deferred_{false};
        /** @brief 是否在查询退休状态时触发重试。 */
        bool DuringCollect_{false};
        /** @brief 是否已经触发过重入重试。 */
        mutable bool Triggered_{false};
        /** @brief 是否已标记退休。 */
        bool Retired_{false};
    };

    /** @brief 协调退休遍历中的进入和释放时机。 */
    struct PendingTraversalGate final
    {
        /** @brief 查询进入门控后的通知。 */
        std::promise<void> Entered;
        /** @brief 放行查询继续执行的共享信号。 */
        std::shared_future<void> Release;
    };

    /** @brief 在检查节点期间允许另一线程真实收集该节点。 */
    class PendingTraversalRetired final : public Prism::Executor::ClosingResource
    {
    public:
        /**
         * @brief 创建带门控检查的已退休资源。
         * @param Gate 非空的共享进入和放行信号。
         */
        explicit PendingTraversalRetired(std::shared_ptr<PendingTraversalGate> Gate) : Gate_(std::move(Gate))
        {
        }

        /** @brief 接收退休请求，不改变已退休状态。 */
        auto RequestRetirement()
            -> void override
        {
        }

        /**
         * @brief 查询资源的退休状态。
         * @return 始终返回 true。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return true;
        }

        /**
         * @brief 查询探针是否无法派发退休请求。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 通知查询已进入并等待外部放行。
         * @return 放行后始终返回 false。
         */
        [[nodiscard]] auto IsRetirementSupport() const noexcept
            -> bool override
        {
            Gate_->Entered.set_value();
            Gate_->Release.wait();
            return false;
        }

    private:
        /** @brief 保活查询进入和放行门控。 */
        std::shared_ptr<PendingTraversalGate> Gate_;
    };

    /** @brief 保存关闭回执等待结果、异常和完成次数。 */
    struct CloseReceiptWait final
    {
        /** @brief 完成回调保存的关闭派发结果。 */
        std::optional<Result> Value;
        /** @brief 完成回调保存的异常。 */
        std::exception_ptr Exception;
        /** @brief 等待完成回调被调用的次数。 */
        std::size_t Completions{0};
    };

    /**
     * @brief 启动关闭派发回执的等待，并在回调中记录结果。
     * @param Io 驱动等待回调的执行上下文。
     * @param Receipt 待观察的关闭回执。
     * @param Wait 借用的结果槽，须保持有效直至完成回调返回。
     * @note 调用方须保持回执有效，直至等待操作结束。
     */
    auto StartCloseReceiptWaiter(Net::io_context& Io,
        std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt, CloseReceiptWait& Wait)
        -> void
    {
        Net::co_spawn(Io, Receipt->AwaitCloseDispatch(),
            [&Wait](std::exception_ptr Error, Result Value)
            {
                ++Wait.Completions;
                Wait.Exception = std::move(Error);
                Wait.Value.emplace(std::move(Value));
            });
    }

    /**
     * @brief 驱动事件循环等待关闭派发回执。
     * @param Io 用于驱动回执完成回调的事件循环。
     * @param Receipt 等待期间持有的关闭回执。
     * @return 完成回调记录的结果、异常和调用次数。
     */
    auto AwaitCloseReceiptNow(Net::io_context& Io,
        std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt)
        -> CloseReceiptWait
    {
        CloseReceiptWait Wait;
        Io.restart();
        StartCloseReceiptWaiter(Io, std::move(Receipt), Wait);
        Io.run();
        return Wait;
    }

    /**
     * @brief 检查封止后拒绝关闭时回执保留预期失败。
     * @param Expected 预期的领域和原生失败。
     */
    auto VerifyRejectedCloseReceipt(Prism::Fault::Failure Expected)
        -> void
    {
        Net::io_context Io;
        auto State = std::make_shared<CloseActionState>();
        auto Carrier = std::make_shared<CloseProbe>(Io.get_executor(), State);
        Carrier->Activity()->Seal();
        const auto Closed = Carrier->Close();
        ASSERT_FALSE(Closed);
        EXPECT_EQ(Closed.error().Code, Expected.Code);
        CloseReceiptWait Wait;
        Net::io_context WaitIo;
        Wait = AwaitCloseReceiptNow(WaitIo, Carrier->Receipt());
        ASSERT_EQ(Wait.Completions, 1U);
        ASSERT_TRUE(Wait.Value.has_value());
        ASSERT_FALSE(*Wait.Value);
        EXPECT_EQ(Wait.Value->error().Code, Expected.Code);
        EXPECT_EQ(Wait.Value->error().Native, Expected.Native);
        EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 0U);
    }

    /**
     * @brief 检查关闭派发失败、显式重试和首因回执。
     * @param First 首次关闭处理使用的脚本动作。
     * @param Expected 预期保留的领域和原生失败。
     */
    auto VerifyFailedCloseReceipt(CloseAction First, Prism::Fault::Failure Expected)
        -> void
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        auto State = std::make_shared<CloseActionState>();
        State->First = First;
        State->Failure = Expected;
        auto Carrier = std::make_shared<CloseProbe>(Context->Io.get_executor(), State);
        const auto Closed = Carrier->Close();
        ASSERT_TRUE(Closed);
        // 失败关闭按设计保留 owner 和预约供显式重试，run() 会等待该保留工作；
        // 这里只驱动已投递的关闭交付，再验证首因回执。
        Context->Io.poll();

        Net::io_context WaitIo;
        auto Wait = AwaitCloseReceiptNow(WaitIo, Carrier->Receipt());
        ASSERT_EQ(Wait.Completions, 1U);
        ASSERT_EQ(Wait.Exception, nullptr);
        ASSERT_TRUE(Wait.Value.has_value());
        ASSERT_FALSE(*Wait.Value);
        EXPECT_EQ(Wait.Value->error().Code, Expected.Code);
        EXPECT_EQ(Wait.Value->error().Native, Expected.Native);

        auto Owner = std::dynamic_pointer_cast<Prism::Transport::Detail::IoControl>(Carrier->Receipt());
        ASSERT_TRUE(Owner);
        Context->Io.restart();
        Storage->Retry();
        while (Owner->CloseAttempt.load(std::memory_order_acquire) ==
                Prism::Transport::Detail::IoControl::CloseAttemptPhase::Terminal &&
            Context->Io.poll_one() != 0U)
        {
        }
        EXPECT_EQ(Owner->CloseAttempt.load(std::memory_order_acquire),
            Prism::Transport::Detail::IoControl::CloseAttemptPhase::Accepted);
        CloseReceiptWait RetryWait;
        Net::io_context RetryIo;
        StartCloseReceiptWaiter(RetryIo, Carrier->Receipt(), RetryWait);
        ASSERT_EQ(RetryIo.poll_one(), 1U);
        EXPECT_EQ(Owner->CloseAttemptWaiters.load(std::memory_order_acquire), 1U);
        Context->Io.run();
        RetryIo.run();
        EXPECT_EQ(State->Calls.load(std::memory_order_acquire), 2U);
        ASSERT_EQ(RetryWait.Completions, 1U);
        ASSERT_TRUE(RetryWait.Value.has_value());
        ASSERT_FALSE(*RetryWait.Value);
        EXPECT_EQ(RetryWait.Value->error().Code, Expected.Code);
        EXPECT_EQ(RetryWait.Value->error().Native, Expected.Native);
        Wait = AwaitCloseReceiptNow(WaitIo, Carrier->Receipt());
        ASSERT_EQ(Wait.Completions, 1U);
        ASSERT_TRUE(Wait.Value.has_value());
        ASSERT_FALSE(*Wait.Value);
        EXPECT_EQ(Wait.Value->error().Code, Expected.Code);
        EXPECT_EQ(Wait.Value->error().Native, Expected.Native);
        EXPECT_EQ(Storage->Pending(), 0U);
    }
} // namespace
