/** @file SvcFail.hpp @brief Mux 服务测试的故障载体与重试状态。 */
#pragma once

#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Mux/Root/Child.hpp>
#include <Prism/Protocols/Transport/Mux/Root/Session.hpp>
#include <Prism/Protocols/Transport/Mux/Root/State.hpp>
#include <Prism/Protocols/Transport/Mux/SingMux/ServerStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <barrier>
#include <exception>
#include <optional>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MuxRoot.hpp>
#include <TestSupport/Fixtures/Wire/StreamFact.hpp>
#include <thread>

#include "../Cause/FailWire.hpp"

namespace
{
    /** @brief Mux 根测试夹具的命名空间别名。 */
    namespace F = Prism::Testing::MuxRoot;
    /** @brief Mux 模式测试中使用的模式类型。 */
    using Mode = Prism::Mux::Mode;
    /** @brief Mux 服务测试使用的 Smux 客户端类型。 */
    using Smux = Prism::Mux::Smux::Client<>;
    /** @brief Mux 服务测试使用的 Yamux 客户端类型。 */
    using Yamux = Prism::Mux::Yamux::Client<>;
    /** @brief 在 close 和 cancel 调用各到达一次后完成接收的信号类型。 */
    using ControlCallSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 提供可观察关闭状态的测试物理资源。 */
    struct FakePhysicalResource final
    {
        /**
         * @brief 尝试将物理资源从打开状态切换为关闭状态。
         * @return 首次切换成功时返回 true，已关闭时返回 false。
         */
        auto Close() noexcept
            -> bool
        {
            bool Open = false;
            return Closed.compare_exchange_strong(Open, true, std::memory_order_acq_rel);
        }

        /** @brief 物理资源是否已由首次关闭调用置位。 */
        std::atomic_bool Closed{false};
    };

    /** @brief 控制调用返回错误，并通过外部关闭回执模拟物理资源退休。 */
    class ChildControlFailure final : public FailWire
    {
    public:
        /**
         * @brief 建立返回固定故障并等待两次控制调用的测试载体。
         * @param Executor 父载体和调用信号使用的执行器。
         * @param Failure close 与 cancel 调用返回的故障。
         */
        ChildControlFailure(Net::any_io_executor Executor, Prism::Fault::Failure Failure)
            : FailWire(Executor, Failure), ControlFailure_(Failure),
              ControlCalls_(std::make_shared<ControlCallSignal>(Executor, 2U)),
              Physical_(std::make_shared<FakePhysicalResource>())
        {
        }

        /**
         * @brief 记录一次关闭调用并发送控制信号。
         * @return 构造时保存的固定故障。
         */
        auto OnClose()
            -> Prism::IoTransport::ControlResult override
        {
            ++CloseCalls_;
            (void)ControlCalls_->try_send(boost::system::error_code{});
            return std::unexpected(ControlFailure_);
        }

        /**
         * @brief 记录一次取消调用并发送控制信号。
         * @return 构造时保存的固定故障。
         */
        auto OnCancel()
            -> Prism::IoTransport::ControlResult override
        {
            ++CancelCalls_;
            (void)ControlCalls_->try_send(boost::system::error_code{});
            return std::unexpected(ControlFailure_);
        }

        /**
         * @brief 声明该测试载体要求外部关闭回执。
         * @return 固定返回 true。
         */
        [[nodiscard]] auto RequiresExternalCloseReceipt() const noexcept
            -> bool override
        {
            return true;
        }

        /**
         * @brief 取得观察 close 和 cancel 调用的共享信号。
         * @return 指向控制调用信号的共享所有权副本。
         */
        [[nodiscard]] auto ControlCalls() const noexcept
            -> std::shared_ptr<ControlCallSignal>
        {
            return ControlCalls_;
        }

        /**
         * @brief 取得外部关闭回执的共享所有权持有者。
         * @return 指向外部关闭回执的共享所有权副本。
         */
        [[nodiscard]] auto CloseReceiptOwner() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportCloseAck>
        {
            return CloseReceipt();
        }

        /**
         * @brief 关闭一次物理资源并确认外部关闭回执。
         * @return 物理资源本次首次关闭时返回 true，否则返回 false。
         */
        auto CloseExternalResource() noexcept
            -> bool
        {
            if (!Physical_->Close())
                return false;
            CloseReceipt()->ConfirmExternalClose();
            return true;
        }

        /** @brief close 与 cancel 调用返回的固定故障。 */
        Prism::Fault::Failure ControlFailure_;
        /** @brief 已观察到的关闭调用次数。 */
        std::size_t CloseCalls_{0};
        /** @brief 已观察到的取消调用次数。 */
        std::size_t CancelCalls_{0};

    private:
        /** @brief 等待 close 与 cancel 调用各到达一次的共享信号。 */
        std::shared_ptr<ControlCallSignal> ControlCalls_;
        /** @brief 供外部关闭回执处置的测试物理资源。 */
        std::shared_ptr<FakePhysicalResource> Physical_;
    };

    /** @brief 记录子流控制失败和排空退休状态。 */
    struct ChildControlScenario final
    {
        /** @brief 承受子流关闭和取消调用的测试载体。 */
        std::shared_ptr<ChildControlFailure> Transport;
        /** @brief 被取消并观察退休状态的子流状态。 */
        std::shared_ptr<Prism::Mux::Detail::ChildState> Child;
        /** @brief 外部关闭回执排空失败时记录的故障。 */
        Prism::Fault::Failure DrainFailure;
        /** @brief 物理关闭前是否观察到子流已退休。 */
        bool RetiredBeforePhysicalClose{false};
        /** @brief 是否已越过控制调用后的 executor 投递点。 */
        bool ControlDispatchBarrierPassed{false};
        /** @brief 首次物理关闭是否成功并确认外部回执。 */
        bool PhysicalCloseConfirmed{false};
        /** @brief 物理关闭后是否观察到子流已退休。 */
        bool RetiredAfterPhysicalClose{false};
    };

    /**
     * @brief 驱动子流控制失败并记录物理关闭前后的退休观察。
     * @param State 协程改为记录结果的非空场景状态。
     * @return 等待两次控制调用、后续投递和回执排空结束。
     */
    auto RunChildControlFailure(std::shared_ptr<ChildControlScenario> State)
        -> Net::awaitable<void>
    {
        const auto Calls = State->Transport->ControlCalls();
        State->Child->Cancel();
        co_await Calls->async_receive(Net::use_awaitable);
        co_await Calls->async_receive(Net::use_awaitable);
        // 让当前 executor callback 退栈后再投递物理关闭回执。
        co_await Net::post(Net::use_awaitable);
        State->ControlDispatchBarrierPassed = true;
        State->RetiredBeforePhysicalClose = State->Transport->Activity()->IsRetired();
        State->PhysicalCloseConfirmed = State->Transport->CloseExternalResource();
        const auto Drained = co_await State->Transport->CloseReceiptOwner()->Drain();
        if (!Drained)
            State->DrainFailure = Drained.error();
        State->RetiredAfterPhysicalClose = State->Transport->Activity()->IsRetired();
    }

    /** @brief 内层活动排空后，首次排空返回 Blocked，后续尝试可成功。 */
    class RetryableCarrierActivity final : public Prism::Contract::TransportAction
    {
    public:
        /**
         * @brief 包装内层活动并提供可重试排空行为。
         * @param Inner 由本活动持有并委托调用的内层活动。
         */
        explicit RetryableCarrierActivity(std::shared_ptr<Prism::Contract::TransportAction> Inner)
            : Inner_(std::move(Inner))
        {
        }

        /** @brief 将封存请求转交内层活动。 */
        auto Seal() noexcept
            -> void override
        {
            Inner_->Seal();
        }

        /**
         * @brief 取得内层活动的执行器。
         * @return 内层活动当前返回的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 查询本活动与内层活动是否都已退休。
         * @return 两者都已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load(std::memory_order_acquire) && Inner_->IsRetired();
        }

        /**
         * @brief 排空内层活动后执行一次可重试成功路径。
         * @return 内层失败时返回其故障；首次成功返回 Blocked；后续成功返回空值。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            const auto Inner = co_await Inner_->Drain();
            if (!Inner)
                co_return std::unexpected(Inner.error());
            if (Attempts_.fetch_add(1U) == 0U)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            Retired_.store(true, std::memory_order_release);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 已进入成功路径的排空尝试次数。 */
        std::atomic_size_t Attempts_{0};

    private:
        /** @brief 被包装的共享内层活动。 */
        std::shared_ptr<Prism::Contract::TransportAction> Inner_;
        /** @brief 本活动是否已在后续排空成功时退休。 */
        std::atomic_bool Retired_{false};
    };

    /** @brief 模拟部分帧失败并提供可重试排空活动的测试载体。 */
    class RetryablePartialEnvelopeFailure final : public FailWire
    {
    public:
        /**
         * @brief 建立以可重试排空活动替换父活动的测试载体。
         * @param Executor 父测试载体使用的执行器。
         * @param Failure 父测试载体保存的帧故障。
         */
        RetryablePartialEnvelopeFailure(Net::any_io_executor Executor, Prism::Fault::Failure Failure)
            : FailWire(Executor, Failure),
              Activity_(std::make_shared<RetryableCarrierActivity>(Prism::IoTransport::Activity()))
        {
        }

        /**
         * @brief 取得替换父活动的可重试排空活动。
         * @return 指向可重试活动的共享所有权副本。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /** @brief 替换父活动的共享可重试排空活动。 */
        std::shared_ptr<RetryableCarrierActivity> Activity_;
    };

    /** @brief 执行一次指定协议的子流往返并检查连接和统计结果。 */
    template <class Client>
    inline auto One(std::shared_ptr<F::State> S, Mode Wire)
        -> Net::awaitable<void>
    {
        const auto P = co_await F::Start(S);
        const auto C = co_await F::Connect<Client>(P, Wire);
        auto Stream = co_await F::RoundTrip(S, C);
        EXPECT_TRUE(Stream);
        if (!Stream)
            co_return;
        EXPECT_EQ(S->Record->Runtime()->ActiveStreams(), 1U);
        Stream->Close();
        EXPECT_TRUE(co_await F::Wait(S->Reported));
        co_await F::Close(C);
        EXPECT_TRUE(co_await F::Wait(P->Done));
        EXPECT_EQ(S->Dials, 1U);
        EXPECT_EQ(S->Reports.size(), 1U);
        if (S->Reports.empty())
            co_return;
        EXPECT_EQ(S->Reports[0].Relay.Total[0], F::Literal.size());
        EXPECT_EQ(S->Reports[0].Relay.Total[1], F::Literal.size());
        co_await F::Finish(S);
    }
} // namespace
