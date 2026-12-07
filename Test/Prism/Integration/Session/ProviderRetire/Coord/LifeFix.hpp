/** @file LifeFix.hpp @brief 绑定生命周期测试共用的故障传输、状态和执行器恢复辅助。 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/FatalState.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Provider/BindLifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <expected>
#include <future>
#include <memory>
#include <memory_resource>
#include <semaphore>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /**
     * @brief 将 SOCKS5 测试目标转为 UDP 端点。
     * @param Target 按值接收的目标。
     * @return IP 地址有效且端口非零时返回端点，否则返回 BadMessage。
     */
    [[nodiscard]] inline auto ResolveSocksTestTarget(Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        const auto Address = Prism::Network::IpAddress(Target.Host);
        if (!Address || Target.Port == 0)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
        co_return Net::ip::udp::endpoint{*Address, Target.Port};
    }

    enum class DriverReceipt
    {
        LowerDrainFailed,
        LowerDrainSucceeded,
        CloseSucceeded,
        CarrierDestroyed
    };
    using DriverReceiptChannel =
        Net::experimental::concurrent_channel<void(boost::system::error_code, DriverReceipt)>;

    /** @brief 记录载体关闭、下层排空、执行线程和回执状态。 */
    struct Stats final
    {
        std::thread::id ExecutorThread = std::this_thread::get_id();
        std::atomic<bool> Throws{false};
        bool ExecutorThrows{false}, Destroyed{false}, Open{true};
        std::atomic<bool> WrongThread{false};
        std::pmr::memory_resource* Memory{std::pmr::get_default_resource()};
        std::atomic<int> ClosedCalls{0};
        std::atomic<bool> RecoveryCompleted{false};
        std::atomic<int> LowerDrainCompleted{0};
        std::atomic<int> LowerDrainFailed{0};
        std::atomic<int> LowerDrainSucceeded{0};
        std::atomic<int> LowerDrainAtSuccessfulClose{0};
        std::shared_ptr<DriverReceiptChannel> Receipts;
        std::atomic<bool> ReceiptDropped{false};

        auto PublishReceipt(DriverReceipt Receipt) noexcept
            -> void
        {
            if (!Receipts)
                return;
            try
            {
                if (!Receipts->try_send(boost::system::error_code{}, Receipt))
                    ReceiptDropped.store(true, std::memory_order_release);
            }
            catch (...)
            {
                ReceiptDropped.store(true, std::memory_order_release);
            }
        }
    };

    /** @brief 在启动 source executor 前登记有限容量的真实阶段回执通道。 */
    inline auto AttachRecoveryReceipts(const std::shared_ptr<Stats>& State, Net::any_io_executor Executor)
        -> void
    {
        State->Receipts = std::make_shared<DriverReceiptChannel>(std::move(Executor), 64);
    }

    /** @brief 保存测试驱动的完成状态和异常。 */
    struct DriveReceipt final
    {
        bool Completed{false};
        std::exception_ptr Failure;
    };

    /** @brief 持有绑定与传输并观察失败后资源和活动句柄的保留。 */
    struct RetainedHandleScenario final
    {
        std::shared_ptr<Prism::Protocols::BindLifecycle> Lifetime;
        std::shared_ptr<Prism::Protocols::BoundTransport> Transmission;
        std::shared_ptr<Prism::Executor::CloseStore> Storage;
        std::weak_ptr<Prism::Protocols::BindLifecycle::Activity> WeakBindingActivity;
        std::weak_ptr<Prism::Contract::TransportAction> WeakCarrierActivity, WeakWrapperActivity;
        std::weak_ptr<Prism::Protocols::BoundTransport> WeakTransmission;
        std::size_t PendingBefore{0}, PendingAfterBindingFailure{0}, PendingAfterWrapperFailure{0};
    };

    /** @brief 首轮只等待真实关闭回执；不代替测试提前触发下一轮 owner 退休。 */
    inline auto AwaitFirstCloseReceipt(std::shared_ptr<Stats> State)
        -> Net::awaitable<void>
    {
        while (co_await State->Receipts->async_receive(Net::use_awaitable) != DriverReceipt::CloseSucceeded)
        {
        }
    }

    /** @brief 等待底层载体析构并按回执驱动关闭重试。 */
    inline auto AwaitCarrierDestroyed(std::shared_ptr<Stats> State,
        std::shared_ptr<Prism::Executor::CloseStore> Storage)
        -> Net::awaitable<void>
    {
        while (!State->Destroyed)
        {
            const auto Receipt = co_await State->Receipts->async_receive(Net::use_awaitable);
            Storage->Collect();
            if (Receipt != DriverReceipt::CarrierDestroyed)
                Storage->Retry();
        }
        Storage->Collect();
    }

    /** @brief 单次关闭恢复的 executor 与重试握手 owner。 */
    struct CarrierExecutorRecovery final
    {
        std::shared_ptr<Prism::Executor::IoContextOwner> Context;
        std::shared_ptr<Stats> State;
        std::shared_ptr<Prism::Executor::CloseStore> Storage;
        std::size_t PendingBefore{0}, PendingAfterFirstRetry{0};
        bool DriveInitialOperation{false};
        std::atomic<bool> Stalled{false};
        std::exception_ptr DriverFailure;
        std::binary_semaphore Start{0}, RestartReady{0}, OperationComplete{0};
        std::binary_semaphore BeginRetirement{0}, FirstRetryComplete{0};
        std::binary_semaphore ContinueRetirement{0}, Retired{0};

        auto CompleteOperation(std::promise<DriveReceipt>& Completion, std::exception_ptr Failure)
            -> void
        {
            Completion.set_value(DriveReceipt{true, std::move(Failure)});
            OperationComplete.release();
        }

        auto StopStage(std::exception_ptr Error) noexcept
            -> void
        {
            if (Error)
            {
                DriverFailure = std::move(Error);
                Stalled.store(true, std::memory_order_release);
            }
            Context->Io.stop();
        }

        auto Run()
            -> void
        {
            Start.acquire();
            Context->Io.run();
            if (!Context->Fatal->HasFailure() || !Context->Io.stopped())
                return;
            Context->Io.restart();
            RestartReady.release();
            if (DriveInitialOperation)
                Context->Io.run();
            OperationComplete.acquire();
            BeginRetirement.acquire();
            Context->Io.restart();
            Storage->Retry();
            Net::co_spawn(Context->Io, AwaitFirstCloseReceipt(State),
                [this](std::exception_ptr Error) { StopStage(std::move(Error)); });
            Context->Io.run();
            Storage->Collect();
            PendingAfterFirstRetry = Storage->Pending();
            FirstRetryComplete.release();
            if (Stalled.load(std::memory_order_acquire))
            {
                Retired.release();
                return;
            }
            ContinueRetirement.acquire();
            Context->Io.restart();
            Storage->Retry();
            Net::co_spawn(Context->Io, AwaitCarrierDestroyed(State, Storage),
                [this](std::exception_ptr Error) { StopStage(std::move(Error)); });
            Context->Io.run();
            Storage->Collect();
            Retired.release();
        }
    };

    /** @brief 转发载体活动操作并记录下层排空结果。 */
    class ObservedCarrierActivity final : public Prism::Contract::TransportAction
    {
    public:
        ObservedCarrierActivity(std::shared_ptr<Prism::Contract::TransportAction> Inner,
            std::shared_ptr<Stats> State)
            : Inner_(std::move(Inner)), State_(std::move(State))
        {
        }

        auto Seal() noexcept
            -> void override
        {
            Inner_->Seal();
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Inner_->IsRetired();
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            auto Result = co_await Inner_->Drain();
            State_->LowerDrainCompleted.fetch_add(1, std::memory_order_acq_rel);
            if (Result)
                State_->LowerDrainSucceeded.fetch_add(1, std::memory_order_acq_rel);
            else
                State_->LowerDrainFailed.fetch_add(1, std::memory_order_acq_rel);
            auto Receipt = DriverReceipt::LowerDrainFailed;
            if (Result)
                Receipt = DriverReceipt::LowerDrainSucceeded;
            State_->PublishReceipt(Receipt);
            co_return Result;
        }

    private:
        std::shared_ptr<Prism::Contract::TransportAction> Inner_;
        std::shared_ptr<Stats> State_;
    };

    /** @brief 模拟关闭和执行域故障并记录资源退休状态。 */
    class ClosingTransport final : public Prism::IoTransport
    {
    public:
        ClosingTransport(Net::any_io_executor Executor, std::shared_ptr<Stats> Value)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor)), Stats_(std::move(Value)),
              Buffer_(Stats_->Memory)
        {
            Buffer_.resize(128);
            Activity_ = std::make_shared<ObservedCarrierActivity>(Prism::IoTransport::Activity(), Stats_);
        }

        ~ClosingTransport() override
        {
            CheckThread();
            Stats_->Destroyed = true;
            Stats_->PublishReceipt(DriverReceipt::CarrierDestroyed);
        }

        auto Executor() const
            -> ExecutorType override
        {
            if (Stats_->ExecutorThrows)
                throw std::runtime_error("executor unavailable");
            return Executor_;
        }

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), NotOpen());
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), NotOpen());
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), {});
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            CheckThread();
            return {};
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            CheckThread();
            ++Stats_->ClosedCalls;
            if (Stats_->Throws)
                throw std::runtime_error("actual close failure");
            Stats_->Open = false;
            if (Stats_->ClosedCalls.load(std::memory_order_acquire) > 1)
            {
                Stats_->LowerDrainAtSuccessfulClose.store(
                    Stats_->LowerDrainSucceeded.load(std::memory_order_acquire), std::memory_order_release);
                Stats_->RecoveryCompleted.store(true, std::memory_order_release);
                Stats_->PublishReceipt(DriverReceipt::CloseSucceeded);
            }
            return {};
        }

        auto IsOpen() const
            -> bool override
        {
            CheckThread();
            return Stats_->Open;
        }

    private:
        static auto NotOpen()
            -> Prism::IoResult
        {
            return Prism::IoResult{0,
                Prism::Fault::FromNative(Prism::make_error_code(Prism::Error::NotOpen))};
        }

        auto CheckThread() const
            -> void
        {
            if (std::this_thread::get_id() != Stats_->ExecutorThread)
                Stats_->WrongThread.store(true, std::memory_order_release);
        }

        Net::any_io_executor Executor_;
        std::shared_ptr<Stats> Stats_;
        std::pmr::vector<std::byte> Buffer_;
        std::shared_ptr<ObservedCarrierActivity> Activity_;
    };
} // namespace
