/** @file TransmissionControl.hpp @brief Transmission 原 executor 控制 owner。 */
#pragma once

#include <Prism/Contract/Io/CarrierCloseReceipt.hpp>
#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Executor/ExecutorReclaimer.hpp>
#include <Prism/Foundation/Fault/FailureState.hpp>
#include <Prism/Transport/Activity/Io.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <mutex>
#include <memory>
#include <optional>
#include <utility>

namespace Prism
{
    class Transmission;

    namespace Transport::Detail
    {
        /** @brief 固定原 executor 的唯一 close/cancel 提交、重试与外部终态回执 owner。 */
        class TransmissionControlOwner final
            : public Prism::Executor::ClosingResource,
              public Prism::Contract::CarrierCloseReceipt,
              public std::enable_shared_from_this<TransmissionControlOwner>
        {
        public:
            static constexpr unsigned CancelFlag = 1;
            static constexpr unsigned CloseFlag = 2;
            static constexpr std::size_t CancelCapacity = 64;
            using CloseGeneration = std::uint64_t;
            static constexpr CloseGeneration NoCloseGeneration = 0;
            using ControlResult = std::expected<void, Prism::Fault::Failure>;
            enum class KnownFailurePhase : std::uint8_t
            {
                None,
                Recording,
                Recorded,
                ResolveRequested,
                Resolving,
            };
            enum class RetryState : std::uint8_t
            {
                Idle,
                InFlight,
                ClosePending,
            };
            enum class CloseAttemptPhase : std::uint8_t
            {
                Idle,
                Posting,
                Accepted,
                Terminal,
            };
            enum class CloseAttemptMode : std::uint8_t
            {
                Initial,
                Retry,
            };
            enum class RetirementPass : std::uint8_t
            {
                Deferred,
                Progressed,
            };

            struct Command final
            {
                std::atomic<bool> Used{false};
                std::atomic<bool> Retryable{false};
                std::atomic<bool> ActivityRecorded{false};
                std::atomic<RetryState> Retry{RetryState::Idle};
                std::atomic<KnownFailurePhase> KnownControlFailure{KnownFailurePhase::None};
                std::atomic<bool> ReleaseRequested{false};
                std::atomic<bool> AwaitingExternalReceipt{false};
                std::atomic<std::shared_ptr<Prism::Transmission>> Carrier;
                std::optional<IoActivity::Operation> Reservation;
            };

            struct CancelCommandSlots final
            {
                ~CancelCommandSlots() noexcept;
                std::array<std::atomic<Command*>, CancelCapacity> Entries{};
            };

            TransmissionControlOwner(
                boost::asio::any_io_executor Domain,
                std::shared_ptr<IoActivity> ActivityOwner);
            ~TransmissionControlOwner() noexcept override;

            /** @brief 只查询已创建的命令；最终关闭命令始终预留。 */
            [[nodiscard]] auto FindCommand(std::size_t Index) noexcept -> Command*;
            [[nodiscard]] auto FindCommand(std::size_t Index) const noexcept -> const Command*;
            /** @brief 首次取消时创建可复用命令；并发创建失败时保留已发布实例。 */
            [[nodiscard]] auto FindOrCreateCancelCommand(std::size_t Index) noexcept -> Command*;
            /** @brief 调用方须已取得或预留对应命令。 */
            [[nodiscard]] auto CommandAt(std::size_t Index) noexcept -> Command&;

            /** @brief 延迟交付所需的命令槽、关闭代次与重试标记。 */
            struct DeliveryRequest final
            {
                std::size_t Index{0};
                CloseGeneration Generation{NoCloseGeneration};
                bool IsRetry{false};
            };

            struct Delivery final
            {
                std::shared_ptr<TransmissionControlOwner> Owner;
                std::size_t Index;
                CloseGeneration Generation{NoCloseGeneration};
                bool Invoked{false};
                bool HandlerInvoked{false};
                bool Returned{false};
                bool Succeeded{false};
                bool Retry{false};

                Delivery(std::shared_ptr<TransmissionControlOwner> Value, DeliveryRequest Request);
                Delivery(Delivery&& Other) noexcept;
                auto FinishRetry() noexcept -> void;
                ~Delivery();

                auto operator()() -> void;
                auto OnQuarantine() noexcept -> void;
            };

            /** @brief 原 strand 上合并所有已请求但尚未结算的退休 epoch。 */
            struct RetirementSweep final
            {
                std::shared_ptr<TransmissionControlOwner> Owner;
                bool Invoked{false};

                explicit RetirementSweep(std::shared_ptr<TransmissionControlOwner> Value);
                RetirementSweep(RetirementSweep&& Other) noexcept;
                ~RetirementSweep();
                auto operator()() noexcept -> void;
                auto OnQuarantine() noexcept -> void;
            };

            /** @brief 真实外部关闭回执的原域交付；已接受后丢弃仍是未知失败。 */
            struct ExternalCloseDelivery final
            {
                std::shared_ptr<TransmissionControlOwner> Owner;
                bool Invoked{false};
                bool Retry{false};
                ExternalCloseDelivery(std::shared_ptr<TransmissionControlOwner> Value, bool IsRetry);
                ExternalCloseDelivery(ExternalCloseDelivery&& Other) noexcept;
                ~ExternalCloseDelivery();
                auto operator()() noexcept -> void;
                auto OnQuarantine() noexcept -> void;
            };

            [[nodiscard]] auto Submit(
                std::shared_ptr<Prism::Transmission> Carrier,
                unsigned Flag) -> ControlResult;
            /** @brief 命令预约成功后完成投递、失败结算或 close 接受。 */
            [[nodiscard]] auto CompleteSubmission(std::size_t Index, unsigned Flag,
                std::optional<CloseGeneration> AttemptGeneration) -> ControlResult;
            /** @brief 显式 Close 复用已有可重试关闭命令；普通重复 Close 只合并。 */
            [[nodiscard]] auto RetryExplicitClose() -> ControlResult;

            auto ConfirmExternalClose() noexcept -> void override;

            /** @brief 返回本控制 owner 的真实活动排空，不依赖 wrapper 对象存活。 */
            [[nodiscard]] auto Drain()
                -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

            [[nodiscard]] auto AwaitCloseDispatch()
                -> boost::asio::awaitable<ControlResult> override;

            [[nodiscard]] auto MarkCloseAttemptAccepted(CloseGeneration Generation) noexcept -> bool;
            auto MarkCloseAttemptAccepted() noexcept -> void;
            [[nodiscard]] auto CompleteCloseAttempt(CloseGeneration Generation,
                Prism::Fault::Failure Failure) noexcept -> bool;
            auto CompleteCloseAttempt(Prism::Fault::Failure Failure = {}) noexcept -> void;
            auto NotifyCloseAttemptWaiter() noexcept -> void;

            auto DeliverExternalClose() noexcept -> void;
            /** @brief 成功 close 接管空闲命令；进行中的重试收到关闭待处理状态。 */
            [[nodiscard]] auto TryClaimCloseRetry(std::size_t Index) noexcept -> bool;

            /** @brief 请求释放控制预约；失败登记并发时延后释放至其计数结算。 */
            auto ReleaseCommand(std::size_t Index) noexcept -> void;

            auto CompleteCommandRelease(std::size_t Index) noexcept -> void;

            /** @brief 已无控制操作可重试时，将关闭抢占后的预约结算交回原 executor。 */
            auto CompleteRetryWithoutOperation(std::size_t Index) noexcept -> bool;

            /** @brief 成功的最终 close 退休已经完成的可重试 cancel 命令。 */
            auto ReleaseKnownCancelFailuresAfterClose() noexcept -> void;

            /** @brief 最终 close 抢占已投递但尚未执行的 cancel 重试。 */
            auto MarkInFlightCancelRetriesClosePending() noexcept -> void;

            auto Execute(DeliveryRequest Request, bool& HandlerInvoked) -> bool;
            auto RecordAttemptFailure(CloseGeneration Generation, Prism::Fault::Failure Failure) noexcept
                -> bool;

            auto RecordKnownFailure(
                std::size_t Index,
                Prism::Fault::Failure Error) noexcept -> bool;

            [[nodiscard]] auto ResolveKnownFailure(std::size_t Index) noexcept -> bool;

            [[nodiscard]] auto IsControlClosed(std::size_t Index) const noexcept -> bool;

            auto FailUnknown(
                Prism::Fault::Failure Error =
                    {Prism::Fault::Code::Blocked}) noexcept -> void;

            auto RequestRetirement() -> void override;
            auto EnsureRetirementScheduled() -> void;
            auto RunRetirementSweep() noexcept -> void;
            [[nodiscard]] auto RetirePass() noexcept -> RetirementPass;
            auto WakeRetirementIfPending() -> void;

            [[nodiscard]] auto IsRetired() const noexcept -> bool override;

            [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override;
            [[nodiscard]] auto SupportsDependentRetry() const noexcept -> bool override;

            [[nodiscard]] auto BeginCloseAttempt() noexcept -> bool;
            [[nodiscard]] auto BeginCloseAttemptWithGeneration(CloseAttemptMode Mode) noexcept
                -> std::optional<CloseGeneration>;
            [[nodiscard]] auto CurrentCloseAttemptGeneration() const noexcept
                -> std::optional<CloseGeneration>;
            [[nodiscard]] auto ReadCurrentAttemptFailure(CloseGeneration Generation) const noexcept
                -> Prism::Fault::Failure;

            std::shared_ptr<Prism::Executor::ContextOwner> Context;
            std::shared_ptr<Prism::Executor::ClosingStorage> Storage;
            std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer;
            /** @brief 关闭回执等待状态只由等待协程持有；owner 仅保存弱引用。 */
            struct CloseWaitState;
            std::weak_ptr<CloseWaitState> CloseWaiter;
            std::shared_ptr<IoActivity> Activity;
            std::atomic<CancelCommandSlots*> CancelCommands{nullptr};
            Command CloseCommandStorage;
            std::atomic<bool> Finished{false};
            std::atomic<bool> LocalClosed{false};
            std::atomic<bool> Blocked{false};
            std::atomic<bool> Unrecoverable{false};
            std::atomic<bool> AcceptedClose{false};
            std::atomic<CloseAttemptPhase> CloseAttempt{CloseAttemptPhase::Idle};
            std::atomic<std::size_t> CloseAttemptWaiters{0};
            mutable std::mutex CloseDispatchMutex;
            CloseGeneration CloseAttemptGeneration{NoCloseGeneration};
            Prism::Fault::Failure CurrentCloseAttemptFailure{};
            std::atomic<bool> ExternalReceiptPending{false}, ExternalCloseConfirmed{false};
            std::atomic<bool> ExternalReceiptRetryInFlight{false};
            std::atomic<bool> CloseHandlerEntered{false};
            std::atomic<bool> CollapseQueuedCancelRetryOnClose{false};
            std::atomic<bool> PreserveCancelRetriesAfterClose{false};
            std::atomic<std::uint64_t> RetirementRequested{0};
            std::atomic<std::uint64_t> RetirementHandled{0};
            std::atomic<bool> RetirementScheduled{false};
            Prism::Fault::FailureState Failure;
            Prism::Fault::FailureState StickyCloseFailure;
        };

    }
}
