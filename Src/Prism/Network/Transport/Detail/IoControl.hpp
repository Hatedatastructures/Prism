/**
 * @file IoControl.hpp
 * @brief IoTransport 原 executor 控制 owner。
 */
#pragma once

#include <Prism/Contracts/Io/CloseAck.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Activity/IoActivity.hpp>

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
#include <memory>
#include <mutex>
#include <optional>
#include <utility>

namespace Prism
{
    class IoTransport;

    namespace Transport::Detail
    {
        /** @brief 固定原 executor 的唯一 close/cancel 提交、重试与外部终态回执 owner。 */
        class IoControl final : public Prism::Executor::ClosingResource,
                                public Prism::Contract::TransportCloseAck,
                                public std::enable_shared_from_this<IoControl>
        {
        public:
            /** @brief 选择取消操作的命令标志。 */
            static constexpr unsigned CancelFlag = 1;
            /** @brief 选择关闭操作的命令标志。 */
            static constexpr unsigned CloseFlag = 2;
            /** @brief 可并行登记的取消命令槽数。 */
            static constexpr std::size_t CancelCapacity = 64;
            /** @brief 区分关闭尝试的代次类型。 */
            using CloseGeneration = std::uint64_t;
            /** @brief 尚无关闭尝试时的代次哨兵。 */
            static constexpr CloseGeneration NoCloseGeneration = 0;
            /** @brief 控制请求的成功或失败结果。 */
            using ControlResult = std::expected<void, Prism::Fault::Failure>;
            /** @brief 可识别控制失败的登记与清理阶段。 */
            enum class KnownFailurePhase : std::uint8_t
            {
                /** @brief 没有登记中的已知失败。 */
                None,
                /** @brief 正在登记已知失败。 */
                Recording,
                /** @brief 已知失败已经登记。 */
                Recorded,
                /** @brief 登记期间收到清理失败的请求。 */
                ResolveRequested,
                /** @brief 正在清理已登记的失败。 */
                Resolving,
            };
            /** @brief 控制命令重试与最终关闭的协调状态。 */
            enum class RetryState : std::uint8_t
            {
                /** @brief 没有在途重试。 */
                Idle,
                /** @brief 重试已占用或正在交付。 */
                InFlight,
                /** @brief 在途重试需要结算最终关闭。 */
                ClosePending,
            };
            /** @brief 单次关闭尝试的交付阶段。 */
            enum class CloseAttemptPhase : std::uint8_t
            {
                /** @brief 尚无活动关闭尝试。 */
                Idle,
                /** @brief 正在投递本轮关闭。 */
                Posting,
                /** @brief 本轮关闭交付已受理。 */
                Accepted,
                /** @brief 本轮关闭已发布终态。 */
                Terminal,
            };
            /** @brief 区分首次关闭和终态后的重试。 */
            enum class CloseAttemptMode : std::uint8_t
            {
                /** @brief 发起首次关闭尝试。 */
                Initial,
                /** @brief 重试已经进入终态的关闭。 */
                Retry,
            };
            /** @brief 一轮退休扫描是否可以继续推进。 */
            enum class RetirementPass : std::uint8_t
            {
                /** @brief 仍有在途工作，需要等待后继续。 */
                Deferred,
                /** @brief 本轮可以推进已处理的退休代次。 */
                Progressed,
            };

            /** @brief 保存一次控制命令的预约、重试和回执状态。 */
            struct Command final
            {
                /** @brief 该命令槽是否已被占用。 */
                std::atomic<bool> Used{false};
                /** @brief 该命令是否允许重试。 */
                std::atomic<bool> Retryable{false};
                /** @brief 已知失败是否已登记到活动计数。 */
                std::atomic<bool> ActivityRecorded{false};
                /** @brief 该命令的重试状态。 */
                std::atomic<RetryState> Retry{RetryState::Idle};
                /** @brief 已知控制失败的登记阶段。 */
                std::atomic<KnownFailurePhase> KnownControlFailure{KnownFailurePhase::None};
                /** @brief 是否已请求归还命令预约。 */
                std::atomic<bool> ReleaseRequested{false};
                /** @brief 关闭命令是否仍等待外部真实回执。 */
                std::atomic<bool> AwaitingExternalReceipt{false};
                /** @brief 命令持有至结算的载体。 */
                std::atomic<std::shared_ptr<Prism::IoTransport>> Carrier;
                /** @brief 尚未归还的活动预约。 */
                std::optional<IoActivity::Operation> Reservation;
            };

            /** @brief 保存按需建立的取消命令槽位。 */
            struct CancelCommandSlots final
            {
                /** @brief 析构已按需分配的取消命令。 */
                ~CancelCommandSlots() noexcept;
                /** @brief 按索引原子发布的取消命令槽。 */
                std::array<std::atomic<Command*>, CancelCapacity> Entries{};
            };

            /**
             * @brief 创建绑定原执行域的控制 owner。
             * @param Domain 控制交付使用的原执行域。
             * @param ActivityOwner 按值接收的活动 owner。
             */
            IoControl(boost::asio::any_io_executor Domain, std::shared_ptr<IoActivity> ActivityOwner);

            /** @brief 析构已分配的取消命令槽。 */
            ~IoControl() noexcept override;

            /**
             * @brief 查询已创建的命令；最终关闭命令始终预留。
             * @param Index 取消槽索引，或 CancelCapacity 指定关闭槽。
             * @return 已创建的命令；取消槽尚未创建时为空。
             */
            [[nodiscard]] auto FindCommand(std::size_t Index) noexcept
                -> Command*;

            /**
             * @brief 只读查询已创建的命令槽。
             * @param Index 取消槽索引，或 CancelCapacity 指定关闭槽。
             * @return 已创建的命令；取消槽尚未创建时为空。
             */
            [[nodiscard]] auto FindCommand(std::size_t Index) const noexcept
                -> const Command*;

            /**
             * @brief 按需创建可复用的取消命令。
             * @param Index 小于 CancelCapacity 的取消槽索引。
             * @return 已发布或新建的命令；分配失败且未有并发发布时为空。
             */
            [[nodiscard]] auto FindOrCreateCancelCommand(std::size_t Index) noexcept
                -> Command*;

            /**
             * @brief 借用已取得或预留的命令。
             * @param Index 已创建的命令槽索引。
             * @return 命令引用，有效期不超过本 owner。
             */
            [[nodiscard]] auto CommandAt(std::size_t Index) noexcept
                -> Command&;

            /** @brief 延迟交付所需的命令槽、关闭代次与重试标记。 */
            struct DeliveryRequest final
            {
                /** @brief 待交付的命令槽索引。 */
                std::size_t Index{0};
                /** @brief 关联的关闭尝试代次；非关闭命令可使用哨兵。 */
                CloseGeneration Generation{NoCloseGeneration};
                /** @brief 本次交付是否属于重试。 */
                bool IsRetry{false};
            };

            /** @brief 控制命令的交付状态。 */
            struct Delivery;

            /** @brief 已安排的退休扫描。 */
            struct RetirementSweep;

            /** @brief 外部关闭回执的交付状态。 */
            struct ExternalCloseDelivery;

            /**
             * @brief 提交关闭或取消命令至原执行域。
             * @param Carrier 共享持有的载体；命令预约退休前保活真实 owner。
             * @param Flag 选择关闭或取消的命令标志。
             * @return 成功表示命令已受理或无需再次派发，失败时返回原因。
             * @details 受理不代表处理器已退出或活动已排空。
             */
            [[nodiscard]] auto Submit(std::shared_ptr<Prism::IoTransport> Carrier, unsigned Flag)
                -> ControlResult;

            /**
             * @brief 命令预约成功后完成投递或失败结算。
             * @param Index 已预约的命令槽索引。
             * @param Flag 关闭或取消标志。
             * @param AttemptGeneration 关闭尝试代次；取消命令可为空。
             * @return 交付已受理或无需再交付时成功；投递或已知阻塞时返回错误。
             */
            [[nodiscard]] auto CompleteSubmission(std::size_t Index, unsigned Flag,
                std::optional<CloseGeneration> AttemptGeneration)
                -> ControlResult;

            /**
             * @brief 显式关闭复用已有可重试关闭命令。
             * @return 重试受理或无需重试时成功；持久失败或投递失败时返回错误。
             */
            [[nodiscard]] auto RetryExplicitClose()
                -> ControlResult;

            /** @brief 安排外部物理关闭回执在控制执行域交付。 */
            auto ConfirmExternalClose() noexcept
                -> void override;

            /**
             * @brief 等待本控制 owner 的活动排空，不依赖 wrapper 存活。
             * @return 排空完成且无历史失败时成功；排空或已记录失败时返回错误。
             */
            [[nodiscard]] auto Drain()
                -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

            /**
             * @brief 等待当前关闭尝试进入终态。
             * @return 无尝试或交付成功时成功；已有持久失败、尝试失败或等待失败时返回错误。
             */
            [[nodiscard]] auto AwaitCloseDispatch()
                -> boost::asio::awaitable<ControlResult> override;

            /**
             * @brief 标记匹配代次的关闭投递已受理。
             * @param Generation 要标记的关闭代次。
             * @return 代次匹配且处于投递阶段时为 true，否则为 false。
             */
            [[nodiscard]] auto MarkCloseAttemptAccepted(CloseGeneration Generation) noexcept
                -> bool;

            /** @brief 存在当前代次时尝试标记关闭投递已受理。 */
            auto MarkCloseAttemptAccepted() noexcept
                -> void;

            /**
             * @brief 发布匹配代次的关闭尝试终态并通知等待者。
             * @param Generation 要完成的关闭代次。
             * @param Failure 本轮关闭尝试的结果。
             * @return 代次匹配且仍在投递或已受理阶段时为 true，否则为 false。
             */
            [[nodiscard]] auto CompleteCloseAttempt(CloseGeneration Generation,
                Prism::Fault::Failure Failure) noexcept
                -> bool;

            /**
             * @brief 存在当前代次时发布关闭尝试终态。
             * @param Failure 本轮关闭尝试的结果。
             */
            auto CompleteCloseAttempt(Prism::Fault::Failure Failure = {}) noexcept
                -> void;

            /** @brief 关闭当前等待通道以唤醒关闭尝试等待者。 */
            auto NotifyCloseAttemptWaiter() noexcept
                -> void;

            /** @brief 在控制执行域结算外部关闭回执。 */
            auto DeliverExternalClose() noexcept
                -> void;

            /**
             * @brief 尝试由最终关闭接管命令，或标记在途重试待结算。
             * @param Index 已创建的命令槽索引。
             * @return 成功接管空闲槽时为 true；已有重试或关闭待处理时为 false。
             */
            [[nodiscard]] auto TryClaimCloseRetry(std::size_t Index) noexcept
                -> bool;

            /**
             * @brief 请求释放控制预约；失败登记并发时延后结算。
             * @param Index 已创建的命令槽索引。
             */
            auto ReleaseCommand(std::size_t Index) noexcept
                -> void;

            /**
             * @brief 在释放已请求时归还命令预约并清空槽位。
             * @param Index 已创建的命令槽索引。
             */
            auto CompleteCommandRelease(std::size_t Index) noexcept
                -> void;

            /**
             * @brief 无控制操作可重试时结算重试预约。
             * @param Index 已创建的命令槽索引。
             * @return 存在待结算关闭时为 true，否则为 false。
             */
            auto CompleteRetryWithoutOperation(std::size_t Index) noexcept
                -> bool;

            /** @brief 成功的最终 close 退休已经完成的可重试 cancel 命令。 */
            auto ReleaseKnownCancelFailuresAfterClose() noexcept
                -> void;

            /** @brief 最终 close 抢占已投递但尚未执行的 cancel 重试。 */
            auto MarkInFlightCancelRetriesClosePending() noexcept
                -> void;

            /**
             * @brief 执行或合并一个已预约的控制命令。
             * @param Request 本次命令的槽位、代次与重试状态。
             * @param[out] HandlerInvoked 接收处理器已调用或命令已合并的标记。
             * @return 控制操作或合并成功时为 true，载体缺失或控制失败时为 false。
             */
            auto Execute(DeliveryRequest Request, bool& HandlerInvoked)
                -> bool;

            /**
             * @brief 记录匹配代次的关闭尝试失败。
             * @param Generation 要更新的关闭代次。
             * @param Failure 本轮尝试的结果。
             * @return 代次和活动阶段匹配时为 true，否则为 false。
             */
            auto RecordAttemptFailure(CloseGeneration Generation, Prism::Fault::Failure Failure) noexcept
                -> bool;

            /**
             * @brief 登记或保留命令的已知控制失败。
             * @param Index 已创建的命令槽索引。
             * @param Error 待记录的控制失败。
             * @return 失败已登记或保留时为 true；控制已关闭且无需登记时为 false。
             */
            auto RecordKnownFailure(std::size_t Index, Prism::Fault::Failure Error) noexcept
                -> bool;

            /**
             * @brief 清理或请求清理命令的已知失败。
             * @param Index 已创建的命令槽索引。
             * @return 无需等待或本次已清理时为 true；登记或清理仍在途时为 false。
             */
            [[nodiscard]] auto ResolveKnownFailure(std::size_t Index) noexcept
                -> bool;

            /**
             * @brief 查询控制路径是否已记录关闭。
             * @param Index 命令槽索引；当前实现不区分索引。
             * @return 已记录本地关闭、外部回执或结束时为 true，否则为 false。
             */
            [[nodiscard]] auto IsControlClosed(std::size_t Index) const noexcept
                -> bool;

            /**
             * @brief 记录不可恢复的控制交付失败并保留 owner。
             * @param Error 要记录的失败，默认使用 Blocked。
             */
            auto FailUnknown(Prism::Fault::Failure Error = {Prism::Fault::Code::Blocked}) noexcept
                -> void;

            /** @brief 记录退休扫描请求并尝试安排处理。 */
            auto RequestRetirement()
                -> void override;

            /** @brief 在需要且可交付时合并安排一次退休扫描。 */
            auto EnsureRetirementScheduled()
                -> void;

            /** @brief 处理请求的退休代次，遇到在途工作时延后。 */
            auto RunRetirementSweep() noexcept
                -> void;

            /**
             * @brief 推进一轮可重试命令及外部回执。
             * @return 可以推进已处理代次时为 Progressed，仍须等待时为 Deferred。
             */
            [[nodiscard]] auto RetirePass() noexcept
                -> RetirementPass;

            /** @brief 仍有未处理退休代次时尝试安排扫描。 */
            auto WakeRetirementIfPending()
                -> void;

            /**
             * @brief 查询控制命令及活动是否已退休。
             * @return 活动已退休、命令均未占用且本地关闭已记录时为 true，否则为 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override;

            /**
             * @brief 查询控制交付是否不可用。
             * @return 不可恢复，或已阻塞且无法派发时为 true，否则为 false。
             */
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept
                -> bool override;

            /**
             * @brief 查询当前关闭状态是否允许依赖项重试。
             * @return 没有已登记关闭失败，或其首因是 WouldBlock 时为 true，否则为 false。
             */
            [[nodiscard]] auto SupportsDependentRetry() const noexcept
                -> bool override;

            /**
             * @brief 按模式建立新的关闭尝试代次。
             * @param Mode 选择首次关闭或终态后的重试。
             * @return 成功返回新代次；状态不允许或代次耗尽时为空。
             */
            [[nodiscard]] auto BeginCloseAttemptWithGeneration(CloseAttemptMode Mode) noexcept
                -> std::optional<CloseGeneration>;

            /**
             * @brief 读取当前关闭尝试代次。
             * @return 存在尝试时返回代次，否则为空。
             */
            [[nodiscard]] auto CurrentCloseAttemptGeneration() const noexcept
                -> std::optional<CloseGeneration>;

            /**
             * @brief 读取指定代次的关闭结果。
             * @param Generation 待查询的关闭代次。
             * @return 代次匹配时返回当前结果，否则返回成功状态。
             */
            [[nodiscard]] auto ReadCurrentAttemptFailure(CloseGeneration Generation) const noexcept
                -> Prism::Fault::Failure;

            /** @brief 原执行上下文的可选 owner。 */
            std::shared_ptr<Prism::Executor::IoContextOwner> Context;
            /** @brief 保留未退休控制资源的关闭存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            /** @brief 绑定串行控制执行域的交付 owner。 */
            std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
            /** @brief 关闭回执等待状态只由等待协程持有；owner 仅保存弱引用。 */
            struct CloseWaitState;
            /** @brief 关闭交付等待状态的弱引用。 */
            std::weak_ptr<CloseWaitState> CloseWaiter;
            /** @brief 载体真实活动与排空状态的共享 owner。 */
            std::shared_ptr<IoActivity> Activity;
            /** @brief 按需发布的取消命令槽集合。 */
            std::atomic<CancelCommandSlots*> CancelCommands{nullptr};
            /** @brief 预留的最终关闭命令槽。 */
            Command CloseCommandStorage;
            /** @brief 控制路径是否已记录结束状态；不单独证明全部活动退休。 */
            std::atomic<bool> Finished{false};
            /** @brief 原控制执行域是否已记录载体关闭。 */
            std::atomic<bool> LocalClosed{false};
            /** @brief 控制路径是否记录交付阻塞。 */
            std::atomic<bool> Blocked{false};
            /** @brief 是否出现不能通过已知命令重试恢复的失败。 */
            std::atomic<bool> Unrecoverable{false};
            /** @brief 最终关闭请求是否已受理。 */
            std::atomic<bool> AcceptedClose{false};
            /** @brief 当前关闭尝试的交付阶段。 */
            std::atomic<CloseAttemptPhase> CloseAttempt{CloseAttemptPhase::Idle};
            /** @brief 等待关闭尝试状态变化的协程数量。 */
            std::atomic<std::size_t> CloseAttemptWaiters{0};
            /** @brief 保护关闭尝试代次及其失败结果的互斥锁。 */
            mutable std::mutex CloseDispatchMutex;
            /** @brief 受互斥锁保护的当前关闭尝试代次。 */
            CloseGeneration CloseAttemptGeneration{NoCloseGeneration};
            /** @brief 受互斥锁保护的当前尝试失败。 */
            Prism::Fault::Failure CurrentCloseAttemptFailure{};
            /** @brief 是否仍有待交付的外部关闭回执。 */
            std::atomic<bool> ExternalReceiptPending{false};
            /** @brief 是否已确认外部载体关闭。 */
            std::atomic<bool> ExternalCloseConfirmed{false};
            /** @brief 外部回执交付或重试是否仍在途。 */
            std::atomic<bool> ExternalReceiptRetryInFlight{false};
            /** @brief 本轮关闭处理器是否已经进入。 */
            std::atomic<bool> CloseHandlerEntered{false};
            /** @brief 关闭时是否需要合并已排队的取消重试。 */
            std::atomic<bool> CollapseQueuedCancelRetryOnClose{false};
            /** @brief 关闭后是否需要保留取消重试。 */
            std::atomic<bool> PreserveCancelRetriesAfterClose{false};
            /** @brief 已请求的退休扫描代次。 */
            std::atomic<std::uint64_t> RetirementRequested{0};
            /** @brief 已处理的退休扫描代次。 */
            std::atomic<std::uint64_t> RetirementHandled{0};
            /** @brief 退休扫描是否已安排交付。 */
            std::atomic<bool> RetirementScheduled{false};
            /** @brief 控制路径记录的失败状态。 */
            Prism::Fault::FailState Failure;
            /** @brief 最终关闭路径保留的持久失败。 */
            Prism::Fault::FailState StickyCloseFailure;
        };

        /**
         * @brief 判断关闭故障是否属于可重试类别。
         * @param Value 待检查的关闭失败。
         * @return 故障码为 WouldBlock 或 Canceled 时为 true，否则为 false。
         */
        [[nodiscard]] inline auto IsReplayableCloseFailure(const Prism::Fault::Failure Value) noexcept
            -> bool
        {
            return Value.Code == Prism::Fault::Code::WouldBlock ||
                Value.Code == Prism::Fault::Code::Canceled;
        }
    } // namespace Transport::Detail
} // namespace Prism
