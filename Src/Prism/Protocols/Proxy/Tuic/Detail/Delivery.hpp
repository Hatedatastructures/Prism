/**
 * @file Delivery.hpp
 * @brief TUIC admission 输入交付的私有状态声明。
 */
#pragma once

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Protocols/Proxy/Tuic/Detail/Types.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Tuic
{
    /** @brief 管理一次准入输入的投递、拒收重试与退休。 */
    class ConnAdmit::InDeliver final : public Prism::Executor::ClosingResource,
                                       public std::enable_shared_from_this<ConnAdmit::InDeliver>
    {
        friend class ConnAdmit;
        /** @brief 单次输入投递的状态。 */
        enum class DeliveryState : std::uint8_t
        {
            /** @brief 尚未提交。 */
            Created,
            /** @brief 已提交执行器等待交付。 */
            Queued,
            /** @brief 执行器明确拒收，可再次提交。 */
            Retryable,
            /** @brief 正在执行交付。 */
            Running,
            /** @brief 交付失败，正在保留失败输入。 */
            Failed,
            /** @brief 已提交动作被隔离。 */
            Quarantined,
            /** @brief 输入已交付或交由退休路径处理。 */
            Completed
        };
        /** @brief 未占用重试槽位时使用的标记。 */
        static constexpr std::size_t NoRetrySlot = MaxRetryableInputDeliveries;
        /** @brief 重试槽位正在登记时使用的标记。 */
        static constexpr std::size_t RegisteringRetrySlot = MaxRetryableInputDeliveries + 1U;

        /** @brief 在执行器上交付准入输入并处理动作被隔离的情况。 */
        struct InputDeliveryAction final
        {
            /** @brief 保持投递状态存活，直到动作执行或被隔离。 */
            std::shared_ptr<InDeliver> Delivery;

            /** @brief 在执行域中执行输入交付。 */
            auto operator()() noexcept
                -> void;

            /** @brief 将被隔离的交付通知投递状态。 */
            auto OnQuarantine() noexcept
                -> void;
        };

    public:
        /**
         * @brief 保存准入 owner 和待交付输入。
         * @param Owner 共享持有的准入 owner。
         * @param Event 按值接收的输入事件及预约。
         */
        InDeliver(std::shared_ptr<ConnAdmit> Owner, InputEvent Event);

        /**
         * @brief 首次提交输入交付。
         * @return 成功表示已提交或输入已过期并交由退休；拒收或状态冲突时返回错误。
         */
        [[nodiscard]] auto SubmitInitial()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 重试明确拒收的输入。
         * @return 已提交、无需重试或已交由退休时成功；重试失败时返回错误。
         */
        [[nodiscard]] auto RetryRejected()
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 由实际原 executor 处理已接受输入；失败与未知结果保留原 reservation。 */
        auto Deliver() noexcept
            -> void;

        /** @brief 已接受动作被隔离后标为未知终态；绝不把它当作可复投拒收。 */
        auto OnQuarantine() noexcept
            -> void;

        /** @brief 将无需继续交付的输入转交准入 owner 退休。 */
        auto RetireClosedInput() noexcept
            -> void;

        /** @brief 请求重试明确拒收的输入。 */
        auto RequestRetirement()
            -> void override;

        /**
         * @brief 查询本次输入是否已交付或交由退休。
         * @return 投递状态为 Completed 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 查询输入是否处于无法派发的状态。
         * @return 失败、隔离或可重试输入的执行器已隔离时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

    private:
        /**
         * @brief 从指定状态提交输入交付。
         * @param ExpectedState 提交前要求的投递状态。
         * @return 提交成功或过期输入转交退休时成功；状态冲突、拒收或登记失败时返回错误。
         */
        [[nodiscard]] auto Submit(DeliveryState ExpectedState)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 检查输入事件是否仍属于当前准入任务及其状态。
         * @return 身份和事件状态仍匹配时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsCurrentEvent() const noexcept
            -> bool;

        /**
         * @brief 按事件种类交由准入 owner 处理。
         * @return 完成当前分支后返回 true。
         */
        [[nodiscard]] auto DeliverEvent()
            -> bool;

        /**
         * @brief 标记交付失败并保留失败输入。
         * @param Reason 要记录的失败原因。
         */
        auto Fail(Prism::Fault::Failure Reason) noexcept
            -> void;

        /**
         * @brief 记录失败并将持有的输入交给 owner 保留。
         * @param Reason 要记录的失败原因；成功值转换为 Blocked。
         */
        auto RetainFailure(Prism::Fault::Failure Reason) noexcept
            -> void;

        /** @brief 标记重试输入未进入索引，并更新 owner 计数。 */
        auto MarkRetryIndexMissing() noexcept
            -> void;

        /** @brief 清除缺失索引标记，并更新 owner 计数。 */
        auto ClearRetryIndexMissing() noexcept
            -> void;

        /** @brief 共享持有的准入 owner。 */
        std::shared_ptr<ConnAdmit> Owner_;
        /** @brief 待交付或转交保留的输入事件。 */
        InputEvent Event_;
        /** @brief 用于保留待重试交付的关闭资源存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;
        /** @brief 创建交付时的准入任务身份。 */
        Prism::Lifecycle::TaskIdentity Identity_{};
        /** @brief 当前输入投递状态。 */
        std::atomic<DeliveryState> State_{DeliveryState::Created};
        /** @brief 重试索引中的槽位或登记状态标记。 */
        std::atomic<std::size_t> RetrySlot_{NoRetrySlot};
        /** @brief 当前重试输入是否已计入未索引数量。 */
        std::atomic<bool> RetryIndexMissing_{false};
    };
} // namespace Prism::Tuic
