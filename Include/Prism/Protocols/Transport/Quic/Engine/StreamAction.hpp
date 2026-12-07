/**
 * @file StreamAction.hpp
 * @brief 单条 QUIC stream 的真实操作、关闭命令与 native terminal 回执。
 * @details 只等待该流的活动与原生终态。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Protocols/Transport/Quic/Session/State.hpp>

#include <atomic>
#include <expected>
#include <memory>

namespace Prism::Quic::Detail
{
    /** @brief 跟踪单条原生 QUIC 流的操作、关闭与终态。 */
    class StreamAction final : public Prism::Contract::TransportAction,
                               public std::enable_shared_from_this<StreamAction>
    {
    public:
        /** @brief 流活动使用的失败类型。 */
        using Failure = Prism::Fault::Failure;

        /** @brief 持有一次普通操作或终态观察的活动预约。 */
        class Operation final
        {
        public:
            /**
             * @brief 操作预约不可复制。
             * @param 1 不可复制的预约。
             */
            Operation(const Operation&) = delete;
            /**
             * @brief 操作预约不可复制赋值。
             * @param 1 不可复制的预约。
             * @return 此操作不可调用。
             */
            auto operator=(const Operation&) -> Operation& = delete;

            /**
             * @brief 移交活动预约。
             * @param Other 被移交的预约。
             */
            Operation(Operation&& Other) noexcept;

            /** @brief 释放载体并归还活动预约。 */
            ~Operation();

            /**
             * @brief 获取预约保活的载体。
             * @return 载体的共享句柄。
             */
            [[nodiscard]] auto Carrier() const noexcept
                -> std::shared_ptr<void>
            {
                return Carrier_;
            }

        private:
            friend class StreamAction;
            /**
             * @brief 创建已进入相应屏障的活动预约。
             * @param Owner 预约所属的活动对象。
             * @param Carrier 预约期间保活的载体。
             * @param Terminal 为 true 时预约终态观察，否则预约普通操作。
             */
            Operation(std::shared_ptr<StreamAction> Owner, std::shared_ptr<void> Carrier,
                const bool Terminal = false);
            /** @brief 预约所属的活动对象。 */
            std::shared_ptr<StreamAction> Owner_;
            /** @brief 预约期间保活的载体。 */
            std::shared_ptr<void> Carrier_;
            /** @brief 是否为终态观察预约。 */
            bool Terminal_{false};
            /** @brief 是否需要归还屏障预约。 */
            bool Entered_{false};
        };

        /** @brief 持有一次关闭动作的活动预约。 */
        class CloseOperation final
        {
        public:
            /** @brief 创建未持有预约的空回执。 */
            CloseOperation() noexcept = default;
            /**
             * @brief 关闭预约不可复制。
             * @param 1 不可复制的预约。
             */
            CloseOperation(const CloseOperation&) = delete;
            /**
             * @brief 关闭预约不可复制赋值。
             * @param 1 不可复制的预约。
             * @return 此操作不可调用。
             */
            auto operator=(const CloseOperation&) -> CloseOperation& = delete;

            /**
             * @brief 移交关闭预约。
             * @param Other 被移交的预约。
             */
            CloseOperation(CloseOperation&& Other) noexcept;

            /** @brief 释放载体并归还关闭预约。 */
            ~CloseOperation();

            /**
             * @brief 查询回执是否持有关闭预约。
             * @return 持有预约时返回 true，否则返回 false。
             */
            [[nodiscard]] explicit operator bool() const noexcept
            {
                return Entered_;
            }

        private:
            friend class StreamAction;
            /**
             * @brief 创建已进入关闭屏障的预约。
             * @param Owner 预约所属的活动对象。
             * @param Carrier 预约期间保活的载体。
             */
            CloseOperation(std::shared_ptr<StreamAction> Owner, std::shared_ptr<void> Carrier);
            /** @brief 预约所属的活动对象。 */
            std::shared_ptr<StreamAction> Owner_;
            /** @brief 预约期间保活的载体。 */
            std::shared_ptr<void> Carrier_;
            /** @brief 是否需要归还关闭屏障预约。 */
            bool Entered_{false};
        };

        /**
         * @brief 为单条原生流创建活动回执。
         * @param State 流状态共享句柄，不能为空。
         * @throws std::invalid_argument State 为空。
         */
        explicit StreamAction(std::shared_ptr<StreamState> State);

        /**
         * @brief 预约一次普通流操作。
         * @param Carrier 操作期间保活的载体，不能为空。
         * @return 成功返回活动预约；载体为空或活动已封止时返回错误。
         */
        [[nodiscard]] auto BeginOperation(std::shared_ptr<void> Carrier)
            -> std::expected<Operation, Failure>;

        /**
         * @brief 为原生终态后的观察操作创建活动预约。
         * @param Carrier 操作期间保活的载体，不能为空。
         * @return 成功返回预约；载体为空、终态未到或活动已封止时返回错误。
         */
        [[nodiscard]] auto BeginTerminalObservation(std::shared_ptr<void> Carrier)
            -> std::expected<Operation, Failure>;

        /**
         * @brief 预约关闭动作。
         * @param Carrier 关闭动作期间保活的载体，不能为空。
         * @return 成功返回预约；关闭已受理时返回空预约，竞争或封止时返回错误。
         */
        [[nodiscard]] auto BeginClose(std::shared_ptr<void> Carrier)
            -> std::expected<CloseOperation, Failure>;

        /** @brief 封止普通操作和终态观察预约。 */
        auto Seal() noexcept
            -> void override;

        /**
         * @brief 查询流活动的执行器。
         * @return 原生流所属的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return Reclaimer_->Executor();
        }

        /**
         * @brief 查询关闭、操作和原生终态是否全部退休。
         * @return 全部条件满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /**
         * @brief 等待单流活动及原生终态排空。
         * @return 等待结束；成功表示活动已退休，关闭未受理或排空失败时返回错误。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Failure>> override
        {
            return DrainOwned(shared_from_this());
        }

        /**
         * @brief 查询关闭是否已受理或流已进入原生终态。
         * @return 已受理或已到终态时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CloseAccepted() const noexcept
            -> bool
        {
            return CloseAccepted_.load(std::memory_order_acquire);
        }

        /** @brief 标记关闭已受理并封止相关预约。 */
        auto CommitClose() noexcept
            -> void;

        /** @brief 关闭尚未受理时释放关闭申请槽位。 */
        auto RollbackClose() noexcept
            -> void;

        /**
         * @brief 记录关闭动作交付结果。
         * @param Result 关闭成功或失败结果。
         */
        auto CompleteClose(std::expected<void, Failure> Result) noexcept
            -> void;

        /**
         * @brief 发布原生终态并记录失败原因。
         * @param Reason 原生流终态结果。
         */
        auto MarkNativeTerminal(Failure Reason) noexcept
            -> void;

    private:
        /**
         * @brief 保活活动对象并等待单流退休。
         * @param Owner 按值持有的活动对象。
         * @return 等待结束；成功无值，关闭或排空失败时返回错误。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<StreamAction> Owner)
            -> boost::asio::awaitable<std::expected<void, Failure>>;

        /**
         * @brief 校验并接管流状态。
         * @param State 流状态共享句柄。
         * @return 非空的流状态句柄。
         * @throws std::invalid_argument State 为空。
         */
        [[nodiscard]] static auto RequireState(std::shared_ptr<StreamState> State)
            -> std::shared_ptr<StreamState>;

        /** @brief 流状态共享句柄。 */
        std::shared_ptr<StreamState> State_;
        /** @brief 保活原执行器上下文。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 原执行器上的活动交付器。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer_;
        /** @brief 普通操作的排空屏障。 */
        Prism::Lifecycle::DrainFence Operations_;
        /** @brief 终态观察操作的排空屏障。 */
        Prism::Lifecycle::DrainFence TerminalObservations_;
        /** @brief 关闭动作的排空屏障。 */
        Prism::Lifecycle::DrainFence CloseActions_;
        /** @brief 等待原生流终态的屏障。 */
        Prism::Lifecycle::DrainFence NativeTerminal_;
        /** @brief 首个关闭或原生终态失败。 */
        Prism::Fault::FailState Failure_;
        /** @brief 关闭申请槽位是否已占用。 */
        std::atomic<bool> CloseClaimed_{false};
        /** @brief 关闭是否已受理。 */
        std::atomic<bool> CloseAccepted_{false};
        /** @brief 关闭动作或原生终态是否已交付。 */
        std::atomic<bool> CloseDelivered_{false};
        /** @brief 是否已观察到原生流终态。 */
        std::atomic<bool> NativeTerminalSeen_{false};
    };
} // namespace Prism::Quic::Detail
