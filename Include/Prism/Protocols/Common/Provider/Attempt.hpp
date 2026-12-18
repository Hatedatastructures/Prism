/**
 * @file Attempt.hpp
 * @brief 一个 provider ticket drain attempt 的可并发完成回执。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainAttempt.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Protocols::Detail
{
    namespace Net = boost::asio;

    /** @brief provider root 与 传输 drain 的物理完成回执。 */
    struct ProviderSessionDrainResult final
    {
        /** @brief 所有目标是否已物理退休。 */
        bool Complete{true};
        /** @brief 本轮排空保留的错误。 */
        Prism::Fault::Failure Error{};
    };

    /** @brief 一次 provider drain attempt 的可发布结果。 */
    enum class ProviderDrainState : std::uint8_t
    {
        /** @brief 已物理退休。 */
        Retired,
        /** @brief 尚未退休，可以再次尝试。 */
        Retryable,
        /** @brief 本轮结果包含持久失败。 */
        Failed,
    };

    /** @brief 把物理退休、可重试未完成与持久失败分开交付给所有 waiter。 */
    struct ProviderDrainOutcome final
    {
        /** @brief 本轮退休状态。 */
        ProviderDrainState State{ProviderDrainState::Retryable};
        /** @brief 与状态关联的错误。 */
        Prism::Fault::Failure Cause{};

        /**
         * @brief 创建已退休的结果。
         * @return 无错误的退休结果。
         */
        [[nodiscard]] static auto Retired() noexcept
            -> ProviderDrainOutcome
        {
            return {ProviderDrainState::Retired, {}};
        }

        /**
         * @brief 创建可重试的结果。
         * @param Value 本轮结果的原因。
         * @return 携带指定原因的可重试结果。
         */
        [[nodiscard]] static auto Retryable(Prism::Fault::Failure Value) noexcept
            -> ProviderDrainOutcome
        {
            return {ProviderDrainState::Retryable, Value};
        }

        /**
         * @brief 创建持久失败的结果。
         * @param Value 本轮结果的原因。
         * @return 携带指定原因的失败结果。
         */
        [[nodiscard]] static auto Failed(Prism::Fault::Failure Value) noexcept
            -> ProviderDrainOutcome
        {
            return {ProviderDrainState::Failed, Value};
        }
    };

    /**
     * @brief 判断排空错误是否属于可重试取消。
     * @param Failure 待判断的错误。
     * @return Canceled 或 WouldBlock 时为 true，否则为 false。
     */
    [[nodiscard]] auto IsRetryableProviderDrainFailure(Prism::Fault::Failure Failure) noexcept
        -> bool;

    /**
     * @brief 把一次 attempt 错误与独立物理回执归一成 owner/joiner 共用的结果。
     * @param AttemptFailure 本轮排空结果。
     * @param PhysicallyRetired 资源是否已物理退休。
     * @param DispatchUnavailable 原执行域是否无法接收请求。
     * @return 已退休、可重试或持久失败的结果及其原因。
     * @details 退休后忽略 Canceled 和 WouldBlock。
     * @note 未退休且仍可投递时，Blocked 也可重试。
     */
    [[nodiscard]] auto ClassifyProviderDrainAttempt(Prism::Fault::Failure AttemptFailure,
        bool PhysicallyRetired, bool DispatchUnavailable) noexcept
        -> ProviderDrainOutcome;

    /**
     * @brief 将内部退休状态转换为公开结果。
     * @param Outcome 已退休、可重试或失败结果。
     * @return 已退休时成功；否则返回原因，无错误原因时返回 Blocked。
     */
    [[nodiscard]] auto ProviderRetirementResultOf(const ProviderDrainOutcome& Outcome) noexcept
        -> std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 用后续失败替换成功或可重试的首因。
     * @param[in,out] Primary 当前首因。
     * @param Secondary 后续排空结果。
     */
    auto PreserveProviderDrainFailure(Prism::Fault::Failure& Primary,
        const Prism::Fault::Failure& Secondary) noexcept
        -> void;

    /**
     * @brief 将等待异常转换为排空错误。
     * @param Exception 捕获的异常。
     * @return 系统异常对应的错误；其他异常或空指针返回 Blocked。
     */
    [[nodiscard]] auto ProviderDrainAwaitFailure(const std::exception_ptr& Exception) noexcept
        -> Prism::Fault::Failure;

    /** @brief Provider 排空回执的未发布默认值与等待失败转换策略。 */
    struct ProviderDrainAttemptPolicy final
    {
        /**
         * @brief 构造尚未发布时的默认可重试结果。
         * @return 携带 Blocked 原因的可重试排空结果。
         */
        [[nodiscard]] static auto MakeUnpublished() noexcept
            -> ProviderDrainOutcome
        {
            return ProviderDrainOutcome::Retryable(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        /**
         * @brief 将等待故障转换为可重试的排空结果。
         * @param Cause 等待过程产生的故障。
         * @return 携带原故障原因的可重试排空结果。
         */
        [[nodiscard]] static auto MakeWaitFailure(const Prism::Fault::Failure Cause) noexcept
            -> ProviderDrainOutcome
        {
            return ProviderDrainOutcome::Retryable(Cause);
        }
    };

    /** @brief 单个 ticket drain attempt 的一次性多 waiter 完成信号。 */
    using ProviderSessionDrainAttempt =
        Prism::Lifecycle::DrainAttempt<ProviderDrainOutcome, ProviderDrainAttemptPolicy>;

    /** @brief Provider ticket 的请求握手与 drain 单飞 owner。 */
    class ProviderSessionDrainCoordinator final
    {
    public:
        /** @brief 持有一次排空轮次及其执行者身份。 */
        class DrainTurn final
        {
        public:
            /**
             * @brief 创建一轮排空的持有者或加入者。
             * @param Value 本轮共享回执。
             * @param Owner 为 true 时析构时发布结果。
             * @param ResultValue 当前保存的结果。
             */
            DrainTurn(std::shared_ptr<ProviderSessionDrainAttempt> Value, const bool Owner,
                ProviderSessionDrainAttempt::Result ResultValue) noexcept;

            /**
             * @brief 禁止复制排空轮次。
             * @param 1 被禁止复制的轮次。
             */
            DrainTurn(const DrainTurn&) = delete;

            /**
             * @brief 禁止复制赋值排空轮次。
             * @param 1 被禁止复制的轮次。
             * @return 此重载已删除，不可调用。
             */
            auto operator=(const DrainTurn&) -> DrainTurn& = delete;

            /**
             * @brief 转移回执、结果和发布责任。
             * @param Other 被移交的轮次。
             */
            DrainTurn(DrainTurn&& Other) noexcept;

            /**
             * @brief 禁止移动赋值排空轮次。
             * @param 1 被禁止赋值的轮次。
             * @return 此重载已删除，不可调用。
             */
            auto operator=(DrainTurn&&) noexcept -> DrainTurn& = delete;

            /** @brief 持有发布责任时在析构时发布当前结果。 */
            ~DrainTurn() noexcept;

            /**
             * @brief 查询本轮是否持有发布责任。
             * @return 持有发布责任时为 true，否则为 false。
             */
            [[nodiscard]] auto IsOwner() const noexcept
                -> bool
            {
                return Owner_;
            }

            /**
             * @brief 读取本轮保存的结果。
             * @return 当前结果的副本。
             */
            [[nodiscard]] auto Outcome() const
                -> ProviderSessionDrainAttempt::Result
            {
                return Result_;
            }

            /**
             * @brief 替换本轮保存的结果。
             * @param Value 新的排空结果。
             */
            auto SetResult(ProviderSessionDrainAttempt::Result Value) noexcept
                -> void;

        private:
            /** @brief 有发布责任时发布结果并放弃该责任。 */
            auto Publish() noexcept
                -> void;

            /** @brief 本轮关联的共享回执。 */
            std::shared_ptr<ProviderSessionDrainAttempt> Value_;
            /** @brief 本轮待读取或发布的结果，初值为 Blocked 可重试结果。 */
            ProviderSessionDrainAttempt::Result Result_{ProviderSessionDrainAttempt::Result::Retryable(
                Prism::Fault::Failure{Prism::Fault::Code::Blocked})};
            /** @brief 是否由本轮负责发布结果。 */
            bool Owner_{false};
        };

        /**
         * @brief 记录绑定持有者的关闭请求。
         * @return accept 终态信号已经到达时为 true，否则为 false。
         */
        auto SignalOwnerClose() noexcept
            -> bool;

        /**
         * @brief 记录 accept 事务的终态。
         * @return 已收到持有者关闭或 mux 根退休信号时为 true，否则为 false。
         */
        auto SignalAcceptAttemptComplete() noexcept
            -> bool;

        /**
         * @brief 记录 mux 根的退休请求。
         * @return accept 终态信号已经到达时为 true，否则为 false。
         */
        auto SignalMuxRootRetirement() noexcept
            -> bool;

        /**
         * @brief 加入当前排空尝试或成为新尝试的执行者。
         * @return 执行者轮次或含已有结果的加入者轮次；分配或协程异常时返回错误。
         * @note 等待失败可作为加入者轮次中的可重试结果返回。
         * @details 执行者的 DrainTurn 析构时发布结果。
         * @note 等待期间禁用协程取消。
         */
        [[nodiscard]] auto Acquire()
            -> Net::awaitable<std::expected<DrainTurn, Prism::Fault::Failure>>;

    private:
        /** @brief 绑定持有者关闭请求的状态位。 */
        inline static constexpr std::uint8_t OwnerCloseBit{0x01U};
        /** @brief accept 事务终态的状态位。 */
        inline static constexpr std::uint8_t AcceptAttemptCompleteBit{0x02U};
        /** @brief mux 根退休请求的状态位。 */
        inline static constexpr std::uint8_t MuxRootRetirementBit{0x04U};

        /**
         * @brief 记录一个信号并检查此前的配对信号。
         * @param Bit 本次要记录的状态位。
         * @param TriggerMask 可触发完成的先前状态位掩码。
         * @return 此前已有任一配对状态位时为 true，否则为 false。
         */
        auto Signal(const std::uint8_t Bit, const std::uint8_t TriggerMask) noexcept
            -> bool;

        /** @brief 已记录的关闭、accept 终态和根退休信号。 */
        std::atomic<std::uint8_t> RetirementSignals_{0U};
        /** @brief 当前或最近一次排空尝试的共享回执。 */
        std::atomic<std::shared_ptr<ProviderSessionDrainAttempt>> Current_;
    };
} // namespace Prism::Protocols::Detail
