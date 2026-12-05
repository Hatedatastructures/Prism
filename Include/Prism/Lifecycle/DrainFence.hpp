/** @file DrainFence.hpp @brief 真实计数与显式失败的可等待屏障。 */
#pragma once

#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Lifecycle
{
    namespace Net = boost::asio;

    /**
     * @brief 为通知执行器绑定排空通知许可。
     * @param Executor 通知通道的执行器；调用方负责保活其执行上下文。
     * @return 初始为 true 的共享标志；上下文开始关闭时变为 false，不代表排空完成。
     * @details 须在通知通道构造后调用。
     * @note 按此顺序注册可使许可服务先于通道关闭；标志不延长上下文寿命。
     *       服务绑定或分配失败时异常向调用方传播。
     */
    [[nodiscard]] auto BindDrainNotification(const Net::any_io_executor& Executor)
        -> std::shared_ptr<const std::atomic<bool>>;

    /**
     * @brief 跟踪活动预约，并允许等待计数归零。
     * @details Enter 和 Leave 可跨线程调用。
     * @note 阻断或等待失败不会清零活动计数；资源关闭由实际 owner 负责。
     *       持有预约时，调用方须保持屏障有效。
     */
    class DrainFence final
    {
        /** @brief 活动计数与等待通知的共享状态。 */
        struct State;

    public:
        /**
         * @brief 创建使用指定执行域通知等待者的屏障。
         * @param Value 非空的执行器回收对象；屏障共享持有它。
         */
        explicit DrainFence(std::shared_ptr<Prism::Executor::ExecReaper> Value);

        /** @brief 释放屏障对共享状态的持有。 */
        ~DrainFence();

        /**
         * @brief 禁止复制屏障。
         * @param 1 被禁止复制的屏障。
         */
        DrainFence(const DrainFence&) = delete;

        /**
         * @brief 禁止复制赋值屏障。
         * @param 1 被禁止复制的屏障。
         * @return 此操作已禁用。
         */
        auto operator=(const DrainFence&)
            -> DrainFence& = delete;

        /**
         * @brief 尝试登记一个活动预约。
         * @return 登记成功返回 true；屏障已封止或阻断时返回 false。
         * @note 成功后须由调用方或预约对象恰好归还一次。
         */
        [[nodiscard]] auto Enter() noexcept
            -> bool;

        /** @brief 归还一个活动预约；计数归零时通知等待者。 */
        auto Leave() noexcept
            -> void;

        /** @brief 停止接受新预约；已有预约仍须归还。 */
        auto Seal() noexcept
            -> void;

        /** @brief 阻断新预约并通知等待者；不清除已有计数。 */
        auto Block() noexcept
            -> void;

        /**
         * @brief 查询准入是否已封止。
         * @return 已封止返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsSealed() const noexcept
            -> bool;

        /**
         * @brief 查询当前活动预约数。
         * @return 读取时尚未归还的预约数。
         */
        [[nodiscard]] auto Active() const noexcept
            -> std::size_t;

        /**
         * @brief 查询排空是否已阻断。
         * @return 已阻断返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsBlocked() const noexcept
            -> bool;

        /**
         * @brief 等待活动预约归零。
         * @return 成功表示观察到计数为零；阻断、执行域不可投递或等待失败时返回错误。
         * @note 若需阻止新预约，调用方应先封止准入；本操作不负责关闭资源。
         *       等待被取消可返回等待错误，已登记的活动预约仍须归还。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 持有状态并等待活动预约归零。
         * @param Value 等待期间共享持有的屏障状态。
         * @return 成功表示观察到计数为零，阻断或等待失败时返回错误。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Value)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 与等待协程共享的屏障状态。 */
        std::shared_ptr<State> State_;
    };

    /**
     * @brief 接管一次成功准入，并在析构时归还计数。
     * @details 预约持有期间屏障必须保持有效。
     * @note 转移或调用 Transfer 后，原预约不再归还计数。
     */
    class DrainReservation final
    {
    public:
        /**
         * @brief 接管一次已成功的屏障准入。
         * @param Barrier 已成功调用 Enter 的屏障。
         */
        explicit DrainReservation(DrainFence& Barrier);

        /**
         * @brief 转移另一预约的归还责任。
         * @param Other 转移后不再持有预约的对象。
         */
        DrainReservation(DrainReservation&& Other) noexcept;

        /**
         * @brief 禁止复制预约。
         * @param 1 被禁止复制的预约。
         */
        DrainReservation(const DrainReservation&) = delete;

        /** @brief 若仍持有预约，则向屏障归还一次。 */
        ~DrainReservation();

        /** @brief 移交归还责任，当前对象之后不再归还。 */
        auto Transfer() noexcept
            -> void;

    private:
        /** @brief 借用的屏障；已转移时为空。 */
        DrainFence* Barrier_;
    };
} // namespace Prism::Lifecycle
