/** @file CancelTree.hpp @brief 绑定单一 executor 的侵入式取消树。 */
#pragma once

#include <Prism/Foundation/Executor/ExecReaper.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/cancellation_signal.hpp>

#include <atomic>
#include <memory>

namespace Prism::Lifecycle
{
    namespace Net = boost::asio;

    /** @brief 在绑定 executor 收到一次取消通知；取消观察者不拥有任务或资源。 */
    class CancellationObserver
    {
    public:
        /** @brief 销毁取消观察者接口。 */
        virtual ~CancellationObserver() = default;

        /** @brief signal 在绑定 executor 发出时调用；hook 只请求 task 行为，不关闭资源。 */
        virtual auto OnCancellation()
            -> void = 0;
    };

    /**
     * @brief 绑定单一 executor 的层级取消状态与信号 owner。
     * @details 本对象不拥有外部执行上下文。
     */
    class CancelTree final
    {
        /** @brief 取消树节点的共享状态。 */
        struct State;
        /**
         * @brief 接管已创建的取消树节点状态。
         * @param Value 子域使用的共享状态。
         */
        explicit CancelTree(std::shared_ptr<State> Value);

    public:
        /**
         * @brief 为 executor 建立取消域；未提供 Reclaimer 时创建绑定该 executor 的交付 owner。
         * @param Executor 取消 hook 与信号所属的原 executor。
         * @param Reclaimer 可共享的交付 owner；空值时由本域创建。
         * @note 调用者仍负责保持 executor/context 存活到所有任务与资源真实退栈。
         */
        explicit CancelTree(Net::any_io_executor Executor,
                                    std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer = {});

        /** @brief 将本节点标记为脱离父树。 */
        ~CancelTree();

        /**
         * @brief 禁止复制取消域。
         * @param 1 被禁止复制的取消域。
         */
        CancelTree(const CancelTree&) = delete;

        /**
         * @brief 禁止复制赋值取消域。
         * @param 1 被禁止复制的取消域。
         * @return 此操作已禁用。
         */
        auto operator=(const CancelTree&)
            -> CancelTree& = delete;

        /**
         * @brief 创建并接管独立子节点；链接在绑定 executor 执行，取消可先于链接发布。
         * @return 子域 shared owner；链接交付失败时子域报告 DispatchBlocked，不抛 typed Failure。
         * @note 调用方拥有返回的子域；析构只 Detach，不代替任务取消或资源关闭。
         */
        [[nodiscard]] auto CreateChild()
            -> std::shared_ptr<CancelTree>;

        /**
         * @brief 标记本节点脱离父树；父域下次在绑定 executor 遍历时移除。
         * @details 不取消任务或关闭资源。
         */
        auto Detach() noexcept
            -> void;

        /**
         * @brief 跨线程记录并投递取消；signal 与 observer hook 只在绑定 executor 执行。
         * @return true 表示本次已尝试投递 Emit，投递失败时仍为 true 且 IsDispatchBlocked 为 true；
         *         false 仅表示请求已记录且取消已实际发出。true 不代表 hook 已运行或资源已退休。
         * @note 取消只唤醒操作；owner 仍须处理 drain 与最终关闭。
         */
        [[nodiscard]] auto Cancel()
            -> bool;

        /**
         * @brief 安装任务取消观察者的 weak 引用。
         * @param Observer 借用的弱引用；需要收到通知时由调用方保活观察者。
         * @note 替换观察者不发信号；收到取消通知的 hook 在绑定 executor 执行。
         */
        auto Observe(std::weak_ptr<CancellationObserver> Observer) noexcept
            -> void;

        /** @brief 只记录本域的取消请求，不投递信号或通知观察者。 */
        auto RequestCancellation() noexcept
            -> void;

        /**
         * @brief 查询本域是否已开始发出取消。
         * @return Emit 已开始时返回 true，否则返回 false。
         * @details 不表示通知或资源退休已完成。
         */
        [[nodiscard]] auto IsCancelled() const noexcept
            -> bool;

        /**
         * @brief 查询本域及仍存活的祖先是否记录取消请求。
         * @return 有请求时返回 true，否则返回 false。
         * @details 不表示取消通知已交付。
         */
        [[nodiscard]] auto IsCancellationRequested() const noexcept
            -> bool;

        /**
         * @brief 查询取消域是否无法继续交付。
         * @return 本域阻断或交付 owner 不可派发时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchBlocked() const noexcept
            -> bool;

        /**
         * @brief 获取绑定执行域的取消槽。
         * @return 借用本域信号的槽，不能超过信号的生命周期。
         */
        [[nodiscard]] auto Slot() noexcept
            -> Net::cancellation_slot;

        /**
         * @brief 获取绑定的执行器。
         * @return 执行器句柄；调用方负责保持其上下文存活。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor;

        /**
         * @brief 获取原执行域的交付 owner。
         * @return 共享指针的借用引用，引用有效期不超过本域。
         */
        [[nodiscard]] auto Reclaimer() const
            -> const std::shared_ptr<Prism::Executor::ExecReaper>&;

    private:
        /** @brief 本域的取消状态及树节点。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Lifecycle
