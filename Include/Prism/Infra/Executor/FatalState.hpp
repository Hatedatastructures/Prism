/**
 * @file FatalState.hpp
 * @brief 原 execution_context 的不可恢复异常源和线程入口通知。
 */
#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/execution/context.hpp>
#include <boost/asio/execution_context.hpp>
#include <boost/asio/io_context.hpp>

#include <atomic>
#include <exception>
#include <memory>

namespace Prism::Executor
{
    namespace Net = boost::asio;
    class FatalContext;

    /**
     * @brief 保存首个原始异常，供线程或进程入口读取。
     * @details 异常不转换为业务结果或在完成回调中重抛。
     */
    class FatalState final
    {
    public:
        /**
         * @brief 在冷装配阶段获取执行上下文的异常源。
         * @param Executor 关联上下文的执行器。
         * @return 与上下文服务关联的异常源。
         */
        [[nodiscard]] static auto For(const Net::any_io_executor& Executor)
            -> std::shared_ptr<FatalState>;

        /**
         * @brief 绑定线程入口的上下文；须在 run 前调用。
         * @param Context 调用方保活至真实 Drain 的上下文；服务关闭时解除借用。
         * @return 绑定的异常源。
         */
        [[nodiscard]] static auto Bind(Net::io_context& Context)
            -> std::shared_ptr<FatalState>;

        /**
         * @brief 无分配地发布首个非空异常并停止已绑定的上下文。
         * @param Error 要保留的原始异常；空值被忽略。
         * @details 未绑定时尝试登记进程异常源。
         */
        auto Publish(std::exception_ptr Error) noexcept
            -> void;

        /**
         * @brief 检查首个异常是否已发布。
         * @return 已发布时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasFailure() const noexcept
            -> bool
        {
            return Ready_.load(std::memory_order_acquire);
        }

        /**
         * @brief 获取已发布的原始异常。
         * @return 已发布时返回异常指针副本；尚未发布时返回空指针。
         * @note 供线程或进程入口读取。
         */
        [[nodiscard]] auto Error() const noexcept
            -> std::exception_ptr
        {
            if (!HasFailure())
                return {};
            return Error_;
        }

        /**
         * @brief 获取未绑定上下文时登记的异常源。
         * @return 已登记时返回共享 owner；没有时返回空指针。
         */
        [[nodiscard]] static auto ProcessPending() noexcept
            -> std::shared_ptr<FatalState>
        {
            return ProcessPending_.load(std::memory_order_acquire);
        }

    private:
        friend class FatalContext;
        /** @brief 解除对原执行上下文的借用。 */
        auto Detach() noexcept
            -> void;
        /** @brief 进程范围内首次登记的未绑定异常源。 */
        inline static std::atomic<std::shared_ptr<FatalState>> ProcessPending_;
        /** @brief 服务创建时绑定的自身弱引用。 */
        std::weak_ptr<FatalState> Self_;
        /** @brief 需在异常发布时停止的上下文；未绑定时为空。 */
        std::atomic<Net::io_context*> Origin_{nullptr};
        /** @brief 首个非空异常的写入权是否已被取得。 */
        std::atomic<bool> Claimed_{false};
        /** @brief 异常值是否已经发布并可供读取。 */
        std::atomic<bool> Ready_{false};
        /** @brief 首个被接收的原始异常。 */
        std::exception_ptr Error_;
    };

    /** @brief 真实context的冷服务，仅关联fatal source，不查找协议或应用服务。 */
    class FatalContext final : public Net::execution_context::service
    {
    public:
        /** @brief Asio 服务类型标识。 */
        inline static Net::execution_context::id id;
        /**
         * @brief 创建上下文的异常源服务。
         * @param Context 所属执行上下文。
         */
        explicit FatalContext(Net::execution_context& Context);
        /** @brief 服务持有的异常源。 */
        std::shared_ptr<FatalState> State;

    private:
        /** @brief 解除异常源对上下文的借用。 */
        auto shutdown()
            -> void override;
    };
} // namespace Prism::Executor
