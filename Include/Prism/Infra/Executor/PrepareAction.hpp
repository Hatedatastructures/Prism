/**
 * @file PrepareAction.hpp
 * @brief 预建关闭动作及原 executor 失败交付保留。
 */
#pragma once
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/execution_context.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <expected>
#include <functional>
#include <memory>

namespace Prism::Executor
{
    /**
     * @brief 预建关闭动作并交由原执行器执行。
     * @details 动作完成不表示 I/O 已排空。
     * @note Submit 和 Await 要求对象已由 shared_ptr 持有。
     */
    class PrepAction final : public ClosingResource, public std::enable_shared_from_this<PrepAction>
    {
        /** @brief 跟随执行上下文关闭状态，标记通知通道是否仍可使用。 */
        class NotificationLifetime final : public boost::asio::execution_context::service
        {
        public:
            /** @brief Asio 执行上下文服务使用的类型标识。 */
            inline static boost::asio::execution_context::id id;
            /**
             * @brief 注册执行上下文通知寿命服务。
             * @param Context 所属执行上下文。
             */
            explicit NotificationLifetime(boost::asio::execution_context& Context);
            /** @brief 上下文关闭时置为 false 的共享标志。 */
            std::shared_ptr<std::atomic<bool>> Active{std::make_shared<std::atomic<bool>>(true)};

        private:
            /** @brief 上下文关闭时停止后续通知。 */
            auto shutdown()
                -> void override;
        };

        /** @brief 持有待交付动作并记录处理器是否执行。 */
        struct Delivery final
        {
            /** @brief 交付期间保活的动作所有者。 */
            std::shared_ptr<PrepAction> Owner;
            /** @brief 处理器是否已执行并返回。 */
            bool Executed{false};
            /**
             * @brief 接收待交付的动作所有者。
             * @param Value 按值接收的共享所有者。
             */
            explicit Delivery(std::shared_ptr<PrepAction> Value);

            /**
             * @brief 移交待交付动作所有者。
             * @param Other 被移交的处理器。
             */
            Delivery(Delivery&& Other) noexcept;

            /** @brief 析构时发布交付状态；未执行时保留动作并记录交付不可用。 */
            ~Delivery();

            /** @brief 执行预建动作并记录处理器已返回。 */
            auto operator()()
                -> void;
        };

    public:
        /** @brief 同步执行并返回结果的关闭动作。 */
        using Action = std::function<std::expected<void, Prism::Fault::Failure>()>;
        /**
         * @brief 接管执行器和关闭动作。
         * @param Reclaimer 非空的原执行器交付 owner。
         * @param Work 同步关闭动作；闭包须拥有资源或其关闭 owner，空动作按成功处理。
         */
        PrepAction(std::shared_ptr<ExecutorReaper> Reclaimer, Action Work);

        /** @brief 释放按需创建的等待信号状态。 */
        ~PrepAction() noexcept override;

        /**
         * @brief 请求交付预建动作；不可投递时由关闭存储保留资源。
         * @return 成功表示已提交、已在队列中或动作已成功；失败返回 Blocked 或动作错误。
         */
        [[nodiscard]] auto Submit()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 读取动作结果。
         * @return 成功表示动作已成功；未完成返回 WouldBlock，不可投递返回 Blocked，
         *         动作失败返回其错误。
         */
        [[nodiscard]] auto Result() const
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 等待本动作执行结果或不可投递；等待期间屏蔽取消。
         * @return 成功表示本动作已执行并成功；不可投递或等待失败返回错误。
         * @details 不等待兄弟动作或根 pending。
         * @note 本方法不提交动作，调用方须先请求提交；不证明处理器已完全退栈。
         */
        [[nodiscard]] auto Await()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return AwaitAction(shared_from_this());
        }

        /** @brief 请求提交动作，不等待交付。 */
        auto RequestRetirement()
            -> void override
        {
            (void)Submit();
        }

        /**
         * @brief 查询关闭动作是否成功完成。
         * @return 成功完成时返回 true，否则返回 false；不表示底层 I/O 已排空。
         * @note 成功标记可能先于交付处理器析构。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_.load();
        }

        /**
         * @brief 查询动作及其交付处理器是否已结束执行。
         * @return 已结束时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsFinished() const noexcept
            -> bool
        {
            return Finished_.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询是否曾记录交付不可用。
         * @return 已记录时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return Unavailable_.load();
        }

    private:
        /** @brief 按需创建的异步等待信号状态。 */
        struct SignalState final
        {
            explicit SignalState(const boost::asio::any_io_executor& Executor);
            boost::asio::experimental::concurrent_channel<void(boost::system::error_code)> Channel;
            std::shared_ptr<std::atomic<bool>> ContextActive;
        };

        /** @brief 确保异步路径已获取上下文与关闭存储句柄。 */
        auto EnsureStorage()
            -> void;

        /** @brief 首次异步等待时延迟创建通知通道。 */
        [[nodiscard]] auto EnsureSignal()
            -> SignalState*;

        /** @brief 通知等待者重新检查动作状态；未创建通知通道或上下文关闭后不发送通知。 */
        auto Notify() noexcept
            -> void;

        /**
         * @brief 屏蔽取消并等待动作执行结果或不可投递。
         * @param Owner 按值保活的动作所有者。
         * @return 动作结果；不可投递或通知等待失败时返回错误。
         */
        static auto AwaitAction(std::shared_ptr<PrepAction> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 执行同步动作并发布结果；成功后释放闭包并按需请求收集。 */
        auto Execute()
            -> void;
        /** @brief 保护延迟初始化上下文与关闭存储的自旋锁。 */
        SpinMutex StorageMutex_{};
        /** @brief 可选的原执行器上下文所有者，用于保活上下文（延迟获取）。 */
        std::shared_ptr<IoContextOwner> Context_;
        /** @brief 保留不可投递动作并收集已退休动作的关闭存储（延迟获取）。 */
        std::shared_ptr<CloseStore> Storage_;
        /** @brief 向原执行器提交动作的所有者。 */
        std::shared_ptr<ExecutorReaper> Reclaimer_;
        /** @brief 等待执行或成功后释放的同步动作。 */
        Action Work_;
        /** @brief 按需创建的等待唤醒状态。 */
        std::atomic<SignalState*> Signal_{nullptr};
        /** @brief 动作执行失败时保存的错误。 */
        Prism::Fault::Failure Failure_{};
        /** @brief 动作是否已返回并发布结果。 */
        std::atomic<bool> Done_{false};
        /** @brief 交付包装析构时是否确认处理器已执行。 */
        std::atomic<bool> Finished_{false};
        /** @brief 交付包装是否仍在队列中或执行中。 */
        std::atomic<bool> Queued_{false};
        /** @brief 动作是否已成功完成。 */
        std::atomic<bool> Retired_{false};
        /** @brief 是否曾记录交付不可用。 */
        std::atomic<bool> Unavailable_{false};
        /** @brief 是否曾保留到关闭存储中。 */
        std::atomic<bool> Retained_{false};
    };
} // namespace Prism::Executor
