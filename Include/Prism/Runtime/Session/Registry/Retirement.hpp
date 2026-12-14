/**
 * @file Retirement.hpp
 * @brief 管理 Session Registry 的真实 owner 退休回执。
 */
#pragma once

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Runtime::Detail
{

    /** @brief 保存注册会话的控制与退休状态。 */
    struct SessionRegistryEntry final
    {
        /** @brief 向单个退休等待者发送通知的并发通道。 */
        using RetirementSignal =
            boost::asio::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 保存等待会话退休的通知通道及后继等待者。 */
        struct RetirementWaiter final
        {
            /**
             * @brief 在指定执行器上创建容量为一的退休通知通道。
             * @param ExecutorValue 按值接收并移入通道的执行器。
             */
            explicit RetirementWaiter(boost::asio::any_io_executor ExecutorValue);

            /** @brief 接收本等待者的退休通知或通道错误。 */
            RetirementSignal Signal;
            /** @brief 已登记等待者链中的下一个节点。 */
            std::shared_ptr<RetirementWaiter> Next;
        };

        /**
         * @brief 接管控制器句柄和退休通知执行器。
         * @param ControlValue 按值接收并持有的会话控制器。
         * @param ExecutorValue 按值接收并保存的退休通知执行器。
         */
        SessionRegistryEntry(std::shared_ptr<SessionControl> ControlValue,
            boost::asio::any_io_executor ExecutorValue);

        /** @brief 记录是否已逻辑删除；此标志本身不代表收到退休回执。 */
        std::atomic<bool> Removed{false};
        /** @brief 注册是否已提交发布；逻辑删除后该标志仍可为真。 */
        std::atomic<bool> RegistrationPublished{false};
        /** @brief 是否已计入注册表活动会话计数。 */
        std::atomic<bool> CountedActive{false};
        /** @brief 退休回执是否已发布；等待者通知可能仍在进行。 */
        std::atomic<bool> RetirementAcknowledged{false};
        /** @brief 是否曾登记退休等待者，避免无等待者时争用原子指针锁。 */
        std::atomic<bool> HasRetirementWaiters{false};
        /** @brief 注册表持有的控制器句柄，逻辑删除路径会将其清空。 */
        Prism::Executor::SpinSharedPtr<SessionControl> Control;
        /** @brief 创建退休等待通道所用的会话控制器执行器。 */
        boost::asio::any_io_executor RetirementExecutor;
        /** @brief 通过原子链表登记、等待退休回执的节点。 */
        std::atomic<std::shared_ptr<RetirementWaiter>> RetirementWaiters;
        /** @brief 退休通知或关闭等待通道期间记录的失败。 */
        Prism::Fault::FailState RetirementFailure;
    };

    /** @brief 将逻辑移除与真实 owner 退栈回执分开管理。 */
    class Retirement final
    {
    public:
        /**
         * @brief 为已发布注册确认退休并通知等待者；空条目或未发布注册不操作。
         * @param Entry 同步借用的注册条目；调用方先完成逻辑删除。
         */
        static auto AcknowledgeRetirement(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
            -> void;

        /**
         * @brief 为未发布注册的回滚确认退休并通知等待者；空条目或已发布注册不操作。
         * @param Entry 同步借用的注册条目；调用方先完成逻辑删除。
         */
        static auto AcknowledgeRejectedRegistration(
            const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
            -> void;

        /**
         * @brief 等待注册退休回执，不主动请求取消或排空。
         * @param Entry 借用的共享句柄；调用方须保持句柄有效且不变，直到协程结束。
         * @return 已逻辑删除且收到回执、无已记录失败时成功；空句柄、等待者分配或接收失败时返回错误。
         * @note 发布回执前须先逻辑删除；通道使用条目的执行器，取消可通过接收错误返回。
         *       回执先于逐个通知发布，成功不保证其他等待者已收到通知。
         */
        [[nodiscard]] static auto AwaitRetirement(const std::shared_ptr<SessionRegistryEntry>& Entry)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 首次发布退休回执并通知已登记的等待者；重复发布不操作。
         * @param Entry 同步借用的非空注册条目。
         */
        static auto PublishRetirementReceipt(const std::shared_ptr<SessionRegistryEntry>& Entry) noexcept
            -> void;

        /**
         * @brief 读取退休回执和通知失败状态。
         * @param Entry 同步借用的非空注册条目。
         * @return 有记录的失败时返回该错误；已删除且已确认时成功，否则返回 Blocked。
         */
        [[nodiscard]] static auto RetirementResult(const std::shared_ptr<SessionRegistryEntry>& Entry)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 尝试记录退休通知期间的失败。
         * @param Entry 同步借用的非空注册条目。
         * @param Failure 要记录的失败值。
         */
        static auto RecordFailure(const std::shared_ptr<SessionRegistryEntry>& Entry,
            Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 向等待者发送退休通知；发送失败时记录错误并关闭通道。
         * @param Entry 同步借用的非空注册条目，接收通知失败状态。
         * @param Waiter 同步借用的非空等待者。
         */
        static auto NotifyWaiter(const std::shared_ptr<SessionRegistryEntry>& Entry,
            const std::shared_ptr<SessionRegistryEntry::RetirementWaiter>& Waiter) noexcept
            -> void;

        /**
         * @brief 关闭等待者通道，并记录关闭期间的异常。
         * @param Entry 同步借用的非空注册条目，接收关闭失败状态。
         * @param Waiter 同步借用的非空等待者。
         */
        static auto CloseWaiter(const std::shared_ptr<SessionRegistryEntry>& Entry,
            const std::shared_ptr<SessionRegistryEntry::RetirementWaiter>& Waiter) noexcept
            -> void;
    };

} // namespace Prism::Runtime::Detail
