/**
 * @file RetirementAck.hpp
 * @brief 任务退休信号及并发等待回执。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <vector>

namespace Prism::Lifecycle
{
    namespace Net = boost::asio;

    /**
     * @brief 保存可并发等待的任务退休信号。
     * @note 发布者负责确认退休条件；回执本身不关闭任务使用的外部资源。
     */
    class RetirementAck final : public std::enable_shared_from_this<RetirementAck>
    {
        /** @brief 单个退休回执等待者。 */
        struct Waiter;
        /** @brief 通过弱引用保存等待者的列表。 */
        using WaiterList = std::vector<std::weak_ptr<Waiter>>;

    public:
        /** @brief 创建未发布的任务退休回执。 */
        RetirementAck() = default;

        /** @brief 释放回执持有的等待者列表。 */
        ~RetirementAck();

        /**
         * @brief 禁止复制退休回执。
         * @param 1 被禁止复制的回执。
         */
        RetirementAck(const RetirementAck&) = delete;

        /**
         * @brief 禁止复制赋值退休回执。
         * @param 1 被禁止复制的回执。
         * @return 此操作已禁用。
         */
        auto operator=(const RetirementAck&) -> RetirementAck& = delete;

        /**
         * @brief 在调用方执行器等待任务退休回执。
         * @return 等待结束后成功表示回执已发布；非共享所有权返回 InvalidArgument，资源不足或等待失败返回错误。
         * @details 等待期间禁用取消。
         * @note 调用时获取共享 owner 并保活至等待结束；最多登记 64 个活动等待者。
         */
        [[nodiscard]] auto WaitAsync()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 标记回执已发布并通知已登记的等待者；重复调用不再广播。 */
        auto Publish() noexcept
            -> void;

    private:
        /**
         * @brief 创建立即交付错误的等待操作。
         * @param Failure 要交付的错误。
         * @return 等待后返回指定错误。
         */
        [[nodiscard]] static auto Failed(Prism::Fault::Failure Failure)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 保活回执并等待其发布。
         * @param Self 等待期间持有的回执。
         * @return 回执已发布时成功，创建或等待通知失败时返回错误。
         */
        [[nodiscard]] static auto WaitAsyncPinned(std::shared_ptr<RetirementAck> Self)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 将等待者加入有界通知列表。
         * @param Value 要登记的等待者。
         * @return 成功表示等待者已登记；容量耗尽或分配失败返回 ResourceUnavailable。
         */
        [[nodiscard]] auto RegisterWaiter(const std::shared_ptr<Waiter>& Value)
            -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 是否已经发布退休回执。 */
        std::atomic<bool> Retired_{false};
        /** @brief 通过弱引用保存的并发等待者快照。 */
        std::atomic<std::shared_ptr<const WaiterList>> Waiters_;
    };
} // namespace Prism::Lifecycle
