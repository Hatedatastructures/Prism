/**
 * @file Owner.hpp
 * @brief TLS、Pad 与载体装饰层的活动组合工厂。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>

#include <memory>
#include <vector>

namespace Prism::Transport
{
    namespace Detail
    {
        class ForwardActivity;
    }

    /**
     * @brief 组合父活动及其子活动的退休回执。
     * @param Parent 按值持有的父活动，不能为空。
     * @param Children 按值持有的子活动，每项均不能为空。
     * @return 共享的组合活动；分配失败时抛出异常。
     * @details 父活动退休后才封止并逐个排空子活动。
     * @note 此工厂不发起 I/O、取消或关闭；调用方仍负责资源关闭。
     */
    [[nodiscard]] auto MakeActivityGroup(std::shared_ptr<Contract::TransportAction> Parent,
        std::vector<std::shared_ptr<Contract::TransportAction>> Children)
        -> std::shared_ptr<Contract::TransportAction>;

    /**
     * @brief 保存父子活动及关闭转交后的排空要求。
     * @details 本对象不取消或关闭资源。
     * @note 成功转交 Child 的最终关闭后，调用方须先调用 RequireChildDrain 再排空。
     *       排空后仍须以 IsRetired 核验真实退休；执行器沿用 Parent。
     */
    class ActivityOwner final
    {
    public:
        /**
         * @brief 按值保存父子活动的共享引用。
         * @param Parent 本层活动，不能为空。
         * @param Child 可能转交最终关闭的子活动，不能为空。
         */
        ActivityOwner(std::shared_ptr<Contract::TransportAction> Parent,
            std::shared_ptr<Contract::TransportAction> Child);

        /**
         * @brief 获取组合活动。
         * @return 共享的活动句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Contract::TransportAction>;

        /** @brief 标记最终退休还须等待子活动；此调用不发起关闭或排空。 */
        auto RequireChildDrain() noexcept
            -> void;

    private:
        /** @brief 持有父子活动及关闭转交状态。 */
        std::shared_ptr<Detail::ForwardActivity> State_;
    };
} // namespace Prism::Transport
