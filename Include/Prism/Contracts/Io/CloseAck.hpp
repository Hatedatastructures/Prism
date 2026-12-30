/**
 * @file CloseAck.hpp
 * @brief 装饰载体的独立真实关闭回执 owner。
 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>

namespace Prism::Contract
{
    /**
     * @brief 载体关闭控制的独立回执。
     * @details 最终关闭仍由底层载体 owner 负责。
     * @note 关闭 owner 持有回执至相关活动退栈；回执不执行底层关闭或写半关闭。
     */
    class TransportCloseAck
    {
    public:
        /** @brief 销毁关闭回执接口。 */
        virtual ~TransportCloseAck() = default;

        /**
         * @brief 等待关闭派发尝试的实现结果。
         * @return 默认实现立即成功；重写实现可等待派发终态并返回错误。
         * @details 成功不表示物理关闭或排空完成。
         */
        [[nodiscard]] virtual auto AwaitCloseDispatch()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 在底层真实关闭和排空后通知外部关闭事实。
         * @details 本方法不执行底层关闭。
         */
        virtual auto ConfirmExternalClose() noexcept
            -> void = 0;

        /**
         * @brief 等待本层活动与控制预约排空。
         * @return 等待后成功无值；活动或历史失败时返回错误。
         * @details 成功不单独证明底层物理关闭。
         */
        [[nodiscard]] virtual auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };
} // namespace Prism::Contract
