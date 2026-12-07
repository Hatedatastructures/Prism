/**
 * @file TransportAction.hpp
 * @brief 载体真实异步操作的封止、执行域与退栈契约。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <expected>

namespace Prism::Contract
{
    /**
     * @brief 由实际 owner 提供的操作封止和排空能力。
     * @details 最终关闭权仍由载体 owner 持有。
     * @note 准入成功即预约，直至最后的回调或协程退栈才归还；调用者须保活本能力至 Drain 返回。
     *       实现须保活实际 executor/context；此能力不执行写半关闭。
     */
    class TransportAction
    {
    public:
        /** @brief 销毁载体活动接口。 */
        virtual ~TransportAction() = default;

        /** @brief 封止后续操作准入；不分配、不投递，不提前归还已有预约。 */
        virtual auto Seal() noexcept
            -> void = 0;

        /**
         * @brief 读取准入时已固定的真实执行域。
         * @return 实际操作所用的执行器句柄。
         */
        [[nodiscard]] virtual auto Executor() const
            -> boost::asio::any_io_executor = 0;

        /**
         * @brief 独立读取本 owner 的真实物理退休回执，不执行关闭或重试。
         * @return 准入已封止、所有预约与 completion 已退栈且所属关闭责任完成才为真。
         * @note 历史业务 Failure 不改变真实完成事实；未知交付、blocked 或仍在途必须为假。
         *       仅拥有 Run 预约的实现只证明该 Run 退栈，不能据此推断借用 socket 关闭。
         */
        [[nodiscard]] virtual auto IsRetired() const noexcept
            -> bool = 0;

        /**
         * @brief 等待已预约的实际操作及完成通知退栈。
         * @return 等待后成功无值；取消、不可交付或资源仍在途时返回错误。
         * @note 实现必须采用取消值结果；失败继续保留实际 owner，不提供默认成功。
         *       成功不单独证明最终物理退休，须另查 IsRetired。
         */
        [[nodiscard]] virtual auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };
} // namespace Prism::Contract
