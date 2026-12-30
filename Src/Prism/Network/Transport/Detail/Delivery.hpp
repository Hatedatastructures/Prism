/**
 * @file Delivery.hpp
 * @brief 控制命令在原执行域的交付状态。
 */
#pragma once

#include <Prism/Network/Transport/Detail/IoControl.hpp>

#include <cstddef>
#include <memory>

namespace Prism::Transport::Detail
{
    /** @brief 在控制执行域交付命令并记录返回状态。 */
    struct IoControl::Delivery final
    {
        /** @brief 交付和结算期间保活的控制 owner。 */
        std::shared_ptr<IoControl> Owner;
        /** @brief 待交付的命令槽索引。 */
        std::size_t Index;
        /** @brief 关联的关闭尝试代次。 */
        CloseGeneration Generation{NoCloseGeneration};
        /** @brief 交付函数是否开始执行。 */
        bool Invoked{false};
        /** @brief 底层控制处理器是否实际调用。 */
        bool HandlerInvoked{false};
        /** @brief 底层控制处理是否正常返回。 */
        bool Returned{false};
        /** @brief 控制执行是否报告成功。 */
        bool Succeeded{false};
        /** @brief 本次交付是否仍持有重试活动。 */
        bool Retry{false};

        /**
         * @brief 接管一次命令交付。
         * @param Value 保活控制 owner。
         * @param Request 命令槽、关闭代次和重试标记。
         */
        Delivery(std::shared_ptr<IoControl> Value, DeliveryRequest Request);

        /**
         * @brief 转移交付状态与 owner。
         * @param Other 被移交的交付对象。
         */
        Delivery(Delivery&& Other) noexcept;

        /** @brief 持有重试活动时结束该活动并清除标记。 */
        auto FinishRetry() noexcept
            -> void;

        /** @brief 退栈时结算命令和重试活动，未交付时登记失败。 */
        ~Delivery();

        /** @brief 执行控制命令并发布关闭尝试结果；异常继续传播。 */
        auto operator()()
            -> void;

        /** @brief 结算隔离的交付，必要时记录未知失败。 */
        auto OnQuarantine() noexcept
            -> void;
    };
} // namespace Prism::Transport::Detail
