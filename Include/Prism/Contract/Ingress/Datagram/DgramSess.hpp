/**
 * @file DgramSess.hpp
 * @brief 协议拥有的数据报会话生命周期。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <expected>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <memory>

namespace Prism::Contract
{
    /**
     * @brief 协议会话拥有控制流与私有数据报 socket，并负责最终关闭。
     * @details 操作在创建会话的 executor 执行。
     */
    class DgramSess
    {
    public:
        /** @brief 销毁数据报会话。 */
        virtual ~DgramSess() = default;

        /**
         * @brief 取得 Run、pump、deadline 与 completion 的真实退栈能力。
         * @return 非空的活动 owner；须固定其原 executor。
         */
        [[nodiscard]] virtual auto Activity() const
            -> std::shared_ptr<Prism::Contract::CarrAct> = 0;

        /**
         * @brief 运行唯一的数据报泵，并等待自身 I/O 与所有子操作真实退栈。
         * @return 等待结束后，成功表示协议正常结束且子操作成功。取消返回 Canceled，
         *         可用 operation_aborted/native identity 随首因保留。
         * @note 只允许调用一次；调用方须持有 owner 直到完成。
         */
        [[nodiscard]] virtual auto Run()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;

        /** @brief 显式取消解析和 I/O；Run 保留取消结果。 */
        virtual auto Cancel() noexcept
            -> void = 0;

        /**
         * @brief 幂等结束会话，必要时取消底层等待以唤醒 I/O。
         * @note 不能仅因唤醒把 Run 记为显式取消；数据报无半关闭。
         */
        virtual auto Close() noexcept
            -> void = 0;
    };
}
