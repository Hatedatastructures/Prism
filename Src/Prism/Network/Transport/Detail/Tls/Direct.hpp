/**
 * @file Direct.hpp
 * @brief TLS 密文写 lease 的叶 socket 独占边界。
 */
#pragma once

#include <memory>

namespace Prism::Transport
{
    class Reliable;
}

namespace Prism::Transport::Detail
{
    /**
     * @brief 将 TLS 密文写入定向到叶 socket 的借用接口。
     * @details 调用方须保活产生本接口的租约。
     * @note 本接口不取得 socket 或关闭权；读取仍可走 Connector。
     */
    class TlsDirect
    {
    public:
        /** @brief 销毁借用接口。 */
        virtual ~TlsDirect() = default;

        /**
         * @brief 获取底层可靠载体。
         * @return 借用的叶载体指针；不可用时为空。
         */
        [[nodiscard]] virtual auto Leaf() noexcept
            -> Reliable* = 0;

        /**
         * @brief 将完整租约转换为写专用租约。
         * @return 转换成功时为 true，否则为 false。
         * @details 失败时须销毁租约并回退普通载体。
         */
        [[nodiscard]] virtual auto PrepareWriteOnlyLease() noexcept
            -> bool = 0;

        /**
         * @brief 尝试将写租约升级为双向租约。
         * @return 升级成功时为 true，否则为 false。
         * @note 成功后各层持有活动预约，撤销或租约销毁时归还。
         */
        [[nodiscard]] virtual auto TryUpgradeToDuplex() noexcept
            -> bool = 0;

        /**
         * @brief 检查双向租约及子租约是否仍有效。
         * @return 均有效时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto IsDuplexValid() const noexcept
            -> bool = 0;

        /**
         * @brief 为一次 TLS 操作预约相关层的活动。
         * @return 成功时返回持有预约的对象，无法预约时为空。
         */
        [[nodiscard]] virtual auto AcquireOperationLease()
            -> std::shared_ptr<void> = 0;

        /**
         * @brief 在已固定的双向租约上零分配登记一次直通操作计数。
         * @return 双向租约有效且叶直通计数登记成功时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto TryBeginDuplexOperation() noexcept
            -> bool = 0;

        /** @brief 归还一次由 TryBeginDuplexOperation 登记的叶直通操作计数。 */
        virtual auto EndDuplexOperation() noexcept
            -> void = 0;
    };
} // namespace Prism::Transport::Detail
