/** @file DirectTlsByteStream.hpp @brief TLS 密文写 lease 的叶 socket 独占边界。 */
#pragma once

#include <memory>

namespace Prism::Transport
{
    class Reliable;
}

namespace Prism::Transport::Detail
{
    /**
     * @brief 纯字节 lease 把 TLS 密文写直接定向到叶 socket，同时保留 Connector 读路径。
     * @details 调用者必须仍持有产生本对象的 lease；本接口不拥有 socket、I/O 或关闭权。转换后
     *          各已知字节层拒绝常规写，但仍允许常规读和预读终态处理。Close 会撤销空闲 lease，
     *          已开始的直接写完成后再归还活动槽。
     */
    class DirectTlsByteStream
    {
    public:
        virtual ~DirectTlsByteStream() = default;
        [[nodiscard]] virtual auto Leaf() noexcept -> Reliable* = 0;
        /** @brief 把已取得的完整 lease 转换为写专用；失败时调用者必须销毁 lease 并回退 Connector。 */
        [[nodiscard]] virtual auto PrepareWriteOnlyLease() noexcept -> bool = 0;
        /** @brief 在预读及终态均已消化后，把写租约升级为独占双向租约。 */
        [[nodiscard]] virtual auto TryUpgradeToDuplex() noexcept -> bool = 0;
        /** @brief 检查双向租约及其所有子租约是否仍有效。 */
        [[nodiscard]] virtual auto IsDuplexValid() const noexcept -> bool = 0;
        /** @brief 为一次 TLS 操作递归预约各层活动；返回对象释放时各层才可 drain。 */
        [[nodiscard]] virtual auto AcquireOperationLease() -> std::shared_ptr<void> = 0;
    };
} // namespace Prism::Transport::Detail
