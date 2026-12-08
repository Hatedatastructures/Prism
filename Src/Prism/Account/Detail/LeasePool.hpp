/** @file LeasePool.hpp
 * @brief process 共享根账户 lease 槽，准入和归还无分配。
 */
#pragma once
#include <Prism/Account/Binding.hpp>
#include <Prism/Account/Failure.hpp>
#include <Prism/Contracts/Services/AdmissionAuth.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Account::Detail
{
    /** @brief 元数据引用与真实 child 额度分别计数，root封止不能被旧 admission view 绕过。 */
    struct RootLeaseSlot final
    {
        /** @brief Children 中标记根租约已封止的最高位。 */
        static constexpr std::uint64_t ClosedBit = std::uint64_t{1U} << 63U;
        /** @brief 根槽关联的账户绑定；持有至最后元数据引用归还。 */
        std::shared_ptr<const AccountBinding> Binding;
        /** @brief 与根槽关联的账户准入许可。 */
        Prism::Contract::AccountAdmissionPermit Admission;
        /** @brief 所用身份材料的索引，不另存身份字符串。 */
        std::size_t CredentialIndex{0U};
        /** @brief 保活槽及其元数据的引用数。 */
        std::atomic<std::uint64_t> References{0U};
        /** @brief 低位为已附加子项数，最高位表示根槽封止。 */
        std::atomic<std::uint64_t> Children{ClosedBit};
        /** @brief 根槽是否仍持有待归还的连接额度。 */
        std::atomic<bool> Connected{false};
        /** @brief root release封止新child，实际child退出后才归还连接额度。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 尝试为开放的根槽登记一个子项。
         * @return 成功表示已登记；根槽封止返回 Canceled，子项计数耗尽返回账户槽错误。
         */
        [[nodiscard]] auto TryAttachChild() noexcept
            -> std::expected<void, Fault::Failure>;

        /** @brief 归还一个已登记子项；封止后的最后子项触发连接额度归还。 */
        auto DetachChild() noexcept
            -> void;

        /**
         * @brief 读取根槽是否仍允许附加子项。
         * @return 未封止时为 true，已封止时为 false；返回后状态仍可能变化。
         */
        [[nodiscard]] auto Open() const noexcept
            -> bool;

    private:
        /** @brief 至多一次归还根槽持有的连接额度。 */
        auto ReleaseConnection() noexcept
            -> void;
    };

    /** @brief 冷分配槽/位图；共享总容量优先于每账户业务上限。 */
    class LeasePool final
    {
    public:
        /**
         * @brief 冷分配指定数量的根槽及占用位图。
         * @param Capacity 根槽数，范围为 1 至 65536。
         * @note 容量无效时抛出 invalid_argument；分配失败沿调用路径传播。
         */
        explicit LeasePool(const std::size_t Capacity);

        /**
         * @brief 尝试获取空根槽；每个位置字最多进行四次 CAS。
         * @return 成功返回已持有一个元数据引用的槽；容量不足或竞争时返回账户槽错误。
         * @note 返回指针由本池拥有，调用方须保活池并最终归还引用。
         */
        [[nodiscard]] auto TryAcquire() noexcept
            -> std::expected<RootLeaseSlot*, Fault::Failure>;

        /**
         * @brief 为活动根槽增加一个元数据引用。
         * @param Slot 本池已取得且仍有效的非空槽。
         */
        auto Hold(RootLeaseSlot* Slot) noexcept
            -> void;

        /**
         * @brief 归还一个槽引用；最后引用负责封止并清理槽。
         * @param Slot 本池仍有效的槽；空指针无操作，最后引用归还后指针不再由调用者持有。
         */
        auto Release(RootLeaseSlot* Slot) noexcept
            -> void;

    private:
        /**
         * @brief 校验根槽容量。
         * @param Capacity 请求的根槽数。
         * @return 有效时原样返回容量；零或超过 65536 时抛出 invalid_argument。
         */
        [[nodiscard]] static auto CheckedCapacity(const std::size_t Capacity)
            -> std::size_t;
        /** @brief 根槽数量。 */
        const std::size_t Capacity_;
        /** @brief 占用位图的字数。 */
        const std::size_t WordCount_;
        /** @brief 池独占的固定根槽数组。 */
        const std::unique_ptr<RootLeaseSlot[]> Slots_;
        /** @brief 跟踪根槽占用的原子位图。 */
        const std::unique_ptr<std::atomic<std::uint64_t>[]> Words_;
        /** @brief 下次槽扫描的起始位置提示。 */
        std::atomic<std::size_t> Hint_{0U};
    };
} // namespace Prism::Account::Detail
