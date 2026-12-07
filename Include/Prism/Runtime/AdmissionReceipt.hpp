/**
 * @file AdmissionReceipt.hpp
 * @brief worker 对 listener 连接准入的排空回执。
 */

#pragma once

#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <atomic>
#include <memory>

namespace Prism::Runtime
{

    class Worker;

    /**
     * @brief 绑定单一 WorkerId 和 Generation 的 listener 准入回执。
     * @details 须保留到载体和会话真实退休。
     */
    class AdmissionReceipt final
    {
    public:
        /**
         * @brief 禁止复制准入回执。
         * @param 1 被禁止复制的回执。
         */
        AdmissionReceipt(const AdmissionReceipt&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的回执。
         * @return 此操作已禁用。
         */
        auto operator=(const AdmissionReceipt&) -> AdmissionReceipt& = delete;

        /** @brief 归还尚未移交或释放的准入预约。 */
        ~AdmissionReceipt() noexcept;

        /**
         * @brief 在预约未移交或真实 owner 退栈后，至多归还一次。
         * @note 屏障已阻断时仍归还预约，但阻断状态不会因此解除。
         */
        auto Release() noexcept
            -> void;

        /**
         * @brief 把 传输 关闭失败传播到本 Worker 的 admission drain。
         * @note 阻断共享屏障并通知等待者，不会自动归还本预约。
         */
        auto Block() noexcept
            -> void;

        /**
         * @brief 查询准入所属的工作线程。
         * @return 回执绑定的工作线程标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> Prism::WorkerId
        {
            return Id_;
        }

        /**
         * @brief 查询准入所属的配置代次。
         * @return 回执绑定的代次标识。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId
        {
            return Generation_;
        }

    private:
        friend class Worker;

        /**
         * @brief 接管已经进入排空屏障的准入预约。
         * @param Fence 保留屏障的共享句柄。
         * @param Id 预约所属的工作线程标识。
         * @param Generation 预约所属的配置代次。
         */
        AdmissionReceipt(std::shared_ptr<Prism::Lifecycle::DrainFence> Fence, Prism::WorkerId Id,
            Prism::GenerationId Generation) noexcept;

        /** @brief 在预约移交给另一回执后禁止本回执归还屏障。 */
        auto Disarm() noexcept
            -> void;

        /** @brief 工作线程准入使用的排空屏障。 */
        std::shared_ptr<Prism::Lifecycle::DrainFence> Fence_;
        /** @brief 预约所属的工作线程标识。 */
        Prism::WorkerId Id_{};
        /** @brief 预约所属的配置代次。 */
        Prism::GenerationId Generation_{};
        /** @brief 预约是否已经归还或移交。 */
        std::atomic<bool> Released_{false};
    };

} // namespace Prism::Runtime
