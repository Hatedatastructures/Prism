/**
 * @file Lifetime.hpp
 * @brief 配置代次的材料保活与唯一活动预约。
 */
#pragma once
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Foundation
{
    /** @brief 只暴露代次标识；无服务查找或 I/O，由最后一个共享 owner 释放。 */
    class GenerationLifetime
    {
    public:
        /** @brief 销毁代次生命周期接口。 */
        virtual ~GenerationLifetime() = default;

        /**
         * @brief 获取代次标识。
         * @return 该代次的数值标识。
         */
        [[nodiscard]] virtual auto Id() const noexcept
            -> Prism::GenerationId = 0;
    };

    /** @brief 按共享所有权保留代次材料。 */
    using GenerationPin = std::shared_ptr<const GenerationLifetime>;

    class GenerationUseState;

    /**
     * @brief 可移动、不可复制的单次活动预约；仅保活活动计数 owner。
     * @details 取消或半关闭不归还预约。
     */
    class GenerationUseLease final
    {
    public:
        /** @brief 创建不持有预约的空值。 */
        GenerationUseLease() noexcept = default;

        /** @brief 在任意线程归还所持预约，不访问执行器。 */
        ~GenerationUseLease() noexcept;

        /**
         * @brief 禁止复制活动预约。
         * @param 1 被禁止复制的预约。
         */
        GenerationUseLease(const GenerationUseLease&) = delete;

        /**
         * @brief 禁止复制赋值活动预约。
         * @param 1 被禁止复制的预约。
         * @return 此操作已禁用。
         */
        auto operator=(const GenerationUseLease&) -> GenerationUseLease& = delete;

        /**
         * @brief 移动交接预约，不分配或增加活动计数。
         * @param 1 移交预约的对象。
         */
        GenerationUseLease(GenerationUseLease&&) noexcept = default;

        /**
         * @brief 归还当前预约并接收另一预约；自赋值时保持不变。
         * @param Other 移交预约的对象。
         * @return 当前对象。
         */
        auto operator=(GenerationUseLease&& Other) noexcept -> GenerationUseLease&;

        /**
         * @brief 判断是否持有预约。
         * @return 持有预约时返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return Owner_ != nullptr;
        }

    private:
        friend class GenerationUseState;
        /**
         * @brief 接收已增加活动计数的共享 owner。
         * @param Owner 负责归还活动计数的共享状态。
         */
        explicit GenerationUseLease(std::shared_ptr<GenerationUseState> Owner) noexcept;

        /** @brief 归还当前预约并清空 owner；空预约不执行操作。 */
        auto Release() noexcept
            -> void;
        /** @brief 所持活动计数 owner；空指针表示没有预约。 */
        std::shared_ptr<GenerationUseState> Owner_;
    };

    /** @brief 独立代次活动计数，不反向拥有快照、服务或目录。 */
    class GenerationUseState final : public std::enable_shared_from_this<GenerationUseState>
    {
    public:
        /**
         * @brief 原子取得一次活动预约；仅复制已存在的 owner 控制块，不创建 ticket。
         * @return 成功时返回预约，持有者须在实际退栈后释放或移交；已封止、计数额度耗尽或
         *         此状态没有共享 owner 时返回 ResourceUnavailable。
         * @note 同步操作不执行 I/O、取消或关闭，无 executor 要求；CAS 与封止操作互斥。
         */
        [[nodiscard]] auto Acquire() noexcept
            -> std::expected<GenerationUseLease, Prism::Fault::Failure>;

        /**
         * @brief 无活动预约时原子封止新准入。
         * @return 活动数为零并已封止时返回 true；仍有活动预约时返回 false 且不改变准入状态。
         */
        [[nodiscard]] auto CloseAdmissionIfUnused() noexcept
            -> bool;

        /**
         * @brief 查询新预约的准入状态。
         * @return 准入开放时返回 true，否则返回 false。
         */
        [[nodiscard]] auto AdmissionOpen() const noexcept
            -> bool
        {
            return (State_.load(std::memory_order_acquire) & AdmissionClosed) == 0U;
        }

        /**
         * @brief 查询活动预约数。
         * @return 当前原子读取到的预约数。
         */
        [[nodiscard]] auto Outstanding() const noexcept
            -> std::uint64_t
        {
            return State_.load(std::memory_order_acquire) & UseCountMask;
        }

    private:
        friend class GenerationUseLease;
        /** @brief 预约状态中的准入封止位。 */
        static constexpr std::uint64_t AdmissionClosed{std::uint64_t{1} << 63U};
        /** @brief 预约状态中的活动计数掩码。 */
        static constexpr std::uint64_t UseCountMask{AdmissionClosed - 1U};
        /** @brief 归还一次已取得的活动预约。 */
        auto Release() noexcept
            -> void;
        /** @brief 原子保存封止位和活动预约数。 */
        std::atomic<std::uint64_t> State_{0U};
    };

} // namespace Prism::Foundation
