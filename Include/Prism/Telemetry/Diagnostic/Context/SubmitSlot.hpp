/** @file SubmitSlot.hpp
 * @brief facade 的单原子封止、活动预约和安装 epoch 合同。
 */
#pragma once
#include <Prism/Telemetry/Diagnostic/Context/SubmitRequest.hpp>

#include <atomic>
#include <cstdint>
#include <expected>

namespace Prism::Diagnose::Detail
{
    /** @brief 后台接收一次诊断提交的回调类型。 */
    using SubmissionFunction = SubmitAck (*)(void*, const SubmitRequest&) noexcept;
    /** @brief 从后台捕获当前诊断上下文的回调类型。 */
    using CurrentContextFunction = LogContext (*)(void*) noexcept;

    /** @brief 关闭位、活动数和 epoch 是一份原子准入事实。 */
    struct SubmitSlot final
    {
        /** @brief 准入状态中的封止位。 */
        static constexpr std::uint64_t ClosedBit = std::uint64_t{1U} << 63U;
        /** @brief 准入状态中活动预约计数的掩码。 */
        static constexpr std::uint64_t ActiveMask = UINT32_MAX;
        /** @brief 准入状态中安装代次的掩码。 */
        static constexpr std::uint64_t EpochMask = std::uint64_t{0x7FFFFFFFU} << 32U;
        /** @brief 合并保存封止位、代次和活动预约数的原子状态。 */
        alignas(64) std::atomic<std::uint64_t> Admission{ClosedBit};
        /** @brief 当前安装的后台所有者；为空表示没有已登记所有者。 */
        alignas(64) std::atomic<void*> Owner{nullptr};
        /** @brief 当前安装的同步提交回调。 */
        std::atomic<SubmissionFunction> Submit{nullptr};
        /** @brief 当前安装的上下文捕获回调。 */
        std::atomic<CurrentContextFunction> CaptureContext{nullptr};
        /** @brief 无上下文日志使用的默认级别阈值。 */
        std::atomic<std::uint8_t> Level{static_cast<std::uint8_t>(LogLevel::Info)};
        /** @brief 进程范围内格式化失败的累计次数。 */
        alignas(64) std::atomic<std::uint64_t> FormatFailures{0U};
        /** @brief 进程范围内提交预约竞争被拒绝的累计次数。 */
        std::atomic<std::uint64_t> AdmissionFailures{0U};
    };

    /** @brief 只标识实际安装，不转移 backend 的最终关闭责任。 */
    struct SubmissionRegistration final
    {
        /** @brief 此次安装登记的后台所有者身份。 */
        void* Owner{nullptr};
        /** @brief 此次安装的代次；零表示无有效登记。 */
        std::uint32_t Epoch{0U};
    };

    /** @brief 完整 facade backend 冷绑定；Submit 和 Context capture 属于同一 owner。 */
    struct SubmissionBackendBinding final
    {
        /** @brief 要安装的后台所有者，必须非空。 */
        void* Owner{nullptr};
        /** @brief 要安装的同步提交回调，必须非空。 */
        SubmissionFunction Submit{nullptr};
        /** @brief 要安装的上下文捕获回调，必须非空。 */
        CurrentContextFunction CaptureContext{nullptr};
        /** @brief 无上下文日志使用的默认级别阈值。 */
        LogLevel Level{LogLevel::Info};
    };

    /**
     * @brief 获取进程内的诊断提交槽。
     * @return 进程静态提交槽的引用。
     */
    [[nodiscard]] auto GetSubmissionSlot() noexcept
        -> SubmitSlot&;

    /**
     * @brief 从准入状态中提取安装代次。
     * @param State 封止位、代次与活动数的合并状态。
     * @return 状态中保存的代次数值。
     */
    [[nodiscard]] inline auto SubmissionEpoch(const std::uint64_t State) noexcept
        -> std::uint32_t
    {
        return static_cast<std::uint32_t>((State & SubmitSlot::EpochMask) >> 32U);
    }

    /**
     * @brief 同时预约活动数与当前 epoch，保护提交使用的 owner 和回调。
     * @details 不得跨 epoch 使用旧回调。
     */
    class SubmissionCall final
    {
    public:
        /** @brief 构造未持有预约的调用令牌。 */
        SubmissionCall() = default;

        /**
         * @brief 禁止复制调用预约。
         * @param 1 被禁止复制的预约。
         */
        SubmissionCall(const SubmissionCall&) = delete;

        /**
         * @brief 禁止复制赋值调用预约。
         * @param 1 被禁止复制的预约。
         * @return 此操作已禁用。
         */
        auto operator=(const SubmissionCall&) -> SubmissionCall& = delete;

        /**
         * @brief 移交活动预约；移动源不再归还该预约。
         * @param Other 被移交的调用令牌。
         */
        SubmissionCall(SubmissionCall&& Other) noexcept;

        /** @brief 归还预约并通知等待的控制线程。 */
        ~SubmissionCall();

        /**
         * @brief 尝试预约当前开放的 epoch；最多尝试四次，不等待、不锁、不分配。
         * @param Slot 预约期间保持有效的提交槽。
         * @return 预约对象；仅 Acquired 为 true 后可读取该 epoch 的 owner 和回调。
         */
        [[nodiscard]] static auto Try(SubmitSlot& Slot) noexcept
            -> SubmissionCall;

        /**
         * @brief 查询本次调用是否取得预约。
         * @return 已取得预约时为 true，否则为 false。
         */
        [[nodiscard]] auto Acquired() const noexcept
            -> bool
        {
            return Slot_ != nullptr;
        }

        /**
         * @brief 读取预约时观察到的封止状态，不表示当前实时状态。
         * @return 预约时观察到未安装或已封止为 true，否则为 false。
         */
        [[nodiscard]] auto Closed() const noexcept
            -> bool
        {
            return Closed_;
        }

        /**
         * @brief 读取本次预约的代次。
         * @return 预约代次；默认构造或预约失败时为零，移动源可能保留旧值。
         */
        [[nodiscard]] auto Epoch() const noexcept
            -> std::uint32_t
        {
            return Epoch_;
        }

    private:
        /** @brief 已预约的提交槽；未取得或已移交预约时为空。 */
        SubmitSlot* Slot_{nullptr};
        /** @brief 预约时观察到的安装代次。 */
        std::uint32_t Epoch_{0U};
        /** @brief 预约时是否观察到槽未安装或已封止。 */
        bool Closed_{false};
    };

    /**
     * @brief 冷安装事务；owner 与 callback 先准备，再以单次 release CAS 发布新 epoch。
     * @param Binding 要安装的所有者、回调和默认级别。
     * @return 成功返回安装登记；绑定无效、已有不同绑定或资源不足时返回错误。
     */
    [[nodiscard]] auto InstallSubmissionBackend(const SubmissionBackendBinding Binding) noexcept
        -> std::expected<SubmissionRegistration, Prism::Fault::Failure>;

    /**
     * @brief 封止指定 epoch，不等待活动调用退出。
     * @param Registration 要封止的 owner 和 epoch。
     * @return 已封止或本次封止成功时返回 true；身份无效或不匹配时返回 false。
     */
    [[nodiscard]] auto DisableSubmissionBackend(const SubmissionRegistration Registration) noexcept
        -> bool;

    /**
     * @brief 仅非协程控制线程等待同一原子中的实际预约归还，再移除 owner。
     * @param Registration 要封止并移除的安装身份；不匹配时直接返回。
     */
    auto RemoveSubmissionBackend(const SubmissionRegistration Registration) noexcept
        -> void;

    /**
     * @brief 发布新 generation 后更新无上下文 facade 的默认级别阈值。
     * @param Registration 要更新的安装身份。
     * @param Level 新的默认级别阈值。
     * @return 校验时身份匹配且槽开放并写入时为 true，否则为 false；不保证随后仍开放。
     */
    auto UpdateSubmissionBackendLevel(const SubmissionRegistration Registration, LogLevel Level) noexcept
        -> bool;

    /**
     * @brief 在外部 owner 创建时 pin 当前 epoch；后续日志不随 active epoch 漂移。
     * @return 捕获的上下文；预约失败或缺少所有者或回调时为空上下文。
     */
    [[nodiscard]] auto CaptureCurrentContext() noexcept
        -> LogContext;

    /**
     * @brief 读取进程范围的格式化失败计数。
     * @return 当前累计失败次数。
     */
    [[nodiscard]] inline auto FormatFailures() noexcept
        -> std::uint64_t
    {
        return GetSubmissionSlot().FormatFailures.load(std::memory_order_relaxed);
    }

    /**
     * @brief 读取进程范围的提交预约竞争拒绝计数。
     * @return 当前累计拒绝次数。
     */
    [[nodiscard]] inline auto AdmissionFailures() noexcept
        -> std::uint64_t
    {
        return GetSubmissionSlot().AdmissionFailures.load(std::memory_order_relaxed);
    }
} // namespace Prism::Diagnose::Detail
