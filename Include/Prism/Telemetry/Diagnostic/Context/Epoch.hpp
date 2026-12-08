/**
 * @file Epoch.hpp
 * @brief 固定 Diagnose 渲染设置、sink 与 generation lease 的中立值。
 */
#pragma once

#include <Prism/Infra/Text/View.hpp>
#include <Prism/Telemetry/Diagnostic/Format/RenderMode.hpp>
#include <Prism/Telemetry/Diagnostic/LogOptions.hpp>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace Prism::Diagnose::Detail
{
    /** @brief 渲染代次持有的输出集合。 */
    class SinkSet;

    /** @brief 诊断后台准备和资源操作的错误分类。 */
    enum class BackendErrorCode : std::uint8_t
    {
        /** @brief 配置值不符合后端约束。 */
        InvalidOptions,
        /** @brief 目录解析或准备失败。 */
        Directory,
        /** @brief 文件打开或相关准备阶段失败。 */
        FileOpen,
        /** @brief 旧日志归档相关错误分类。 */
        LegacyArchive,
        /** @brief 已有配置或队列资源与请求冲突。 */
        ConfigurationConflict,
        /** @brief 进程内已有其他后端控制 owner。 */
        OwnerConflict,
        /** @brief 后台工作线程启动阶段失败。 */
        WorkerStart,
        /** @brief 资源、容量或后端准备条件不可用。 */
        ResourceUnavailable,
    };

    /** @brief Diagnose 冷准备的分类错误；路径仅供本地控制面诊断。 */
    struct BackendError final
    {
        /** @brief 诊断后台错误分类。 */
        BackendErrorCode Code{BackendErrorCode::InvalidOptions};
        /** @brief 相关路径文本，可为空；仅供本地控制面诊断。 */
        std::string Path{};
        /** @brief 供控制面诊断的错误说明，可为空。 */
        std::string Message{};
    };

    /** @brief 已安装 backend 的不可变配置值。 */
    struct BackendSettings final
    {
        /** @brief 冷校验后冻结的 sink 与真实队列预算。 */
        LogOptions Logging{};
        /** @brief 后台输出方式。 */
        RenderMode Mode{RenderMode::CompactHuman};
        /** @brief 扩展输出的身份字段选择。 */
        Text::TraceFlags TraceSelection{};
        /** @brief Application 周期 flush 间隔。 */
        std::uint32_t FlushIntervalMs{250U};
        /** @brief 候选配置代次；发布时防止较旧代次覆盖当前值。 */
        std::uint64_t GenerationId{0U};
    };

    /** @brief 单 worker 的唤醒共享量；epoch pin 释放只投递唤醒。 */
    struct BackendWakeSignal final
    {
        /** @brief 通知时递增的共享唤醒序号。 */
        std::atomic<std::uint64_t> Value{0U};

        /** @brief 递增序号并通知一个等待者；不等待回收完成。 */
        auto Notify() noexcept
            -> void
        {
            Value.fetch_add(1U, std::memory_order_release);
            Value.notify_one();
        }
    };

    /** @brief 不持有 renderer/sink 的关闭观察值。 */
    struct RenderEpochCloseState final
    {
        /** @brief 该代清理结果是否已发布；不代表共享路径没有其他持有者。 */
        mutable std::atomic<bool> Closed{false};
        /** @brief 该代清理是否失败；应在以 acquire 或更强顺序观察到 Closed 后读取。 */
        std::atomic<bool> Failed{false};
    };

    /** @brief 隔离同一进程中多个 Diagnose backend 的 epoch 序号。 */
    struct RenderEpochIdentity final
    {
        /** @brief 所属后端内的渲染代次标识。 */
        std::uint64_t Id{0U};
        /** @brief 创建该代次的后端 owner 标识。 */
        std::uint64_t OwnerId{0U};
    };

    /** @brief 单 Diagnose backend 内一代不可变设置及其 sink owner。 */
    class RenderEpoch final
    {
    public:
        /**
         * @brief 保存代次身份、配置和输出集合，并创建关闭观察状态。
         * @param Identity 代次及所属后端标识。
         * @param SettingsValue 按值接管的配置快照。
         * @param SinksValue 按值接收的输出集合共享句柄。
         * @throws std::bad_alloc 分配关闭观察状态失败时。
         */
        RenderEpoch(const RenderEpochIdentity Identity, BackendSettings SettingsValue,
            std::shared_ptr<SinkSet> SinksValue)
            : Id(Identity.Id), OwnerId(Identity.OwnerId), Settings(std::move(SettingsValue)),
              Sinks(std::move(SinksValue))
        {
        }

        /** @brief 所属后端内的渲染代次标识。 */
        const std::uint64_t Id;
        /** @brief 创建该代次的后端 owner 标识。 */
        const std::uint64_t OwnerId;
        /** @brief 该代使用的不可变配置。 */
        const BackendSettings Settings;
        /** @brief 原子发布的输出集合句柄；关闭时可被清空。 */
        std::atomic<std::shared_ptr<SinkSet>> Sinks;
        /** @brief 可独立持有的该代清理结果观察状态。 */
        const std::shared_ptr<RenderEpochCloseState> CloseState{std::make_shared<RenderEpochCloseState>()};
        /** @brief 发布和替换代次时更新的活动标志。 */
        mutable std::atomic<bool> Active{false};
        /** @brief 后端关闭阶段设置的封止标志；提交和发布前会检查。 */
        mutable std::atomic<bool> Closed{false};
    };

    /** @brief LogContext 与唯一队列槽共同持有的一代 lease。 */
    class RenderEpochPin final
    {
    public:
        /**
         * @brief 禁止复制代次 pin 对象。
         * @param 1 被禁止复制的 pin。
         */
        RenderEpochPin(const RenderEpochPin&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的 pin。
         * @return 此操作已禁用。
         */
        auto operator=(const RenderEpochPin&) -> RenderEpochPin& = delete;

        /** @brief 释放代次；唤醒对象仍存活时通知后台检查清理。 */
        ~RenderEpochPin() noexcept
        {
            Epoch_.reset();
            if (const auto Wake = Wake_.lock())
            {
                Wake->Notify();
            }
        }

        /**
         * @brief 借用本 pin 持有的渲染代次。
         * @return 代次的只读引用，有效期不超过本 pin；输出集合仍可能在关闭时清空。
         */
        [[nodiscard]] auto Value() const noexcept
            -> const RenderEpoch&
        {
            return *Epoch_;
        }

        /**
         * @brief 取得可独立持有的代次清理观察状态。
         * @return 关闭状态共享句柄；持有它不延长代次或输出集合的生命周期。
         */
        [[nodiscard]] auto CloseState() const noexcept
            -> std::shared_ptr<const RenderEpochCloseState>
        {
            return Epoch_->CloseState;
        }

    private:
        friend class BackOwner;

        /**
         * @brief 接管代次并保存用于释放通知的弱引用。
         * @param Epoch 按值接收的渲染代次共享句柄。
         * @param Wake 不拥有后台唤醒对象的弱引用。
         */
        RenderEpochPin(std::shared_ptr<RenderEpoch> Epoch,
            const std::weak_ptr<BackendWakeSignal> Wake) noexcept
            : Epoch_(std::move(Epoch)), Wake_(Wake)
        {
        }

        /** @brief 本 pin 共享持有的渲染代次。 */
        std::shared_ptr<RenderEpoch> Epoch_;
        /** @brief 释放代次后用于通知后台的弱引用。 */
        std::weak_ptr<BackendWakeSignal> Wake_;
    };
} // namespace Prism::Diagnose::Detail

namespace Prism::Diagnose
{
    /** @brief 共享持有的只读渲染代次 pin，可为空。 */
    using RenderEpochPin = std::shared_ptr<const Detail::RenderEpochPin>;
} // namespace Prism::Diagnose
