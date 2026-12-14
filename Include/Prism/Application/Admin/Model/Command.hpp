/**
 * @file Command.hpp
 * @brief 管理命令、目标身份与结果值模型。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <cstdint>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Operations
{

    /** @brief 安全配置校验的字段与类别值，不拥有 secret 或执行域。 */
    struct ConfigurationIssue final
    {
        /** @brief 校验问题的类别代码。 */
        std::string Code;
        /** @brief 发生问题的配置字段路径。 */
        std::string Path;
        /** @brief 校验问题说明。 */
        std::string Message;
    };

    /** @brief 每种异步操作只携带其真实目标所需身份。 */
    struct ProcessTargetScope final
    {
        /** @brief 目标进程标识。 */
        Prism::ProcessId Process{};
    };

    /** @brief 单一 worker drain 的进程、代次与 worker 身份。 */
    struct WorkerTargetScope final
    {
        /** @brief worker 所属进程。 */
        Prism::ProcessId Process{};
        /** @brief worker 所属代次。 */
        Prism::GenerationId Generation{};
        /** @brief 目标 worker。 */
        Prism::WorkerId Worker{};
    };

    /** @brief 单一代次内账户撤销的目标。 */
    struct AccountTargetScope final
    {
        /** @brief 账户所属代次。 */
        Prism::GenerationId Generation{};
        /** @brief 目标账户。 */
        Prism::AccountId Account{};
    };

    /** @brief 单一父 session cancel 的真实父身份。 */
    struct SessionTargetScope final
    {
        /** @brief 会话所属进程。 */
        Prism::ProcessId Process{};
        /** @brief 会话所属代次。 */
        Prism::GenerationId Generation{};
        /** @brief 会话所属 worker。 */
        Prism::WorkerId Worker{};
        /** @brief 目标会话。 */
        Prism::SessionId Session{};
    };

    /** @brief 单一 mux child reset 的父、stream 与任务身份。 */
    struct StreamTargetScope final
    {
        /** @brief 父会话所属进程。 */
        Prism::ProcessId Process{};
        /** @brief 父会话所属代次。 */
        Prism::GenerationId Generation{};
        /** @brief 父会话所属 worker。 */
        Prism::WorkerId Worker{};
        /** @brief 父会话标识。 */
        Prism::SessionId Session{};
        /** @brief 目标流标识。 */
        Prism::StreamId Stream{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 目标任务标识。 */
        Prism::TaskId Task{};
    };

    /** @brief worker task retirement 的实际生命周期身份。 */
    struct TaskTargetScope final
    {
        /** @brief 任务所属进程。 */
        Prism::ProcessId Process{};
        /** @brief 任务所属代次。 */
        Prism::GenerationId Generation{};
        /** @brief 任务所属 worker。 */
        Prism::WorkerId Worker{};
        /** @brief 关联会话标识。 */
        Prism::SessionId Session{};
        /** @brief 关联流标识。 */
        Prism::StreamId Stream{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 目标任务标识。 */
        Prism::TaskId Task{};
    };

    /** @brief 管理命令支持的目标身份类型。 */
    using CommandTargetScope = std::variant<ProcessTargetScope, WorkerTargetScope, AccountTargetScope,
        SessionTargetScope, StreamTargetScope, TaskTargetScope>;

    /** @brief 管理操作标识的类型标签。 */
    struct OperationTag;
    /** @brief 管理操作标识。 */
    using OperationId = Prism::Identifier::Id<OperationTag>;

    /** @brief 指定候选配置的校验、发布和持久化方式。 */
    enum class ReloadMode : std::uint8_t
    {
        /** @brief 校验并清理候选，不发布配置。 */
        ValidateOnly,
        /** @brief 发布候选配置，不请求持久化。 */
        Apply,
        /** @brief 持久化并发布候选配置。 */
        ApplyAndPersist,
    };

    /** @brief 保存配置重载请求、基准代次和执行模式。 */
    struct ReloadCommand final
    {
        /** @brief 本次重载请求的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 提交重载时预期的当前配置代次。 */
        Prism::GenerationId BaseGeneration{};
        /** @brief 候选配置的处理模式。 */
        ReloadMode Mode{ReloadMode::ValidateOnly};
        /** @brief 待解析和校验的候选配置 JSON 文本。 */
        std::string ConfigurationJson;
    };

    /** @brief 当前周期允许的两类调整。 */
    enum class AdjustKind : std::uint8_t
    {
        /** @brief 增加有限额度。 */
        AddAllowance,
        /** @brief 释放异常终止后无法确定结算结果的占用。 */
        ReleaseUncertain,
    };

    /** @brief 仅针对已核对代次、周期和账本版本的调整请求。 */
    struct AdjustCommand final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 打开调整表单时的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 稳定账户标识。 */
        std::string Key;
        /** @brief 账本周期起点，单位为 Unix 毫秒。 */
        std::uint64_t CycleStart{0};
        /** @brief 预期账本修订。 */
        std::uint64_t Revision{0};
        /** @brief 增加额度或释放异常占用。 */
        AdjustKind Kind{AdjustKind::AddAllowance};
        /** @brief 要调整的正字节数。 */
        std::uint64_t Bytes{0};
        /** @brief 调用者提供的原因，仅写入账本。 */
        std::string Reason;
        /** @brief 持久化端去重使用的幂等键。 */
        std::string RequestKey;
    };

    /** @brief 请求撤销账户，并可同时关闭其会话。 */
    struct RevokeCommand final
    {
        /** @brief 本次撤销请求的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 待撤销的账户标识。 */
        Prism::AccountId Account{};
        /** @brief 撤销后是否关闭并排空账户关联的会话。 */
        bool CloseSessions{true};
    };

    /** @brief 携带待取消任务及其所属资源的标识。 */
    struct CancelCommand final
    {
        /** @brief 本次取消请求的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 任务所属进程。 */
        Prism::ProcessId Process{};
        /** @brief 任务所属配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 任务所属工作线程。 */
        Prism::WorkerId Worker{};
        /** @brief 任务关联的会话标识。 */
        Prism::SessionId Session{};
        /** @brief 任务关联的流标识。 */
        Prism::StreamId Stream{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 待取消的任务标识。 */
        Prism::TaskId Task{};
    };

    /** @brief 完整标识父 Session 与 root task 下单一 mux child stream 的 reset 命令。 */
    struct StreamResetCommand final
    {
        /** @brief 本次重置请求的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 父会话所属进程。 */
        Prism::ProcessId Process{};
        /** @brief 父会话所属配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 父会话所属工作线程。 */
        Prism::WorkerId Worker{};
        /** @brief 父会话标识。 */
        Prism::SessionId Session{};
        /** @brief 待重置的流标识。 */
        Prism::StreamId Stream{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTask{};
        /** @brief 目标流关联的任务标识。 */
        Prism::TaskId Task{};
    };

    /** @brief 请求排空进程并指定是否强制执行。 */
    struct ProcessDrainCommand final
    {
        /** @brief 本次排空请求的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 是否请求强制排空；当前内建处理器不支持强制排空。 */
        bool Force{false};
    };

    /** @brief 请求排空指定工作线程并指定是否强制执行。 */
    struct WorkerDrainCommand final
    {
        /** @brief 本次排空请求的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 待排空的工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 是否请求强制排空；当前内建处理器不支持强制排空。 */
        bool Force{false};
    };

    /** @brief 管理面支持的命令值及其具体参数。 */
    using CommandValue = std::variant<ReloadCommand, RevokeCommand, CancelCommand, StreamResetCommand,
        ProcessDrainCommand, WorkerDrainCommand, AdjustCommand>;

    /** @brief 封装一种管理命令及其参数。 */
    struct Command final
    {
        /** @brief 当前持有的具体命令。 */
        CommandValue Value{};

        /** @brief 创建默认的配置校验命令。 */
        Command() = default;

        /**
         * @brief 接管一个具体命令值。
         * @tparam ValueType CommandValue 可接收的命令类型。
         * @param ValueObject 按值接收并移入的命令。
         */
        template <typename ValueType>
        explicit Command(ValueType ValueObject) : Value(std::move(ValueObject))
        {
        }
    };

    /**
     * @brief 读取具体命令的关联请求标识。
     * @param CommandValueObject 待读取的命令。
     * @return 命令中保存的请求标识。
     */
    [[nodiscard]] inline auto CorrelationOf(const Command& CommandValueObject) noexcept
        -> Prism::RequestId
    {
        return std::visit([](const auto& ValueObject) { return ValueObject.Correlation; },
            CommandValueObject.Value);
    }

    /** @brief 管理命令的受理状态或最终结果状态。 */
    enum class CommandStatus : std::uint8_t
    {
        /** @brief 命令已受理，最终结果可能尚未交付。 */
        Accepted,
        /** @brief 命令结果标记为完成。 */
        Completed,
        /** @brief 命令被拒绝。 */
        Rejected,
        /** @brief 处理器或所需能力不可用。 */
        Unavailable,
        /** @brief 命令处理失败。 */
        Failed,
        /** @brief 命令处理达到期限。 */
        TimedOut,
        /** @brief 命令因未完成的工作或资源状态受阻。 */
        Blocked,
        /** @brief 配置变更需要重启才能应用。 */
        RestartRequired,
        /** @brief 命令与当前状态冲突。 */
        Conflict,
        /** @brief 命令或其参数无效。 */
        Invalid,
    };

    /** @brief 保存管理命令的状态、目标标识及失败信息。 */
    struct CommandResult final
    {
        /** @brief 命令请求的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 本次交付的命令状态。 */
        CommandStatus Status{CommandStatus::Unavailable};
        /** @brief 已受理异步操作的标识；未提供时为零。 */
        OperationId Operation{};
        /** @brief 关联的进程标识；未提供时为零。 */
        Prism::ProcessId Process{};
        /** @brief 关联的配置代次；未提供时为零。 */
        Prism::GenerationId Generation{};
        /** @brief 关联的工作线程标识；未提供时为零。 */
        Prism::WorkerId Worker{};
        /** @brief 关联的账户标识；未提供时为零。 */
        Prism::AccountId Account{};
        /** @brief 关联的会话标识；未提供时为零。 */
        Prism::SessionId Session{};
        /** @brief 关联的流标识；未提供时为零。 */
        Prism::StreamId Stream{};
        /** @brief 关联的任务标识；未提供时为零。 */
        Prism::TaskId Task{};
        /** @brief 关联的父任务标识；未提供时为零。 */
        Prism::TaskId ParentTask{};
        /** @brief 配置校验返回的问题条目。 */
        std::vector<ConfigurationIssue> ConfigurationIssues;
        /** @brief 需要重启才能应用的配置字段路径。 */
        std::vector<std::string> RestartRequiredFields;
        /** @brief 结果的状态说明或错误标记。 */
        std::string Message{};
        /** @brief 附带的正式失败值；默认表示成功。 */
        Prism::Fault::Failure Failure{};

        /**
         * @brief 构造状态为完成的命令结果。
         * @param Correlation 命令请求的关联标识。
         * @param Worker 关联的工作线程标识，可为零。
         * @param Generation 关联的配置代次，可为零。
         * @return 状态为 Completed 并保存所给身份的结果。
         */
        [[nodiscard]] static auto Completed(const Prism::RequestId Correlation,
            const Prism::WorkerId Worker = {}, const Prism::GenerationId Generation = {})
            -> CommandResult
        {
            CommandResult Result;
            Result.Correlation = Correlation;
            Result.Status = CommandStatus::Completed;
            Result.Generation = Generation;
            Result.Worker = Worker;
            return Result;
        }

        /**
         * @brief 构造命令已受理的结果。
         * @param Correlation 命令请求的关联标识。
         * @param Operation 已受理操作的标识，可为零。
         * @return 状态为 Accepted 并保存操作标识的结果。
         * @note 受理不表示操作已经完成。
         */
        [[nodiscard]] static auto Accepted(const Prism::RequestId Correlation,
            const OperationId Operation = {})
            -> CommandResult
        {
            auto Result = Completed(Correlation);
            Result.Status = CommandStatus::Accepted;
            Result.Operation = Operation;
            return Result;
        }

        /**
         * @brief 构造命令被拒绝的结果。
         * @param Correlation 命令请求的关联标识。
         * @return 状态为 Rejected 的结果。
         */
        [[nodiscard]] static auto Rejected(const Prism::RequestId Correlation)
            -> CommandResult
        {
            auto Result = Completed(Correlation);
            Result.Status = CommandStatus::Rejected;
            Result.Message = "command_rejected";
            return Result;
        }

        /**
         * @brief 构造命令无效的结果。
         * @param Correlation 命令请求的关联标识。
         * @return 状态为 Invalid 的结果。
         */
        [[nodiscard]] static auto Invalid(const Prism::RequestId Correlation)
            -> CommandResult
        {
            auto Result = Completed(Correlation);
            Result.Status = CommandStatus::Invalid;
            Result.Message = "command_invalid";
            return Result;
        }

        /**
         * @brief 构造处理器不可用的结果。
         * @param Correlation 命令请求的关联标识。
         * @return 状态为 Unavailable 的结果。
         */
        [[nodiscard]] static auto Unavailable(const Prism::RequestId Correlation)
            -> CommandResult
        {
            auto Result = Completed(Correlation);
            Result.Status = CommandStatus::Unavailable;
            Result.Message = "handler_unavailable";
            return Result;
        }

        /**
         * @brief 构造命令处理失败的结果。
         * @param Correlation 命令请求的关联标识。
         * @param Failure 要保存的失败值。
         * @return 状态为 Failed 并携带该失败值的结果。
         */
        [[nodiscard]] static auto Failed(const Prism::RequestId Correlation,
            const Prism::Fault::Failure Failure)
            -> CommandResult
        {
            auto Result = Completed(Correlation);
            Result.Status = CommandStatus::Failed;
            Result.Message = "handler_failed";
            Result.Failure = Failure;
            return Result;
        }

        /**
         * @brief 构造命令超时的结果。
         * @param Correlation 命令请求的关联标识。
         * @param Failure 要保存的失败值。
         * @return 状态为 TimedOut 并携带该失败值的结果。
         */
        [[nodiscard]] static auto TimedOut(const Prism::RequestId Correlation,
            const Prism::Fault::Failure Failure)
            -> CommandResult
        {
            auto Result = Completed(Correlation);
            Result.Status = CommandStatus::TimedOut;
            Result.Message = "command_timeout";
            Result.Failure = Failure;
            return Result;
        }

        /**
         * @brief 构造命令受阻的结果。
         * @param Correlation 命令请求的关联标识。
         * @param Failure 要保存的失败值。
         * @return 状态为 Blocked 并携带该失败值的结果。
         */
        [[nodiscard]] static auto Blocked(const Prism::RequestId Correlation,
            const Prism::Fault::Failure Failure)
            -> CommandResult
        {
            auto Result = Completed(Correlation);
            Result.Status = CommandStatus::Blocked;
            Result.Message = "command_blocked";
            Result.Failure = Failure;
            return Result;
        }

        /**
         * @brief 构造配置变更需要重启的结果。
         * @param Correlation 命令请求的关联标识。
         * @param Generation 用于报告的配置代次。
         * @return 状态为 RestartRequired 并保存该代次的结果。
         */
        [[nodiscard]] static auto RestartRequired(const Prism::RequestId Correlation,
            const Prism::GenerationId Generation)
            -> CommandResult
        {
            auto Result = Rejected(Correlation);
            Result.Status = CommandStatus::RestartRequired;
            Result.Generation = Generation;
            Result.Message = "restart_required";
            return Result;
        }

        /**
         * @brief 构造配置基准代次过期的冲突结果。
         * @param Correlation 命令请求的关联标识。
         * @param Generation 由调用方确认的当前配置代次。
         * @return 状态为 Conflict 并保存该代次的结果。
         * @note 重载调用方在候选准备和发布前确认冲突。
         */
        [[nodiscard]] static auto Conflict(const Prism::RequestId Correlation,
            const Prism::GenerationId Generation)
            -> CommandResult
        {
            auto Result = Completed(Correlation, {}, Generation);
            Result.Status = CommandStatus::Conflict;
            Result.Message = "generation_conflict";
            return Result;
        }

        /**
         * @brief 按领域错误码选择命令失败状态。
         * @param Correlation 命令请求的关联标识。
         * @param Failure 要分类并保存的失败值。
         * @return Timeout 映射为 TimedOut，Blocked 映射为 Blocked，其余映射为 Failed。
         */
        [[nodiscard]] static auto FromFailure(const Prism::RequestId Correlation,
            const Prism::Fault::Failure Failure)
            -> CommandResult
        {
            if (Failure.Code == Prism::Fault::Code::Timeout)
            {
                return TimedOut(Correlation, Failure);
            }
            if (Failure.Code == Prism::Fault::Code::Blocked)
            {
                return Blocked(Correlation, Failure);
            }
            return Failed(Correlation, Failure);
        }

        /**
         * @brief 构造处理器发生通用错误的结果。
         * @param Correlation 命令请求的关联标识。
         * @return 状态为 Failed 且领域错误码为 GenericError 的结果。
         */
        [[nodiscard]] static auto HandlerFailed(const Prism::RequestId Correlation)
            -> CommandResult
        {
            return Failed(Correlation, Prism::Fault::Failure{Prism::Fault::Code::GenericError});
        }
    };

    /**
     * @brief 将进程目标写入命令结果。
     * @param[in,out] Result 接收相应身份字段，其余字段保持不变。
     * @param Target 待写入的进程目标。
     */
    auto ApplyCommandTarget(CommandResult& Result, const ProcessTargetScope& Target) noexcept
        -> void;

    /**
     * @brief 将工作线程目标写入命令结果。
     * @param[in,out] Result 接收相应身份字段，其余字段保持不变。
     * @param Target 待写入的工作线程目标。
     */
    auto ApplyCommandTarget(CommandResult& Result, const WorkerTargetScope& Target) noexcept
        -> void;

    /**
     * @brief 将账户目标写入命令结果。
     * @param[in,out] Result 接收相应身份字段，其余字段保持不变。
     * @param Target 待写入的账户目标。
     */
    auto ApplyCommandTarget(CommandResult& Result, const AccountTargetScope& Target) noexcept
        -> void;

    /**
     * @brief 将会话目标写入命令结果。
     * @param[in,out] Result 接收相应身份字段，其余字段保持不变。
     * @param Target 待写入的会话目标。
     */
    auto ApplyCommandTarget(CommandResult& Result, const SessionTargetScope& Target) noexcept
        -> void;

    /**
     * @brief 将流目标写入命令结果。
     * @param[in,out] Result 接收相应身份字段，其余字段保持不变。
     * @param Target 待写入的流目标。
     */
    auto ApplyCommandTarget(CommandResult& Result, const StreamTargetScope& Target) noexcept
        -> void;

    /**
     * @brief 将任务目标写入命令结果。
     * @param[in,out] Result 接收相应身份字段，其余字段保持不变。
     * @param Target 待写入的任务目标。
     */
    auto ApplyCommandTarget(CommandResult& Result, const TaskTargetScope& Target) noexcept
        -> void;

    /**
     * @brief 按目标类型将身份写入受理或终态结果。
     * @param[in,out] Result 接收相应身份字段，其余字段保持不变。
     * @param Scope 待写入的类型化操作目标。
     */
    auto ApplyCommandTarget(CommandResult& Result, const CommandTargetScope& Scope) noexcept
        -> void;

} // namespace Prism::Operations
