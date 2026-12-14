/**
 * @file Models.hpp
 * @brief Prism 管理面查询、命令和结果值模型。
 */

#pragma once

#include <Prism/Application/Admin/Metrics.hpp>
#include <Prism/Application/Admin/Model/Admin.hpp>
#include <Prism/Application/Admin/Model/Command.hpp>
#include <Prism/Application/Admin/Model/QueryPage.hpp>
#include <Prism/Application/Admin/Model/QueryResult.hpp>
#include <Prism/Application/Admin/Model/Scope.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>
#include <Prism/Telemetry/Statistics/FlowDelta.hpp>
#include <Prism/Telemetry/Statistics/FlowHistogram.hpp>
#include <Prism/Telemetry/Statistics/SparseCounter.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Operations
{

    /**
     * @brief 单个 Operations listener 的进程身份和命令凭据。
     * @details 凭据通过受 Host 和 Origin 约束的响应公开。
     */
    class BootstrapIdentity final
    {
    public:
        /** @brief 进程本次启动的 16 字节身份。 */
        using Incarnation = std::array<std::uint8_t, 16>;
        /** @brief 32 字节管理命令令牌。 */
        using CommandToken = std::array<std::uint8_t, 32>;

        /** @brief 冷启动身份和凭据；路由能力由已装配的控制器声明。 */
        struct Options final
        {
            /** @brief 进程标识。 */
            Prism::ProcessId Process{};
            /** @brief 本次启动的进程身份。 */
            Incarnation ProcessIncarnation{};
            /** @brief 命令令牌。 */
            CommandToken Token{};
            /** @brief 持久实例身份。 */
            std::string InstanceKey;
            /** @brief 本次运行已启用资源采样。 */
            bool HistoryEnabled{false};
        };

        /**
         * @brief 接管启动身份和命令凭据。
         * @param Value 按值接收的身份及凭据。
         */
        explicit BootstrapIdentity(Options Value)
            : Process_(Value.Process), Incarnation_(std::move(Value.ProcessIncarnation)),
              CommandToken_(std::move(Value.Token)), InstanceKey_(std::move(Value.InstanceKey)),
              HistoryEnabled_(Value.HistoryEnabled)
        {
        }

        /**
         * @brief 获取当前 Runtime::Process 提供的稳定进程身份。
         * @return 保存的进程标识。
         */
        [[nodiscard]] auto Process() const noexcept
            -> Prism::ProcessId
        {
            return Process_;
        }

        /**
         * @brief 获取本次启动的随机 incarnation 字节。
         * @return 借用的字节数组，使用期间须保持本对象存活。
         */
        [[nodiscard]] auto ProcessIncarnation() const noexcept
            -> const Incarnation&
        {
            return Incarnation_;
        }

        /**
         * @brief 获取本 listener 的 256 位命令令牌。
         * @return 借用的令牌字节，使用期间须保持本对象存活。
         */
        [[nodiscard]] auto Token() const noexcept
            -> const CommandToken&
        {
            return CommandToken_;
        }

        /**
         * @brief 获取保存的实例身份文本。
         * @return 借用的身份文本，使用期间须保持本对象存活。
         */
        [[nodiscard]] auto InstanceKey() const noexcept
            -> const std::string&
        {
            return InstanceKey_;
        }

        /**
         * @brief 查询当前运行的资源采样能力。
         * @return 已装配统计采样时返回 true，其他情况返回 false。
         */
        [[nodiscard]] auto HasHistory() const noexcept
            -> bool
        {
            return HistoryEnabled_;
        }

    private:
        /** @brief 进程标识。 */
        Prism::ProcessId Process_{};
        /** @brief 本次启动的进程身份。 */
        Incarnation Incarnation_{};
        /** @brief 保存的命令令牌。 */
        CommandToken CommandToken_{};
        /** @brief 保存的持久实例身份。 */
        std::string InstanceKey_;
        /** @brief 随服务启动固定的采样开关。 */
        bool HistoryEnabled_{false};
    };

    /** @brief 资源健康状态的统计枚举。 */
    using HealthStatus = Prism::Statistics::HealthStatus;
    /** @brief 资源健康状态和入口就绪情况的值快照。 */
    using HealthSnapshot = Prism::Statistics::HealthSnapshot;
    /** @brief 配置代次的状态快照。 */
    using GenerationSnapshot = Prism::Statistics::GenerationSnapshot;
    /** @brief 进程的状态和统计快照。 */
    using ProcessSnapshot = Prism::Statistics::ProcessSnapshot;
    /** @brief 工作线程的状态和统计快照。 */
    using WorkerSnapshot = Prism::Statistics::WorkerSnapshot;
    /** @brief 账户的状态和统计快照。 */
    using AccountSnapshot = Prism::Statistics::AccountSnapshot;
    /** @brief 会话的状态和统计快照。 */
    using SessionSnapshot = Prism::Statistics::SessionSnapshot;
    /** @brief 流的状态和统计快照。 */
    using StreamSnapshot = Prism::Statistics::StreamSnapshot;
    /** @brief 任务的执行状态枚举。 */
    using TaskStatus = Prism::Statistics::TaskStatus;
    /** @brief 任务的身份和状态快照。 */
    using TaskSnapshot = Prism::Statistics::TaskSnapshot;
    /** @brief 包含数值身份和事件信息的值快照。 */
    using EventSnapshot = Prism::Statistics::DetailedEvent;

    /** @brief 查询运行健康状态。 */
    struct HealthQuery final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
    };

    /** @brief 查询指定进程和代次的状态。 */
    struct GenerationQuery final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 目标进程。 */
        Prism::ProcessId Process{};
        /** @brief 目标代次。 */
        Prism::GenerationId Id{};
    };

    /** @brief 查询 worker 状态。 */
    struct WorkerQuery final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 分页参数。 */
        PageRequest Page{};
        /** @brief 目标 worker。 */
        Prism::WorkerId Id{};
    };

    /** @brief 查询账户状态。 */
    struct AccountQuery final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 分页参数。 */
        PageRequest Page{};
        /** @brief 目标账户。 */
        Prism::AccountId Id{};
    };

    /** @brief 查询会话状态。 */
    struct SessionQuery final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 分页参数。 */
        PageRequest Page{};
        /** @brief 目标会话。 */
        Prism::SessionId Id{};
    };

    /** @brief 以 process/generation/worker/session 完整父身份查询指定 stream。 */
    struct StreamQuery final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 分页参数。 */
        PageRequest Page{};
        /** @brief 流所属进程。 */
        Prism::ProcessId Process{};
        /** @brief 流所属会话。 */
        Prism::SessionId Session{};
        /** @brief 目标流。 */
        Prism::StreamId Id{};
        /** @brief 父会话绑定的代次。 */
        Prism::GenerationId Generation{};
        /** @brief 父会话绑定的 worker。 */
        Prism::WorkerId Worker{};
    };

    /** @brief 按完整父身份查询指定任务。 */
    struct TaskQuery final
    {
        /** @brief 关联请求标识。 */
        Prism::RequestId Correlation{};
        /** @brief 分页参数。 */
        PageRequest Page{};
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
        /** @brief 目标任务。 */
        Prism::TaskId Id{};
    };

    /** @brief 管理面支持的查询值及其具体参数。 */
    using QueryValue = std::variant<HealthQuery, MetricsQuery, GenerationQuery, ConfigurationQuery,
        WorkerQuery, AccountQuery, SessionQuery, StreamQuery, StreamListQuery, TaskQuery, TaskListQuery,
        ManagementQuery>;

    /** @brief 封装一种管理查询及其参数。 */
    struct Query final
    {
        /** @brief 当前持有的具体查询。 */
        QueryValue Value{};

        /** @brief 创建默认的健康查询。 */
        Query() = default;

        /**
         * @brief 接管一个具体查询值。
         * @tparam ValueType QueryValue 可接收的查询类型。
         * @param ValueObject 按值接收并移入的查询。
         */
        template <typename ValueType>
        explicit Query(ValueType ValueObject) : Value(std::move(ValueObject))
        {
        }
    };

    /**
     * @brief 读取具体查询的关联请求标识。
     * @param QueryValueObject 待读取的查询。
     * @return 查询中保存的请求标识。
     */
    [[nodiscard]] inline auto CorrelationOf(const Query& QueryValueObject) noexcept
        -> Prism::RequestId
    {
        return std::visit([](const auto& ValueObject) { return ValueObject.Correlation; },
            QueryValueObject.Value);
    }

} // namespace Prism::Operations
