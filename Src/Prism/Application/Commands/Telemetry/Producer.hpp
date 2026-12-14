/**
 * @file Producer.hpp
 * @brief 应用侧管理命令事件生产者；事件值快照不保活操作资源。
 */
#pragma once

#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <memory>

namespace Prism::Application::OperationsEventProducer
{
    /** @brief Accepted 与终态事件共享的不可变 operation 和 typed target 身份。 */
    struct Identity final
    {
        /** @brief 捕获时的进程标识；未取得时为空。 */
        Prism::ProcessId Process{};
        /** @brief 捕获时的配置代次；未取得时为空。 */
        Prism::GenerationId Generation{};
        /** @brief 管理操作标识。 */
        Prism::Operations::OperationId Operation{};
        /** @brief 关联请求的标识。 */
        Prism::RequestId Correlation{};
        /** @brief 操作使用的类型化目标身份。 */
        Prism::Operations::CommandTargetScope Target{};
        /** @brief 与目标同时冻结的进程操作种类。 */
        Prism::Statistics::ProcessAction Action{Prism::Statistics::ProcessAction::None};
    };

    /** @brief ProcessDrain 的预登记 operation、correlation 与完整 target。 */
    struct ProcessDrainIdentityInput final
    {
        /** @brief 已预登记的操作标识。 */
        Prism::Operations::OperationId Operation{};
        /** @brief 关联请求的标识。 */
        Prism::RequestId Correlation{};
        /** @brief 进程排空命令的类型化目标。 */
        Prism::Operations::CommandTargetScope Target{};
    };

    /**
     * @brief 向有界事件环追加事实。
     * @param State 同步借用的应用状态，可为空。
     * @param Event 按值移交的事件。
     * @note 状态存在但事件环缺失、拒绝或抛异常时增加观察失败数。
     */
    auto Append(const std::shared_ptr<Prism::Application::App::AppState>& State,
        Prism::Statistics::DetailedEvent Event) noexcept
        -> void;

    /**
     * @brief 构造已提交命令的 Accepted 非终态记录。
     * @param Operation 同步借用的操作和目标身份。
     * @return 含当前时间和身份的非终态信息事件。
     */
    [[nodiscard]] auto MakeAccepted(const Identity& Operation)
        -> Prism::Statistics::DetailedEvent;

    /**
     * @brief 按真实终态构造成功或失败记录。
     * @param Operation 同步借用的操作和目标身份。
     * @param Succeeded 操作是否成功。
     * @return 成功时为完成信息事件，否则为失败错误事件，均标记终态。
     */
    [[nodiscard]] auto MakeTerminal(const Identity& Operation, const bool Succeeded)
        -> Prism::Statistics::DetailedEvent;

    /**
     * @brief 捕获 ProcessDrain 接受时的进程、代次和目标身份。
     * @param State 同步借用的应用状态，可为空。
     * @param Input 同步借用的操作、关联和目标身份。
     * @return 按值保存的身份；未取得进程或代次时对应标识为空。
     */
    [[nodiscard]] auto MakeProcessDrainIdentity(
        const std::shared_ptr<Prism::Application::App::AppState>& State,
        const ProcessDrainIdentityInput& Input)
        -> Identity;

    /**
     * @brief 记录已开始运行的真实管理 operation。
     * @param State 同步借用的应用状态，可为空。
     * @param Operation 同步借用的操作身份。
     */
    inline auto AppendAccepted(const std::shared_ptr<Prism::Application::App::AppState>& State,
        const Identity& Operation) noexcept
        -> void
    {
        Append(State, MakeAccepted(Operation));
    }

    /**
     * @brief Router 确认终态后记录同一 operation 身份。
     * @param State 同步借用的应用状态，可为空。
     * @param Operation 同步借用的操作身份。
     * @param Succeeded 操作是否成功。
     */
    inline auto AppendTerminal(const std::shared_ptr<Prism::Application::App::AppState>& State,
        const Identity& Operation, const bool Succeeded) noexcept
        -> void
    {
        Append(State, MakeTerminal(Operation, Succeeded));
    }

} // namespace Prism::Application::OperationsEventProducer
