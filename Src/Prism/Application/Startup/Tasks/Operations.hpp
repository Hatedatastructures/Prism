/**
 * @file Operations.hpp
 * @brief Prism 应用内部管理服务启动阶段接口。
 */
#pragma once


#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Admin/SessionStore.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Errors.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <expected>
#include <memory>

namespace Prism::Application::Startup::OperationsPhase
{
    /**
     * @brief 创建管理线程使用的审计回调，事件按产生时的已发布代次归档。
     * @param Runtime 仅由回调弱引用的运行时，销毁后丢弃待交付事件。
     * @return 同步复制审计内容并向控制线程投递的回调。停机撤销发布后由控制线程补取最后代次。
     */
    [[nodiscard]] auto MakeAuditCallback(const std::shared_ptr<App::AppState>& Runtime)
        -> Prism::Operations::SessionStore::AuditCallback;

    /**
     * @brief 使用存储 owner 的持久实例身份和进程 incarnation 创建管理身份。
     * @param Process 非零的进程标识。
     * @param Storage 同步借用的存储 owner，提供实例与进程启动身份。
     * @param Traffic 同步借用已装配的统计对象，空表示未启用窗口历史。
     * @return 成功返回共享管理身份；身份无效或令牌随机生成失败时返回 Failure。
     * @note 内存分配异常不转换为 Failure。
     */
    [[nodiscard]] auto CreateIdentity(const Prism::ProcessId Process,
        const Prism::Application::Storage::StoreRun& Storage, const Prism::Runtime::TrafficCnt* Traffic)
        -> std::expected<std::shared_ptr<const Prism::Operations::BootstrapIdentity>, Prism::Fault::Failure>;

    /**
     * @brief 装配管理服务并注册进程信号。
     * @param Runtime 同步借用的运行时句柄，须非空。
     * @param Phase 同步借用的配置代次准备结果。
     * @return 阶段完成时成功；身份、资源或启动失败时返回启动错误。
     * @note 启动失败后的资源回滚由调用方事务负责。
     */
    [[nodiscard]] auto Start(const std::shared_ptr<App::AppState>& Runtime,
        const GenerationPhase::Result& Phase)
        -> std::expected<void, StartupError>;

} // namespace Prism::Application::Startup::OperationsPhase
