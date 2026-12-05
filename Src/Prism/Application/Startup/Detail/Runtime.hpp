/** @file Runtime.hpp @brief Application 内部 runtime startup 事务接口。 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Startup/Detail/Generation.hpp>
#include <Prism/Application/Startup/Detail/Errors.hpp>

#include <expected>
#include <filesystem>
#include <memory>

namespace Prism::Application::Startup
{

    /**
     * @brief 在控制线程装配尚未发布的应用运行时。
     * @param Runtime 待装配的运行时，不能为空。
     * @param Phase 同步借用的配置代次准备结果。
     * @param ConfigurationPath 配置文件路径；运行时保存路径副本。
     * @return 装配完成时成功；失败返回启动错误，回滚由调用方的启动事务负责。
     */
    [[nodiscard]] auto RunStartup(const std::shared_ptr<App::AppState>& Runtime,
                                  const GenerationPhase::Result& Phase,
                                  const std::filesystem::path& ConfigurationPath)
        -> std::expected<void, StartupError>;

} // namespace Prism::Application::Startup
