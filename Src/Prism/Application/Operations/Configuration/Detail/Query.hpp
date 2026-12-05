/**
 * @file Query.hpp
 * @brief Application 内部管理配置查询入口。
 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Operations/Models.hpp>

#include <memory>

namespace Prism::Application::OperationsConfiguration
{

    /**
     * @brief 查询当前代次的公开配置快照。
     * @param State 同步借用的运行时句柄，可为空。
     * @param Query 同步借用的查询及关联标识。
     * @return 成功返回配置快照；状态、代次或序列化不可用时返回 Unavailable。
     */
    [[nodiscard]] auto MakeQuery(const std::shared_ptr<Prism::Application::App::AppState>& State,
                                 const Prism::Operations::ConfigurationQuery& Query)
        -> Prism::Operations::QueryRes;

} // namespace Prism::Application::OperationsConfiguration
