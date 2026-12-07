/**
 * @file Scope.hpp
 * @brief 配置快照与完整父身份 collection 查询值。
 */
#pragma once

#include <Prism/Application/Admin/Model/QueryPage.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <string>

namespace Prism::Operations
{

    /** @brief 查询当前配置代次的公开配置快照。 */
    struct ConfigurationQuery final
    {
        /** @brief 本次查询的关联标识。 */
        Prism::RequestId Correlation{};
    };

    /** @brief 管理面配置快照；写入方须提供不含内联秘密的公开 JSON。 */
    struct ConfigurationSnapshot final
    {
        /** @brief 快照所属的配置代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 配置中是否启用热重载。 */
        bool Reloadable{false};
        /** @brief 拥有的公开配置 JSON；后续脱敏不会处理此文本。 */
        std::string Json;
    };

    /** @brief 按完整 process/generation/worker/session 父身份分页列出真实 live streams。 */
    struct StreamListQuery final
    {
        /** @brief 本次查询的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 流列表的游标和单页条目数限制。 */
        PageRequest Page{};
        /** @brief 父会话所属进程的标识。 */
        Prism::ProcessId Process{};
        /** @brief 父会话所属配置代次的标识。 */
        Prism::GenerationId Generation{};
        /** @brief 父会话所属工作线程的标识。 */
        Prism::WorkerId Worker{};
        /** @brief 待查询流列表的父会话标识。 */
        Prism::SessionId Session{};
    };

    /** @brief 按完整 process/generation/worker/session 父身份分页列出该 session 的任务。 */
    struct TaskListQuery final
    {
        /** @brief 本次查询的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 任务列表的游标和单页条目数限制。 */
        PageRequest Page{};
        /** @brief 父会话所属进程的标识。 */
        Prism::ProcessId Process{};
        /** @brief 父会话所属配置代次的标识。 */
        Prism::GenerationId Generation{};
        /** @brief 父会话所属工作线程的标识。 */
        Prism::WorkerId Worker{};
        /** @brief 待查询任务列表的父会话标识。 */
        Prism::SessionId Session{};
    };

} // namespace Prism::Operations
