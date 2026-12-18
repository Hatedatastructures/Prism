/**
 * @file Boot.hpp
 * @brief Operations 管理员登录、会话状态与已认证元数据 JSON 边界。
 */
#pragma once

#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Admin/SessionStore.hpp>

#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Operations::HttpDetail
{

    /** @brief 已装配路由能力；数据可用性由每次查询返回的实时状态表达。 */
    inline constexpr std::array<std::string_view, 31> BootstrapCapabilities{"overview.read", "ingresses.read",
        "groups.read", "protocols.read", "operations.read", "health.read", "metrics.read", "workers.read",
        "accounts.read", "accounts.revoke", "sessions.read", "sessions.cancel", "streams.read",
        "streams.reset", "tasks.read", "tasks.cancel", "generations.read", "events.read", "operations.status",
        "configuration.read", "configuration.reload.validate", "configuration.reload.apply",
        "configuration.reload.persist", "workers.drain", "process.drain", "events.filter.process",
        "history.read", "history.batch", "accounts.usage.read", "accounts.usage.adjust", "search.read"};

    /**
     * @brief 解析登录请求体中的严格 JSON 密码字段。
     * @param Body 同步借用的 JSON 请求正文。
     * @return 成功返回密码文本（调用方用后应立即擦除）；格式非法或含未知键时返回空值。
     */
    [[nodiscard]] auto ParseLoginPassword(std::string_view Body)
        -> std::optional<std::string>;

    /**
     * @brief 序列化登录成功响应，包含一次性会话令牌、实例身份与能力清单。
     * @param Identity 同步借用的启动身份。
     * @param Outcome 同步借用的成功登录结果。
     * @return 成功返回 JSON 文本；写入超限时返回空值。
     */
    [[nodiscard]] auto SerializeLoginResponse(const BootstrapIdentity& Identity,
        const LoginOutcome& Outcome)
        -> std::optional<std::string>;

    /**
     * @brief 序列化已认证会话详情及实例能力清单。
     * @param Identity 同步借用的启动身份。
     * @param Session 同步借用的当前会话视图。
     * @return 成功返回 JSON 文本；写入超限时返回空值。
     */
    [[nodiscard]] auto SerializeSessionResponse(const BootstrapIdentity& Identity,
        const AuthSessionView& Session)
        -> std::optional<std::string>;

    /**
     * @brief 序列化已认证管理员的实例身份与完整可用能力清单。
     * @param Identity 同步借用的启动身份。
     * @return 成功返回不含任何凭据的 JSON；有界写入失败时返回空值。
     */
    [[nodiscard]] auto SerializeMetadata(const BootstrapIdentity& Identity)
        -> std::optional<std::string>;

    /**
     * @brief 序列化全量会话吊销结果。
     * @param RevokedCount 本次吊销的活跃会话数。
     * @return 成功返回 JSON 文本；写入失败时返回空值。
     */
    [[nodiscard]] auto SerializeRevokeAllResponse(std::size_t RevokedCount)
        -> std::optional<std::string>;

} // namespace Prism::Operations::HttpDetail
