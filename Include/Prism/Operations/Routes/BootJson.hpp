/**
 * @file BootJson.hpp
 * @brief Operations bootstrap 身份与一次性缓存策略的 JSON/HTTP 边界。
 */
#pragma once

#include <Prism/Operations/Models.hpp>

#include <array>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Operations::HttpDetail
{

    /** @brief 已装配路由能力；数据可用性由每次查询返回的实时状态表达。 */
    inline constexpr std::array<std::string_view, 25> BootstrapCapabilities{"overview.read",
                                                                            "ingresses.read",
                                                                            "groups.read",
                                                                            "protocols.read",
                                                                            "operations.read",
                                                                            "health.read",
                                                                            "metrics.read",
                                                                            "workers.read",
                                                                            "accounts.read",
                                                                            "accounts.revoke",
                                                                            "sessions.read",
                                                                            "sessions.cancel",
                                                                            "streams.read",
                                                                            "streams.reset",
                                                                            "tasks.read",
                                                                            "tasks.cancel",
                                                                            "generations.read",
                                                                            "events.read",
                                                                            "operations.status",
                                                                            "configuration.read",
                                                                            "configuration.reload.validate",
                                                                            "configuration.reload.apply",
                                                                            "configuration.reload.persist",
                                                                            "workers.drain",
                                                                            "process.drain"};

    /**
     * @brief 序列化真实进程身份和唯一启动期凭据；不写入日志或错误响应。
     * @param Identity 同步借用的启动身份和命令凭据。
     * @return 成功返回含凭据的 JSON；有界写入失败时返回空值。
     */
    [[nodiscard]] auto SerializeBootstrap(const BootstrapIdentity& Identity)
        -> std::optional<std::string>;

    /**
     * @brief 对包含命令凭据的成功 Bootstrap 响应禁止缓存。
     * @param Status 写入的 HTTP 状态码。
     * @param Body 按值接收的 JSON 响应体。
     * @return 含 no-store 缓存头的自有 HTTP 响应。
     */
    [[nodiscard]] auto MakeNoStoreResponse(const int Status, std::string Body)
        -> std::string;

} // namespace Prism::Operations::HttpDetail
