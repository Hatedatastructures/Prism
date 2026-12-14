/** @file Response.hpp @brief 管理资源同源响应与明确缓存策略。 */
#pragma once

#include <Prism/Application/Admin/Web/Catalog.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace Prism::Operations::Web
{
    /**
     * @brief 从已加载资源构造完整 HTTP 响应。
     * @param Resources 同步借用的已验证资源清单。
     * @param Target 同步借用的请求目标。
     * @return 找到资源时返回拥有型响应；API 或未知路径返回空值。
     * @details 静态文件校验失败时返回不可缓存的 503。
     * @note 调用前须验证 Host、Origin、loopback 和 GET；空结果由调用方分派 API 或 404。
     */
    [[nodiscard]] auto MakeResourceResponse(const Catalog& Resources, std::string_view Target)
        -> std::optional<std::string>;
} // namespace Prism::Operations::Web
