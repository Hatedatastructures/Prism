/** @file ProviderFailure.hpp @brief 实例准备和绑定失败；错误路径不得包含凭据。 */
#pragma once

#include <string>

namespace Prism::Contract
{
    /** @brief 协议或载体提供者准备和绑定阶段的失败类别。 */
    enum class ProviderError
    {
        /** @brief 配置无效。 */
        InvalidConfiguration,
        /** @brief 缺少认证服务。 */
        MissingAuthentication,
        /** @brief 缺少名称解析服务。 */
        MissingResolver,
        /** @brief 缺少包发送服务。 */
        MissingSender,
        /** @brief 凭据无效。 */
        InvalidCredential,
        /** @brief 代次身份不匹配。 */
        GenerationMismatch,
        /** @brief 准备或绑定已取消。 */
        Cancelled,
        /** @brief 提供者目录已经冻结。 */
        AlreadyFrozen,
        /** @brief 提供者已经绑定。 */
        AlreadyBound,
        /** @brief 实例标识重复。 */
        DuplicateInstance,
        /** @brief 不支持该实例类型。 */
        UnsupportedInstance,
        /** @brief 缺少 TLS 支持。 */
        MissingTls,
        /** @brief 缺少 HTTP/3 支持。 */
        MissingHttp3,
        /** @brief 缺少所需的密钥导出能力。 */
        MissingExporter,
        /** @brief 缺少出站服务。 */
        MissingEgress,
        /** @brief 监听器选择不唯一。 */
        AmbiguousListener,
        /** @brief 分发能力不可用。 */
        DispatchUnavailable
    };

    /** @brief 提供者失败类别及其定位信息。 */
    struct ProviderFailure final
    {
        /** @brief 失败类别。 */
        ProviderError Code;
        /** @brief 相关实例标识；不适用时可为空。 */
        std::string Instance;
        /** @brief 用于定位失败的配置或操作路径。 */
        std::string Path;
    };
} // namespace Prism::Contract
