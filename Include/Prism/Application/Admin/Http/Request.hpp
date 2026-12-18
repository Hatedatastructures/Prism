/**
 * @file Request.hpp
 * @brief 已解析的管理 HTTP 请求视图。
 */

#pragma once

#include <cstddef>
#include <string_view>

namespace Prism::Operations
{
    /**
     * @brief 借用请求文本的字段和请求体。
     * @details 请求处理期间须保持原始缓冲有效且不变。
     */
    struct HttpReq final
    {
        /** @brief 请求方法。 */
        std::string_view Method{};
        /** @brief 请求目标，包含路径和可选查询部分。 */
        std::string_view Target{};
        /** @brief 请求关联标识字段。 */
        std::string_view Correlation{};
        /** @brief Host 字段。 */
        std::string_view Host{};
        /** @brief Origin 字段。 */
        std::string_view Origin{};
        /** @brief Authorization 字段。 */
        std::string_view Authorization{};
        /** @brief Content-Type 字段。 */
        std::string_view ContentType{};
        /** @brief 请求体视图。 */
        std::string_view Body{};
        /** @brief 请求体在原始缓冲中的起始字节偏移。 */
        std::size_t HeaderEnd{0};
        /** @brief Content-Length 声明的字节数。 */
        std::size_t ContentLength{0};
        /** @brief 是否已读取 Content-Length 字段。 */
        bool ContentLengthSeen{false};
        /** @brief 由调用方指定的幂等键，随本次请求缓冲失效。 */
        std::string_view IdempotencyKey{};
        /** @brief 由调用方指定的进程启动代次标识，用于防跨重启重放。 */
        std::string_view Incarnation{};
    };
} // namespace Prism::Operations
