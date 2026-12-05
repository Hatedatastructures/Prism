/**
 * @file Request.hpp
 * @brief HTTP/1.1 普通正向代理请求序列化接口
 */

#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace Prism::Http11
{
    struct HttpRequest;

    /**
     * @brief 序列化普通正向代理请求并处理逐跳头字段。
     * @param Raw 包含请求头及后续字节的原始输入，调用期间保持有效。
     * @param Request 已解析的请求信息；借用的字段须在调用期间保持有效。
     * @return 可转发的请求字节；CONNECT 请求或目标、头边界、分帧无效时返回空字符串。
     * @note 升级请求保留必要的 Connection 和 Upgrade 字段。
     */
    [[nodiscard]] auto BuildForwardRequest(std::string_view Raw, const HttpRequest& Request)
        -> std::string;
} // namespace Prism::Http11
