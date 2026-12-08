/**
 * @file HeaderParse.hpp
 * @brief HTTP/1.1 请求转发使用的私有解析辅助声明。
 */
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Http11::detail
{
    /**
     * @brief 比较两个字符串，忽略大小写。
     * @param Left 第一个字符串。
     * @param Right 第二个字符串。
     * @return 长度相同且逐字节小写化后相等时返回 true，否则返回 false。
     */
    [[nodiscard]] auto Iequals(std::string_view Left, std::string_view Right) noexcept
        -> bool;

    /**
     * @brief 从 HTTP 或 HTTPS 绝对目标提取 authority 和默认端口。
     * @param Target 待解析的目标文本。
     * @return 返回借用 Target 的 authority 视图及协议默认端口；不匹配或 authority 为空时返回空值。
     */
    [[nodiscard]] auto AbsoluteAuthority(std::string_view Target) noexcept
        -> std::optional<std::pair<std::string_view, std::uint16_t>>;

    /**
     * @brief 将识别出的绝对目标转换为源站请求目标。
     * @param Target 待转换的目标文本。
     * @return 返回拥有型目标；绝对目标的剩余部分以片段标记开头时返回空值。
     * @note 未识别为绝对目标时原样复制输入。
     */
    [[nodiscard]] auto OriginForm(std::string_view Target)
        -> std::optional<std::string>;
} // namespace Prism::Http11::detail
