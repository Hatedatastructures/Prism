/**
 * @file Framing.hpp
 * @brief HTTP/1.1 首请求 framing 的无状态校验工具。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>

namespace Prism::Http11::Detail
{
    /**
     * @brief 判断字符是否可用于 HTTP token。
     * @param Character 待检查字符。
     * @return 字符符合 token 规则时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsTokenChar(char Character) noexcept
        -> bool;

    /**
     * @brief 判断字符是否可用于 HTTP 字段值。
     * @param Character 待检查字符。
     * @return 字符为水平制表符，或字节值不小于 0x20 且不为 0x7f 时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsFieldValueChar(char Character) noexcept
        -> bool;

    /**
     * @brief 校验 chunk 扩展文本。
     * @param Value 扩展部分，调用期间保持有效。
     * @return 扩展语法有效或为空时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsChunkExtension(std::string_view Value) noexcept
        -> bool;

    /**
     * @brief 校验带行尾的 trailer 字段语法。
     * @param Line 以 CRLF 结束的字段行。
     * @return 字段名、字段值及行尾有效时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsValidTrailer(std::string_view Line) noexcept
        -> bool;

    /**
     * @brief 解析 chunk 大小并验证扩展字段。
     * @param Line 包含行尾的完整行；调用方须先校验最后两个字节为 CRLF。
     * @param[out] Size 接收解析结果；扩展无效时也可能已更新。
     * @return 大小和扩展有效时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ParseChunkSize(
        std::span<const std::byte> Line,
        std::uint64_t &Size) noexcept
        -> bool;

    /**
     * @brief 将请求体提前结束映射为失败。
     * @param Failure 底层终态。
     * @return 成功或 EOF 转为 UnexpectedEof，其他失败原样返回。
     */
    [[nodiscard]] auto ToBodyEndFailure(Prism::Fault::Failure Failure)
        -> Prism::Fault::Failure;

    /**
     * @brief 从 HTTP 响应头首行提取三位状态码。
     * @param Header 待检查的响应头文本。
     * @return 格式匹配时返回状态码，否则返回空值。
     */
    [[nodiscard]] auto ParseUpgradeStatus(std::string_view Header) noexcept
        -> std::optional<int>;

    /** @brief chunk 请求体读取状态。 */
    enum class ChunkState : std::uint8_t
    {
        /** @brief 等待读取大小行。 */
        SizeLine,
        /** @brief 正在读取当前块数据。 */
        Data,
        /** @brief 等待读取块数据后的 CRLF。 */
        DataCrlf,
        /** @brief 等待读取尾部字段。 */
        Trailer,
        /** @brief 请求体读取完成。 */
        Done,
    };
} // namespace Prism::Http11::Detail
