/**
 * @file JsonWriter.hpp
 * @brief 只负责预算内 JSON 文本和精确转义的拥有型 writer。
 */
#pragma once
#include <Prism/Application/Admin/Http/Limits.hpp>
#include <Prism/Infra/Memory/Container.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace Prism::Operations::HttpDetail
{
    /**
     * @brief 在字节预算内持有并拼接 JSON 文本片段。
     * @note 写入结果只表示本次操作；失败标志不会复位，多步写入失败时可能留下部分文本。
     * @note 内存分配异常可向调用方传播；本类不校验完整 JSON 语法或 UTF-8。
     */
    class JsonWriter final
    {
    public:
        /**
         * @brief 创建带总字节预算的文本写入器。
         * @param Limit 输出允许的最大字节数。
         */
        explicit JsonWriter(const std::size_t Limit = MaxResponseBytes);

        /**
         * @brief 原样追加文本片段。
         * @param Value 仅在同步调用期间借用的字节。
         * @return 本次追加成功为 true；超出预算时为 false，且不追加本次片段。
         */
        [[nodiscard]] auto Append(const std::string_view Value)
            -> bool;

        /**
         * @brief 转义字符串中的 JSON 特殊字符与控制字符，并写入引号。
         * @param Value 仅在同步调用期间借用的字符串字节。
         * @return 本次写入完成为 true；超出预算为 false，可能已写入部分片段。
         */
        [[nodiscard]] auto String(const std::string_view Value)
            -> bool;

        /**
         * @brief 写入转义后的对象键及冒号。
         * @param Name 仅在同步调用期间借用的键名。
         * @return 本次写入完成为 true；超出预算为 false，可能已写入部分片段。
         */
        [[nodiscard]] auto Key(const std::string_view Name)
            -> bool;

        /**
         * @brief 写入不带引号的无符号十进制数。
         * @param Value 待写入的数值。
         * @return 本次写入完成为 true；数值转换失败或超出预算为 false。
         */
        [[nodiscard]] auto Unsigned(const std::uint64_t Value)
            -> bool;

        /**
         * @brief 写入 JSON 布尔字面量。
         * @param Value 待写入的布尔值。
         * @return 本次写入完成为 true；超出预算为 false。
         */
        [[nodiscard]] auto Boolean(const bool Value)
            -> bool;

        /**
         * @brief 写入带引号的精确十进制数，避免 JSON 浮点精度损失。
         * @param Value 待写入的 64 位无符号数。
         * @return 本次写入完成为 true；转换失败或超出预算为 false，可能留下部分片段。
         */
        [[nodiscard]] auto Decimal(const std::uint64_t Value)
            -> bool;

        /**
         * @brief 写入 JSON null 字面量。
         * @return 本次写入完成为 true；超出预算为 false。
         */
        [[nodiscard]] auto Null()
            -> bool;

        /**
         * @brief 查询是否记录过写入失败。
         * @return 未记录预算或数字转换失败时为 true，否则为 false。
         */
        [[nodiscard]] auto Good() const noexcept
            -> bool
        {
            return !Failed_;
        }

        /**
         * @brief 移出当前持有的文本。
         * @return 当前文本；失败后可能是部分结果，不保证为完整 JSON。
         */
        [[nodiscard]] auto Take() &&
            -> std::string;

    private:
        /** @brief 已写入的自有 PMR 文本。 */
        Prism::Memory::String Value_;
        /** @brief 输出字节预算。 */
        std::size_t Limit_;
        /** @brief 是否发生过预算或数字转换失败。 */
        bool Failed_{false};
    };

    /**
     * @brief 将强类型 ID 按 JSON decimal-string 合同构建。
     * @tparam Id 提供 Value() 数值的标识类型。
     * @param[in,out] Writer 接收构建结果的写入器。
     * @param Value 按值接收的标识。
     * @return 写入完成为 true；转换或预算失败为 false，可能留下部分片段。
     */
    template <typename Id>
    [[nodiscard]] inline auto AppendId(JsonWriter& Writer, const Id Value)
        -> bool
    {
        return Writer.Decimal(Value.Value());
    }
} // namespace Prism::Operations::HttpDetail
