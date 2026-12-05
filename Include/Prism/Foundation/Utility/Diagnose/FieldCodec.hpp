/**
 * @file FieldCodec.hpp
 * @brief Diagnose 字段类型约束和边界编码。
 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/FieldKey.hpp>
#include <Prism/Foundation/Utility/Text/View.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace Prism::Diagnose
{

    /**
     * @brief 编译期判断 key 与值类型是否符合字段定义。
     * @tparam Key 待检查的类型化字段 key。
     * @tparam Value 文本须为无用户转换的 Text::ViewInput；其他字段须在去除 cv/ref 后精确匹配 ValueType。
     * @return 类型符合字段规则时返回 true，否则返回 false。
     */
    template <typename Key, typename Value>
    [[nodiscard]] constexpr auto ComputeFieldValueCompatibility() noexcept
        -> bool
    {
        using KeyType = std::remove_cvref_t<Key>;
        using Definition = typename KeyType::DefinitionType;
        if constexpr (IsTextFieldKind(Definition::Kind))
        {
            return Text::ViewInput<Value>;
        }
        else
        {
            return std::same_as<std::remove_cvref_t<Value>, typename Definition::ValueType>;
        }
    }

    /**
     * @brief 缓存字段 key 和值类型的兼容性判断。
     * @tparam Key 提供字段定义的 key 类型。
     * @tparam Value 待检查的值类型。
     */
    template <typename Key, typename Value>
    inline constexpr bool FieldValueCompatibleValue = ComputeFieldValueCompatibility<Key, Value>();

    /**
     * @brief 约束字段 key 与提交值之间的类型兼容性。
     * @tparam Key 须提供 DefinitionType 的类型化字段 key。
     * @tparam Value 须满足文本视图或精确类型规则的字段值。
     */
    template <typename Key, typename Value>
    concept FieldValueCompatible = requires { typename std::remove_cvref_t<Key>::DefinitionType; } &&
        FieldValueCompatibleValue<Key, Value>;

    namespace Detail
    {

        /**
         * @brief 将 UTF-8 文本限制在指定字节数内。
         * @param Input 原始文本。
         * @param Maximum 输出文本的最大字节数。
         * @return 第一项为限长后的字符串，第二项表示是否截断；截断时尽量保持字符边界并附标记，
         *         空间不足时仅保留标记前缀。
         */
        [[nodiscard]] auto TruncateUtf8(std::string_view Input, std::size_t Maximum)
            -> std::pair<std::string, bool>;

        /**
         * @brief 将整数、枚举或强类型 ID 转换为无符号存储值。
         * @tparam Value 输入值类型；支持枚举、提供 Value() 的 ID 类型或可转换为 uint64_t 的整数类型。
         * @param Input 待转换的值。
         * @return 枚举底层值、ID 的 Value() 结果或整数输入对应的 uint64_t 值。
         */
        template <typename Value>
        [[nodiscard]] auto ToUnsigned(const Value& Input) noexcept
            -> std::uint64_t
        {
            if constexpr (std::is_enum_v<Value>)
            {
                return static_cast<std::uint64_t>(std::to_underlying(Input));
            }
            else if constexpr (requires { Input.Value(); })
            {
                return static_cast<std::uint64_t>(Input.Value());
            }
            else
            {
                return static_cast<std::uint64_t>(Input);
            }
        }

    } // namespace Detail

} // namespace Prism::Diagnose
