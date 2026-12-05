/** @file View.hpp
 * @brief 标准文本与正式 FixedText 的无分配同步借用合同。
 */
#pragma once
#include <cstddef>
#include <string>
#include <string_view>
#include <type_traits>

namespace Prism::Text
{
    template <std::size_t Capacity>
    class FixedText;

    /**
     * @brief 默认不把类型识别为内置文本视图输入。
     * @tparam Value 待检查的类型。
     */
    template <typename Value>
    struct ViewInputType : std::false_type
    {
    };

    /**
     * @brief 识别使用标准 char_traits 的字符串。
     * @tparam Allocator 字符串分配器类型。
     */
    template <typename Allocator>
    struct ViewInputType<std::basic_string<char, std::char_traits<char>, Allocator>> : std::true_type
    {
    };

    /**
     * @brief 识别固定容量文本。
     * @tparam Capacity 固定文本的字符容量。
     */
    template <std::size_t Capacity>
    struct ViewInputType<FixedText<Capacity>> : std::true_type
    {
    };

    /** @brief 识别标准字符串视图。 */
    template <>
    struct ViewInputType<std::string_view> : std::true_type
    {
    };

    /**
     * @brief 检查类型是否受 BorrowView 支持。
     * @tparam Value 待检查的文本类型。
     * @note 排除任意用户转换与自定义 char_traits。
     */
    template <typename Value>
    inline constexpr bool ViewInput = ViewInputType<std::remove_cvref_t<Value>>::value ||
        std::is_same_v<std::remove_cvref_t<Value>, const char*> ||
        std::is_same_v<std::remove_cvref_t<Value>, char*> ||
        (std::is_array_v<std::remove_reference_t<Value>> &&
         std::is_same_v<std::remove_cv_t<std::remove_extent_t<std::remove_reference_t<Value>>>, char>);

    /**
     * @brief 将受支持的文本转换为不拥有存储的视图。
     * @tparam Value 标准字符串、字符串视图、字符指针、字符数组或 FixedText 类型。
     * @param Input 借用的文本；字符指针和数组须指向有效的 NUL 终止文本。
     * @return 字符串视图；使用期间源存储须保持有效，持有数据的临时对象销毁后会悬空。
     */
    template <typename Value>
        requires ViewInput<Value>
    [[nodiscard]] auto BorrowView(const Value& Input) noexcept
        -> std::string_view
    {
        if constexpr (ViewInputType<std::remove_cvref_t<Value>>::value && requires { Input.View(); })
        {
            return Input.View();
        }
        else
        {
            return std::string_view(Input);
        }
    }
} // namespace Prism::Text
