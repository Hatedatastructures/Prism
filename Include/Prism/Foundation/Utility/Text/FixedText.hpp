/** @file FixedText.hpp
 * @brief 有界观察文本；不分配，截断具有独立标志。
 */
#pragma once
#include <array>
#include <charconv>
#include <cstddef>
#include <format>
#include <string_view>
#include <system_error>

namespace Prism::Text
{
    /**
     * @brief 保存固定容量的观察文本并记录截断。
     * @tparam Capacity 内部字符容量。
     */
    template <std::size_t Capacity>
    class FixedText final
    {
    public:
        /** @brief 创建空文本。 */
        FixedText() = default;

        /**
         * @brief 从文本构造固定容量值。
         * @param Value 调用期间借用的文本，超出容量的字符被截断。
         */
        explicit FixedText(const std::string_view Value) noexcept
        {
            Append(Value);
        }

        /**
         * @brief 追加文本，超出容量的字符被截断。
         * @param Value 调用期间借用的文本。
         */
        auto Append(const std::string_view Value) noexcept
            -> void
        {
            for (const auto Character : Value)
            {
                PushBack(Character);
            }
        }

        /**
         * @brief 追加一个字符；容量已满时记录截断。
         * @param Character 待追加的字符。
         */
        auto PushBack(const char Character) noexcept
            -> void
        {
            if (Size_ < Capacity)
            {
                Storage_[Size_++] = Character;
            }
            else
            {
                Truncated_ = true;
            }
        }

        /**
         * @brief 将数值转换为字符并追加。
         * @tparam Number std::to_chars 支持的数值类型。
         * @param Value 待转换的数值。
         * @note 转换失败时逻辑长度不变，并记录截断。
         */
        template <typename Number>
        auto AppendNumber(const Number Value) noexcept
            -> void
        {
            const auto Result = std::to_chars(Storage_.data() + Size_, Storage_.data() + Capacity, Value);
            if (Result.ec == std::errc{})
            {
                Size_ = static_cast<std::size_t>(Result.ptr - Storage_.data());
            }
            else
            {
                Truncated_ = true;
            }
        }

        /**
         * @brief 借用当前逻辑长度内的文本。
         * @return 内部存储的视图；对象销毁后失效，修改对象可能改变视图内容。
         */
        [[nodiscard]] auto View() const& noexcept
            -> std::string_view
        {
            return {Storage_.data(), Size_};
        }

        /**
         * @brief 禁止从临时对象取得借用视图。
         * @return 此操作已禁用。
         */
        auto View() const&&
            -> std::string_view = delete;

        /**
         * @brief 检查文本是否为空。
         * @return 逻辑长度为零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Empty() const noexcept
            -> bool
        {
            return Size_ == 0U;
        }

        /**
         * @brief 检查是否发生过截断或数值转换失败。
         * @return 发生过时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Truncated() const noexcept
            -> bool
        {
            return Truncated_;
        }

    private:
        /** @brief 固定容量字符存储。 */
        std::array<char, Capacity> Storage_{};
        /** @brief 已写入的逻辑字符数。 */
        std::size_t Size_{0U};
        /** @brief 是否发生截断或数值转换失败。 */
        bool Truncated_{false};
    };

    /**
     * @brief 将受控枚举标识转换为固定容量 PascalCase 文本。
     * @param Value 调用期间借用的标识；不适用于任意用户名或地址。
     * @return 最多 128 个字符的文本；超出容量时设置截断标志。
     */
    [[nodiscard]] auto PascalCaseValue(std::string_view Value) noexcept
        -> FixedText<128U>;
} // namespace Prism::Text

/**
 * @brief 按字符串视图格式化固定文本。
 * @tparam Capacity 文本的字符容量。
 */
template <std::size_t Capacity>
struct std::formatter<Prism::Text::FixedText<Capacity>> : std::formatter<std::string_view>
{
    /**
     * @brief 将文本写入格式化上下文。
     * @tparam FormatContext 格式化上下文类型。
     * @param Value 调用期间借用的文本。
     * @param Context 接收输出的格式化上下文。
     * @return 格式化后的输出迭代器。
     */
    template <typename FormatContext>
    auto format(const Prism::Text::FixedText<Capacity>& Value, FormatContext& Context) const
        -> typename FormatContext::iterator
    {
        return std::formatter<std::string_view>::format(Value.View(), Context);
    }
};
