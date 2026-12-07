/** @file Version.hpp
 * @brief 独立账户策略版本，不能作为Application配置generation使用。
 */
#pragma once
#include <compare>
#include <cstdint>

namespace Prism::Account
{
    /** @brief 标识账户策略的版本。 */
    class PolicyVersion final
    {
    public:
        /** @brief 创建值为零的策略版本。 */
        constexpr PolicyVersion() noexcept = default;

        /**
         * @brief 使用数值创建策略版本。
         * @param Value 策略版本数值。
         */
        explicit constexpr PolicyVersion(const std::uint64_t Value) noexcept : Value_(Value)
        {
        }

        /**
         * @brief 获取策略版本数值。
         * @return 保存的数值，默认值为零。
         */
        [[nodiscard]] constexpr auto Value() const noexcept
            -> std::uint64_t
        {
            return Value_;
        }

        /**
         * @brief 判断策略版本是否非零。
         * @return 非零返回 true，否则返回 false。
         */
        explicit constexpr operator bool() const noexcept
        {
            return Value_ != 0U;
        }

        /**
         * @brief 按数值比较策略版本。
         * @param 1 要比较的策略版本。
         * @return 两个数值的比较结果。
         */
        auto operator<=>(const PolicyVersion&) const = default;

    private:
        /** @brief 账户策略版本数值。 */
        std::uint64_t Value_{0U};
    };
} // namespace Prism::Account
