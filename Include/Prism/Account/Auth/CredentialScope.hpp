/** @file CredentialScope.hpp
 * @brief 冷注册的凭据域身份；热路径不解析协议或 realm 名称。
 */
#pragma once
#include <compare>
#include <cstdint>

namespace Prism::Account
{
    /** @brief 标识一个冷注册的凭据域。 */
    class CredentialScope final
    {
    public:
        /** @brief 创建值为零的凭据域标识。 */
        constexpr CredentialScope() noexcept = default;

        /**
         * @brief 使用数值创建凭据域标识。
         * @param Value 凭据域的数值。
         */
        explicit constexpr CredentialScope(const std::uint32_t Value) noexcept : Value_(Value)
        {
        }

        /**
         * @brief 获取凭据域数值。
         * @return 保存的数值，默认值为零。
         */
        [[nodiscard]] constexpr auto Value() const noexcept
            -> std::uint32_t
        {
            return Value_;
        }

        /**
         * @brief 判断凭据域数值是否非零。
         * @return 非零返回 true，否则返回 false。
         */
        explicit constexpr operator bool() const noexcept
        {
            return Value_ != 0U;
        }

        /**
         * @brief 按数值比较凭据域。
         * @param 1 要比较的凭据域。
         * @return 两个数值的比较结果。
         */
        auto operator<=>(const CredentialScope&) const = default;

    private:
        /** @brief 凭据域数值。 */
        std::uint32_t Value_{0U};
    };
} // namespace Prism::Account
