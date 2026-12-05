/** @file DomainName.hpp @brief 固定容量 DNS 名称，拥有规范化后的 ASCII 标签。 */
#pragma once
#include <Prism/Foundation/Fault/Failure.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string_view>

namespace Prism::Network
{
    /** @brief 同步值对象；输入只在 Parse 调用期借用，无 executor、取消或关闭资源。 */
    class DomainName final
    {
    public:
        /** @brief 规范化名称的最大字节数，不含末尾的点。 */
        static constexpr std::size_t Capacity = 253;

        /**
         * @brief 校验并规范化 ASCII 域名。
         * @param Text 同步借用的名称；允许一个末尾点，大写字母转换为小写。
         * @return 成功返回拥有型名称；长度或标签无效时返回 InvalidArgument。
         */
        [[nodiscard]] static auto Parse(std::string_view Text) noexcept
            -> std::expected<DomainName, Prism::Fault::Failure>;

        /**
         * @brief 借用规范化后的名称。
         * @return 指向本对象存储的视图，有效期不超过本对象。
         * @note 使用视图期间须保持本对象存活且不被修改。
         */
        [[nodiscard]] auto View() const& noexcept
            -> std::string_view
        {
            return {Bytes_.data(), Size_};
        }

        /**
         * @brief 禁止从临时域名借用文本，避免视图悬垂。
         * @return 此操作已禁用。
         */
        auto View() const&&
            -> std::string_view = delete;

        /**
         * @brief 比较域名值。
         * @param 1 要比较的域名。
         * @return 名称相同时返回 true，否则返回 false。
         */
        auto operator==(const DomainName&) const
            -> bool = default;

    private:
        /** @brief 创建供解析过程填充的内部域名值。 */
        DomainName() = default;

        /** @brief 固定容量的规范化名称存储。 */
        std::array<char, Capacity> Bytes_{};
        /** @brief 已使用的名称字节数。 */
        std::uint16_t Size_{0};
    };
} // namespace Prism::Network
