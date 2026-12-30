/**
 * @file HostText.hpp
 * @brief 固定容量的目标显示文本，禁止借用临时值跨越异步边界。
 */
#pragma once
#include <Prism/Network/Host.hpp>

#include <array>
#include <cstddef>
#include <string_view>

namespace Prism::Network
{
    /** @brief 按值持有主机的显示文本。 */
    class HostText final
    {
    public:
        /**
         * @brief 借用主机显示文本。
         * @return 指向本对象存储的视图，有效期不超过本对象。
         * @note 使用视图期间须保持本对象存活且不被修改。
         */
        [[nodiscard]] auto View() const& noexcept
            -> std::string_view
        {
            return {Bytes_.data(), Size_};
        }

        /**
         * @brief 禁止从临时文本借用视图，避免视图悬垂。
         * @return 此操作已禁用。
         */
        auto View() const&&
            -> std::string_view = delete;

    private:
        /**
         * @brief 用主机值创建拥有型显示文本。
         * @param Input 调用期间借用的主机。
         * @return 拥有型主机显示文本。
         */
        friend auto ToText(const Host& Input) noexcept
            -> HostText;

        /** @brief 固定容量的文本存储。 */
        std::array<char, DomainName::Capacity> Bytes_{};
        /** @brief 已使用的文本字节数。 */
        std::size_t Size_{0};
    };

    /**
     * @brief 同步生成主机的显示文本。
     * @param Input 要转换的主机；空主机生成空文本。
     * @return 拥有型文本；IPv6 使用八组十六进制，不包含方括号。
     * @details 转换不分配堆内存。
     */
    [[nodiscard]] auto ToText(const Host& Input) noexcept
        -> HostText;
} // namespace Prism::Network
