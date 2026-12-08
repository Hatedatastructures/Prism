/**
 * @file ReferenceGraph.hpp
 * @brief Prism 配置一次校验生命周期内的协议和承载引用索引。
 */
#pragma once

#include <Prism/Application/Configuration/Model/Document.hpp>

#include <cstddef>
#include <optional>
#include <string_view>
#include <unordered_map>

namespace Prism::Application::Configuration
{

    /**
     * @brief 保存配置中协议和承载标识到数组位置的索引。
     * @details 使用索引期间须保持配置及其标识不变。
     */
    class RefGraph final
    {
    public:
        /**
         * @brief 构造借用配置标识的索引。
         * @param Configuration 须在索引使用期间保持有效且不变的配置。
         * @return 协议和承载索引；重复标识保留首次出现的位置。
         */
        [[nodiscard]] static auto Build(const PrismConfig& Configuration)
            -> RefGraph;

        /**
         * @brief 查找协议标识对应的位置。
         * @param Id 调用期间借用的协议标识。
         * @return 协议数组中的零基位置；未找到时返回空值。
         */
        [[nodiscard]] auto FindProtocolIndex(const std::string_view Id) const noexcept
            -> std::optional<std::size_t>;

        /**
         * @brief 查找承载标识对应的位置。
         * @param Id 调用期间借用的承载标识。
         * @return 承载数组中的零基位置；未找到时返回空值。
         */
        [[nodiscard]] auto FindCarrierIndex(const std::string_view Id) const noexcept
            -> std::optional<std::size_t>;

    private:
        /** @brief 创建空索引。 */
        RefGraph() = default;

        /** @brief 借用协议标识并记录其数组位置。 */
        std::unordered_map<std::string_view, std::size_t> ProtocolIndices_;
        /** @brief 借用承载标识并记录其数组位置。 */
        std::unordered_map<std::string_view, std::size_t> CarrierIndices_;
    };

} // namespace Prism::Application::Configuration
