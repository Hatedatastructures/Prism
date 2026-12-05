/**
 * @file SecretSet.hpp
 * @brief Prism 配置代次的安全 SecretRef 存储。
 * @details 只拥有零化字节，并通过只读视图提供查找结果。
 */
#pragma once

#include <Prism/Account/SecretBuf.hpp>

#include <cstddef>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Application::Configuration
{

    class GenBuilder;

    namespace Detail
    {
        class SecretResolutionTransaction;
    }

    /** @brief 已解析 SecretRef 的不可变存储。 */
    class SecretSet final
    {
    public:
        /** @brief 借用的只读秘密字节范围。 */
        using View = std::span<const std::byte>;

        /** @brief 创建空的秘密存储。 */
        SecretSet() = default;

        /**
         * @brief 禁止复制秘密存储。
         * @param 1 被禁止复制的秘密存储。
         */
        SecretSet(const SecretSet&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的秘密存储。
         * @return 此操作已禁用。
         */
        auto operator=(const SecretSet&)
            -> SecretSet& = delete;

        /**
         * @brief 禁止移动秘密存储。
         * @param 1 被禁止移动的秘密存储。
         */
        SecretSet(SecretSet&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的秘密存储。
         * @return 此操作已禁用。
         */
        auto operator=(SecretSet&&)
            -> SecretSet& = delete;

        /**
         * @brief 按引用名查找解析后的字节视图。
         * @param Reference SecretRef 名称。
         * @return 只读秘密字节，未找到时为空；视图有效期不超过此对象。
         */
        [[nodiscard]] auto Lookup(std::string_view Reference) const
            -> View;

    private:
        friend class GenBuilder;
        friend class Detail::SecretResolutionTransaction;

        /**
         * @brief 向存储插入解析后的秘密。
         * @param Reference 秘密引用名；已存在时保留原值。
         * @param Value 按值接管的秘密字节。
         */
        auto Add(std::string Reference, Prism::Account::SecretBuf Value)
            -> void;

        /** @brief 按引用名保存的安全字节。 */
        std::map<std::string, Prism::Account::SecretBuf> Values_;
    };

} // namespace Prism::Application::Configuration
