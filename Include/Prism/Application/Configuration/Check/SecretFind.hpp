/**
 * @file SecretFind.hpp
 * @brief SecretRef 的显式解析边界。
 */

#pragma once

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Application::Configuration
{

    /**
     * @brief 包装按引用名查找秘密的回调。
     * @note 回调仅在同步调用期间借用引用名；回调异常直接传播。
     */
    class SecretFind final
    {
    public:
        /** @brief 接收引用名并返回秘密副本或空值的回调。 */
        using Callback = std::function<std::optional<std::string>(std::string_view)>;

        /** @brief 构造没有回调的解析器。 */
        SecretFind() = default;

        /**
         * @brief 使用回调构造解析器。
         * @param Resolver 接管的解析回调，可以为空。
         */
        explicit SecretFind(Callback Resolver) : Resolver_(std::move(Resolver))
        {
        }

        /**
         * @brief 调用回调解析秘密引用。
         * @param Reference 同步调用期间借用的引用名。
         * @return 回调返回的结果；没有回调时返回空值。
         */
        [[nodiscard]] auto Resolve(std::string_view Reference) const
            -> std::optional<std::string>
        {
            if (!Resolver_)
            {
                return std::nullopt;
            }
            return Resolver_(Reference);
        }

        /**
         * @brief 解析秘密引用。
         * @param Reference 同步调用期间借用的引用名。
         * @return 回调返回的结果；没有回调时返回空值。
         */
        [[nodiscard]] auto operator()(std::string_view Reference) const
            -> std::optional<std::string>
        {
            return Resolve(Reference);
        }

        /**
         * @brief 检查是否配置了解析回调。
         * @return 回调存在时返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return static_cast<bool>(Resolver_);
        }

        /**
         * @brief 移出当前解析回调。
         * @return 移出的回调；未配置时为空回调。
         */
        [[nodiscard]] auto TakeCallbackValue() &&
            -> Callback
        {
            return std::move(Resolver_);
        }

    private:
        /** @brief 保存的解析回调。 */
        Callback Resolver_;
    };

} // namespace Prism::Application::Configuration
