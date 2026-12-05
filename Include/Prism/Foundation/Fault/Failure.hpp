/**
 * @file Failure.hpp
 * @brief 正式业务失败值，保留领域类别与原生错误身份。
 * @details 纯值可复制，不拥有 I/O 或业务资源。
 */
#pragma once

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>

#include <system_error>

namespace Prism::Fault
{
    /**
     * @brief 一次失败的领域分类与原生错误。
     * @details Native 的错误分类须贯穿程序生命周期。
     * @note 本值不执行取消、半关闭或最终关闭。
     */
    struct Failure final
    {
        /** @brief 领域错误类别；Success 表示无领域失败。 */
        Fault::Code Code{Fault::Code::Success};
        /** @brief 保留原生错误的分类和值。 */
        std::error_code Native{};

        /**
         * @brief 检查是否没有错误。
         * @return 领域码为 Success 且原生码为空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Succeeded() const noexcept
            -> bool
        {
            return Code == Fault::Code::Success && !Native;
        }

        /**
         * @brief 检查是否存在领域或原生错误。
         * @return 存在错误时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Failed() const noexcept
            -> bool
        {
            return !Succeeded();
        }
    };

    /**
     * @brief 将原生错误映射为领域失败并保留原生错误。
     * @param Native 按值复制的原生错误，空值表示成功。
     * @return 包含映射后领域码和原生码的失败值。
     */
    [[nodiscard]] inline auto FromNative(const std::error_code Native) noexcept
        -> Failure
    {
        return {ToCode(Native), Native};
    }

    /**
     * @brief 在正式边界把失败值还原为原生/项目 error_code。
     * @param Value 同步借用的失败值；不保存引用，不执行关闭或取消。
     * @return Native 存在时保持其 category/value；否则用项目 category 表达领域码，成功为默认值。
     */
    [[nodiscard]] auto ToNative(const Failure& Value) noexcept
        -> std::error_code;
} // namespace Prism::Fault
