/**
 * @file Failure.hpp
 * @brief 正式业务失败值，保留领域类别与原生错误身份。
 * @details 纯值可复制，不拥有 I/O 或业务资源。
 */
#pragma once

#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Handling.hpp>

#include <atomic>
#include <exception>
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

    /**
     * @brief 将捕获到的异常转换为领域失败并保留原生系统错误码。
     * @param Exception 待检查的异常指针；为空时返回 Empty。
     * @param Fallback 无法识别的异常类型映射的领域错误码。
     * @param Empty 异常指针为空时返回的领域错误码。
     * @return 对应的领域失败值。
     */
    [[nodiscard]] auto FromException(std::exception_ptr Exception, Code Fallback = Code::IoError,
        Code Empty = Code::Success) noexcept
        -> Failure;

    /**
     * @brief 将当前活跃异常转换为领域失败并保留原生系统错误码。
     * @param Fallback 无法识别的异常类型映射的领域错误码。
     * @param Empty 无活跃异常时返回的领域错误码。
     * @return 对应的领域失败值。
     */
    [[nodiscard]] inline auto CurrentException(const Code Fallback = Code::IoError,
        const Code Empty = Code::Success) noexcept
        -> Failure
    {
        return FromException(std::current_exception(), Fallback, Empty);
    }

    /** @brief owner 保活期间保存首个真实失败；发布后不可修改，不保存动态错误文本。 */
    class FailState final
    {
    public:
        /**
         * @brief 尝试发布首个失败，不分配。
         * @param Value 要发布的结果；成功值不占用状态。
         * @return 本次成功发布时返回 true；值为成功或已有发布者时返回 false。
         */
        [[nodiscard]] auto TrySet(Failure Value) noexcept
            -> bool;

        /**
         * @brief 尽力记录首个失败；已有首因或输入为成功时保留当前状态。
         * @param Value 要记录的结果。
         */
        auto Record(Failure Value) noexcept
            -> void;

        /**
         * @brief 获取完整不可变失败快照。
         * @return 已发布的失败；尚未发布完成时为 Success，不代表资源已经退休。
         */
        [[nodiscard]] auto Load() const noexcept
            -> Failure
        {
            if (!Ready_.load(std::memory_order_acquire))
                return {};
            return Value_;
        }

    private:
        /** @brief 是否已有发布者取得首因写入权。 */
        std::atomic<bool> Claimed_{false};
        /** @brief 首因写入是否已完成并向读取者发布。 */
        std::atomic<bool> Ready_{false};
        /** @brief 成功发布后保持不变的首个失败值。 */
        Failure Value_{};
    };
} // namespace Prism::Fault
