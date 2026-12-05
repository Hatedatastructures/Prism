/**
 * @file Category.hpp
 * @brief 显式转换 Fault 错误码与标准库、Boost 分类。
 * @details 错误码转换必须显式调用。
 * @warning 修改分类对象和工厂可能影响错误身份。
 */
#pragma once

#include <Prism/Foundation/Fault/Code.hpp>

#include <boost/system/error_code.hpp>

#include <string>
#include <system_error>

namespace Prism::Fault
{

    /**
     * @brief 获取缓存的错误消息。
     * @param ErrorValue 错误码枚举值。
     * @return 缓存消息的常量引用；无效枚举返回 unknown，有效至静态析构。
     * @details 首次调用构造缓存。
     * @note 首次初始化可能分配；失败时遵循 noexcept。
     */
    [[nodiscard]] auto CachedMessage(Code ErrorValue) noexcept
        -> const std::string&;

    /**
     * @brief 为 Fault::Code 提供标准库错误分类。
     * @details 应使用 Category 获取共享实例。
     */
    class FaultCategory : public std::error_category
    {
    public:
        /**
         * @brief 获取分类名称。
         * @return 指向静态分类名称的指针。
         */
        [[nodiscard]] auto name() const noexcept
            -> const char* override
        {
            return "Prism::fault";
        }

        /**
         * @brief 获取错误码对应的消息。
         * @param ErrorValue 错误码整数值。
         * @return 消息副本；无效值返回 unknown。
         */
        [[nodiscard]] auto message(int ErrorValue) const
            -> std::string override;
    };

    /**
     * @brief 获取标准库错误分类单例。
     * @return 分类单例的常量引用，有效至静态析构。
     * @note 不要在静态析构阶段使用返回的引用。
     */
    [[nodiscard]] inline auto Category() noexcept
        -> const std::error_category&
    {
        static FaultCategory Instance;
        return Instance;
    }

    /**
     * @brief 显式创建标准错误码。
     * @param ErrorValue 领域错误码枚举值。
     * @return 使用 Fault 分类的标准错误码。
     * @note 不启用枚举到错误码的隐式转换。
     */
    [[nodiscard]] inline auto MakeErrorCode(Code ErrorValue) noexcept
        -> std::error_code
    {
        return {static_cast<int>(ErrorValue), Category()};
    }

    /**
     * @brief 为 Fault::Code 提供 Boost 错误分类。
     * @details 应使用 BoostCategory 获取共享实例。
     */
    class BoostFaultCategory final : public boost::system::error_category
    {
    public:
        /**
         * @brief 获取分类名称。
         * @return 指向静态分类名称的指针。
         */
        [[nodiscard]] auto name() const noexcept
            -> const char* override
        {
            return "Prism::fault";
        }

        /**
         * @brief 获取错误码对应的消息。
         * @param ErrorValue 错误码整数值。
         * @return 消息副本；无效值返回 unknown。
         */
        [[nodiscard]] auto message(int ErrorValue) const
            -> std::string override;
    };

    /**
     * @brief 获取 Boost 错误分类单例。
     * @return 分类单例的常量引用，有效至静态析构。
     * @note 不要在静态析构阶段使用返回的引用。
     */
    [[nodiscard]] inline auto BoostCategory() noexcept
        -> const boost::system::error_category&
    {
        static BoostFaultCategory Instance;
        return Instance;
    }

    /**
     * @brief 显式创建 Boost 错误码。
     * @param ErrorValue 领域错误码枚举值。
     * @return 使用 Boost Fault 分类的错误码。
     * @note 不启用枚举到错误码的隐式转换。
     */
    [[nodiscard]] inline auto MakeBoostErrorCode(const Code ErrorValue) noexcept
        -> boost::system::error_code
    {
        return {static_cast<int>(ErrorValue), BoostCategory()};
    }

} // namespace Prism::Fault
