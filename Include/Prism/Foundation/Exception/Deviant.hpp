/**
 * @file Deviant.hpp
 * @brief 保存错误码与源码位置的异常基类。
 * @details 热路径使用错误码传播失败。
 * @warning 异常构造和复制可能分配内存。
 */
#pragma once

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Category.hpp>

#include <format>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Exception
{

    /**
     * @class Deviant
     * @brief 保存错误码、消息和源码位置的抽象异常基类。
     * @details 子类须提供类型名称。
     */
    class Deviant : public std::runtime_error
    {
    public:
        /**
         * @brief 根据错误码和可选描述构造异常。
         * @param ErrorCode 保存的错误码。
         * @param Description 同步借用的附加描述；空值只使用错误码消息。
         * @param SourceLocation 保存的源码位置；默认取调用位置。
         */
        explicit Deviant(std::error_code ErrorCode, std::string_view Description = {},
                         const std::source_location& SourceLocation = std::source_location::current());

        /**
         * @brief 以通用错误码和文本构造异常。
         * @param Message 同步借用的附加错误描述。
         * @param SourceLocation 保存的源码位置；默认取调用位置。
         */
        explicit Deviant(const std::string& Message,
                         const std::source_location& SourceLocation = std::source_location::current());

        /**
         * @brief 格式化描述并以通用错误码构造异常。
         * @tparam Args 格式化参数类型。
         * @param SourceLocation 要保存的源码位置。
         * @param Format 编译期检查的格式字符串。
         * @param Arguments 格式化参数。
         */
        template <typename... Args>
        explicit Deviant(const std::source_location& SourceLocation, std::format_string<Args...> Format,
                         Args&&... Arguments)
            : Deviant(std::format(Format, std::forward<Args>(Arguments)...), SourceLocation)
        {
        }

        /**
         * @brief 获取异常的错误码。
         * @return 错误码引用，有效期不超过本对象。
         */
        [[nodiscard]] auto ErrorCode() const noexcept
            -> const std::error_code&
        {
            return Ec_;
        }

        /**
         * @brief 获取构造时保存的源码位置。
         * @return 源位置引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Location() const noexcept
            -> const std::source_location&
        {
            return Location_;
        }

        /**
         * @brief 获取保存的源码位置中的文件名。
         * @return 文件名，不包含路径。
         */
        [[nodiscard]] auto Filename() const
            -> std::string;

        /**
         * @brief 格式化异常信息。
         * @return 按 [Filename:line] [TYPE:value] description 格式生成的字符串。
         */
        [[nodiscard]] virtual auto Dump() const
            -> std::string;

    protected:
        /**
         * @brief 获取异常类型名称。
         * @return 子类提供的异常类型名称视图；有效期由子类约定。
         */
        [[nodiscard]] virtual auto TypeName() const noexcept
            -> std::string_view = 0;

    private:
        /**
         * @brief 构建 what() 字符串。
         * @param ErrorCode 错误码。
         * @param Description 可选的附加描述。
         * @return 错误码消息；描述非空时在其后附加描述。
         */
        [[nodiscard]] static auto CreateWhat(const std::error_code& ErrorCode, std::string_view Description)
            -> std::string;

        /** @brief 异常携带的错误码。 */
        std::error_code Ec_;
        /** @brief 构造时保存的源码位置。 */
        std::source_location Location_;
    }; // class Deviant
} // namespace Prism::Exception
