/**
 * @file Handling.hpp
 * @brief 检查领域、标准库与 Boost 错误码并转换为领域错误。
 * @details 分类值映射支持编译期求值。
 */
#pragma once

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Category.hpp>
#include <Prism/Foundation/Error.hpp>

#include <boost/asio/error.hpp>
#include <boost/system/error_code.hpp>

#include <system_error>
#include <type_traits>

namespace Prism::Fault
{
    namespace Detail
    {
        /**
         * @brief 按 Fault 分类对象的身份解释其错误值。
         * @param Value 分类承载的整数值。
         * @return 有效 Code 原样映射；越界值映射为 GenericError。
         */
        [[nodiscard]] constexpr auto MapFaultCategoryValue(const int Value) noexcept
            -> Code
        {
            if (Value >= 0 && Value < static_cast<int>(Code::Count))
            {
                return static_cast<Code>(Value);
            }
            return Code::GenericError;
        }

        /**
         * @brief 按中立协议 Error 枚举显式映射到 Fault::Code。
         * @param Value ProtocolCategory 携带的整数值。
         * @return 对应 Code；无效枚举值映射为 GenericError。
         */
        [[nodiscard]] constexpr auto MapProtocolCategoryValue(const int Value) noexcept
            -> Code
        {
            switch (static_cast<Prism::Error>(Value))
            {
            case Prism::Error::None:
                return Code::Success;
            case Prism::Error::NeedMore:
                return Code::WouldBlock;
            case Prism::Error::UnexpectedEof:
                return Code::Eof;
            case Prism::Error::BadLength:
                return Code::BadMessage;
            case Prism::Error::BadMagic:
                return Code::BadMessage;
            case Prism::Error::BadAuth:
                return Code::AuthFailed;
            case Prism::Error::BadMessage:
                return Code::BadMessage;
            case Prism::Error::BadAddress:
                return Code::UnsupportedAddress;
            case Prism::Error::NotOpen:
                return Code::IoError;
            case Prism::Error::Canceled:
                return Code::Canceled;
            case Prism::Error::Timeout:
                return Code::Timeout;
            case Prism::Error::BrokenPipe:
                return Code::IoError;
            case Prism::Error::ProtocolError:
                return Code::ProtocolError;
            case Prism::Error::KdfError:
                return Code::GenericError;
            case Prism::Error::Unsupported:
                return Code::NotSupported;
            case Prism::Error::IoError:
                return Code::IoError;
            case Prism::Error::CryptoError:
                return Code::GenericError;
            default:
                return Code::GenericError;
            }
        }
    } // namespace Detail

    /**
     * @brief 检查错误码是否表示成功。
     * @tparam ErrorCode Code、std::error_code 或 boost::system::error_code。
     * @param ErrorValue 要检查的错误码。
     * @return 表示成功时返回 true，否则返回 false。
     * @details 不支持的类型触发编译错误。
     */
    template <typename ErrorCode>
    [[nodiscard]] constexpr auto Succeeded(const ErrorCode& ErrorValue) noexcept
        -> bool
    {
        if constexpr (std::is_same_v<ErrorCode, Code>)
        {
            return ErrorValue == Code::Success;
        }
        else if constexpr (std::is_same_v<ErrorCode, std::error_code>)
        {
            return !ErrorValue;
        }
        else if constexpr (std::is_same_v<ErrorCode, boost::system::error_code>)
        {
            return !ErrorValue;
        }
        else
        {
            static_assert(sizeof(ErrorCode) == 0, "不支持的错误码类型");
        }
        return false;
    }

    /**
     * @brief 检查错误码是否表示失败。
     * @tparam ErrorCode Succeeded 支持的错误码类型。
     * @param ErrorValue 要检查的错误码。
     * @return 表示失败时返回 true，否则返回 false。
     */
    template <typename ErrorCode>
    [[nodiscard]] constexpr auto Failed(const ErrorCode& ErrorValue) noexcept
        -> bool
    {
        return !Succeeded(ErrorValue);
    }

    /**
     * @brief 将 Boost 错误码转换为领域错误码。
     * @param ErrorValue Boost 错误码。
     * @return 对应的领域错误；未映射的普通错误为 IoError，无效分类值为 GenericError。
     * @details 只返回领域值，不保留原始错误码。
     */
    [[nodiscard]] auto ToCode(const boost::system::error_code& ErrorValue) noexcept
        -> Code;

    /**
     * @brief 将标准库错误码转换为领域错误码。
     * @param ErrorValue 标准库错误码。
     * @return 对应的领域错误；未映射的普通错误为 IoError，无效分类值为 GenericError。
     * @details Boost 转换码按类别和值匹配。
     */
    [[nodiscard]] auto ToCode(const std::error_code& ErrorValue) noexcept
        -> Code;

} // namespace Prism::Fault
