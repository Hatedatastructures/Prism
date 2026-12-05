/**
 * @file CodeTest.cpp
 * @brief 验证 Prism 错误码分类、消息和转换。
 * @details 覆盖标准与 Boost 错误码转换。
 */

#include <gtest/gtest.h>

#include <string>
#include <system_error>

#include <boost/system/error_code.hpp>

#include <Prism/Foundation/Error.hpp>

namespace
{

    /** @brief 检查协议错误分类名称。 */
    TEST(PrismError, CategoryName)
    {
        EXPECT_STREQ(Prism::ErrorCategory().name(), "prism.protocol");
    }

    /** @brief 检查错误码的值与分类。 */
    TEST(PrismError, MakeErrorCode)
    {
        const auto ErrorCode = Prism::make_error_code(Prism::Error::BadLength);
        EXPECT_TRUE(ErrorCode);
        EXPECT_EQ(ErrorCode.value(), static_cast<int>(Prism::Error::BadLength));
        EXPECT_EQ(ErrorCode.category(), Prism::ErrorCategory());
    }

    /** @brief 检查已知和未知错误值均提供非空消息。 */
    TEST(PrismError, Message)
    {
        EXPECT_FALSE(Prism::ErrorCategory().message(static_cast<int>(Prism::Error::None)).empty());
        EXPECT_FALSE(Prism::ErrorCategory().message(static_cast<int>(Prism::Error::NeedMore)).empty());
        EXPECT_FALSE(Prism::ErrorCategory().message(static_cast<int>(Prism::Error::BadAuth)).empty());
        EXPECT_FALSE(Prism::ErrorCategory().message(static_cast<int>(Prism::Error::IoError)).empty());
        // 未知值返回兜底消息
        EXPECT_FALSE(Prism::ErrorCategory().message(9999).empty());
    }

    /** @brief 检查错误枚举向 Boost 错误码转换。 */
    TEST(PrismError, BoostConversion)
    {
        // IsErrorCodeEnum 特化支持隐式转换
        const boost::system::error_code ErrorCode = Prism::Error::Timeout;
        EXPECT_TRUE(ErrorCode);
        EXPECT_EQ(ErrorCode.value(), static_cast<int>(Prism::Error::Timeout));
        EXPECT_EQ(ErrorCode.category(), Prism::ErrorCategory());
    }

    /** @brief 检查错误枚举向标准错误码转换。 */
    TEST(PrismError, StdConversion)
    {
        // std::error_code 场景（IsErrorCodeEnum 特化）
        const std::error_code ErrorCode = Prism::Error::Canceled;
        EXPECT_TRUE(ErrorCode);
        EXPECT_EQ(ErrorCode.value(), static_cast<int>(Prism::Error::Canceled));
    }

    /** @brief 检查协议错误码别名保留错误值。 */
    TEST(PrismError, ProtocolEcAlias)
    {
        Prism::ProtocolEc ProtocolErrorCode = Prism::make_error_code(Prism::Error::BrokenPipe);
        EXPECT_TRUE(ProtocolErrorCode);
        EXPECT_EQ(ProtocolErrorCode.value(), static_cast<int>(Prism::Error::BrokenPipe));
    }

    /** @brief 检查成功错误码的数值和布尔状态。 */
    TEST(PrismError, SuccessIsZero)
    {
        const auto ErrorCode = Prism::make_error_code(Prism::Error::None);
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(ErrorCode.value(), 0);
    }

} // namespace
