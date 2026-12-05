/**
 * @file CoreError.cpp
 * @brief 测试协议错误分类、消息和错误码转换。
 * @details 覆盖标准库与 Boost 错误码。
 */

#include <Prism/Foundation/Error.hpp>

#include <boost/system/error_code.hpp>

#include <string>
#include <string_view>
#include <type_traits>

#include <gtest/gtest.h>

namespace
{
    /** @brief 检查协议错误分类实例和名称。 */
    TEST(CoreError, CategoryName)
    {
        // 分类器单例：多次调用返回同一实例
        const auto& ErrorCategory = Prism::ErrorCategory();
        EXPECT_EQ(&ErrorCategory, &Prism::ErrorCategory());
        EXPECT_EQ(std::string_view(ErrorCategory.name()), "prism.protocol");
    }

    /** @brief 检查协议错误枚举对应的消息文本。 */
    TEST(CoreError, Messages)
    {
        // 遍历全部枚举值，逐个验证 Message() 精确描述（覆盖全部 case 分支）
        /** @brief 保存错误枚举值与预期消息文本。 */
        struct ExpectedMessage
        {
            /** @brief 待检查的协议错误值。 */
            Prism::Error Code;
            /** @brief 该错误预期输出的静态消息。 */
            const char* Text;
        };

        const ExpectedMessage Table[] = {
            {Prism::Error::None, "no Error"},
            {Prism::Error::NeedMore, "need more Data"},
            {Prism::Error::UnexpectedEof, "unexpected end of Stream"},
            {Prism::Error::BadLength, "bad Message length"},
            {Prism::Error::BadMagic, "bad magic or version"},
            {Prism::Error::BadAuth, "authentication Failed"},
            {Prism::Error::BadMessage, "malformed Message"},
            {Prism::Error::BadAddress, "invalid Target Address"},
            {Prism::Error::NotOpen, "Stream not Open"},
            {Prism::Error::Canceled, "operation canceled"},
            {Prism::Error::Timeout, "operation timed out"},
            {Prism::Error::BrokenPipe, "broken pipe"},
            {Prism::Error::ProtocolError, "Protocol State Error"},
            {Prism::Error::KdfError, "key derivation Failed"},
            {Prism::Error::Unsupported, "unsupported feature"},
            {Prism::Error::IoError, "io Error"},
            {Prism::Error::CryptoError, "cryptographic operation failed"},
        };
        for (const auto& [Code, Text] : Table)
        {
            EXPECT_EQ(Prism::ErrorCategory().message(static_cast<int>(Code)), Text)
                << "Message(" << static_cast<int>(Code) << ") mismatch";
        }
    }

    /** @brief 检查越界错误值使用兜底消息。 */
    TEST(CoreError, UnknownMessage)
    {
        // default 分支：正数/负数越界均返回 "unknown Protocol Error"
        EXPECT_EQ(Prism::ErrorCategory().message(1000), "unknown Protocol Error");
        EXPECT_EQ(Prism::ErrorCategory().message(-1), "unknown Protocol Error");
    }

    /** @brief 检查显式错误码及零值成功状态。 */
    TEST(CoreError, MakeErrorCode)
    {
        // 显式构造：value 与 Category 精确匹配
        const boost::system::error_code ErrorCode = Prism::make_error_code(Prism::Error::NeedMore);
        EXPECT_EQ(ErrorCode.value(), static_cast<int>(Prism::Error::NeedMore));
        EXPECT_EQ(std::string_view(ErrorCode.category().name()), "prism.protocol");
        EXPECT_TRUE(ErrorCode) << "非零错误码应判为失败";

        // 零值错误码判为成功
        const boost::system::error_code Ok = Prism::make_error_code(Prism::Error::None);
        EXPECT_FALSE(Ok);
        EXPECT_EQ(Ok.value(), 0);
    }

    /** @brief 检查标准与 Boost 错误码特化及转换。 */
    TEST(CoreError, ErrorCodeEnumTraits)
    {
        // 特化生效：std 与 boost 双路 IsErrorCodeEnum 均为 true
        static_assert(std::is_error_code_enum<Prism::Error>::value);
        static_assert(boost::system::is_error_code_enum<Prism::Error>::value);

        // std::error_code 隐式转换（经 make_error_code → boost → std 转换链）
        const std::error_code ErrorCode = Prism::Error::BadLength;
        EXPECT_EQ(ErrorCode.value(), static_cast<int>(Prism::Error::BadLength));
        EXPECT_EQ(ErrorCode.message(), "bad Message length");

        // boost::system::error_code 隐式转换（boost 特化直接生效）
        const boost::system::error_code BoostErrorCode = Prism::Error::Timeout;
        EXPECT_EQ(BoostErrorCode.value(), static_cast<int>(Prism::Error::Timeout));
        EXPECT_EQ(BoostErrorCode.message(), "operation timed out");
    }
} // namespace
