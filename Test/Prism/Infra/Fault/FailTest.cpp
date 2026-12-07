/**
 * @file FailTest.cpp
 * @brief 验证 Fault 描述、错误码转换、成功判断和哈希。
 * @details 覆盖标准库与 Boost 错误码。
 */

#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Fault/Handling.hpp>

#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_set>

namespace
{

    /** @brief 检查若干故障码的描述非空。 */
    TEST(PrismFault, Describe)
    {
        EXPECT_FALSE(Prism::Fault::Describe(Prism::Fault::Code::Success).empty());
        EXPECT_FALSE(Prism::Fault::Describe(Prism::Fault::Code::BadMessage).empty());
        EXPECT_FALSE(Prism::Fault::Describe(Prism::Fault::Code::Timeout).empty());
    }

    /** @brief 检查缓存消息非空且引用稳定。 */
    TEST(PrismFault, CachedMessage)
    {
        EXPECT_FALSE(Prism::Fault::CachedMessage(Prism::Fault::Code::IoError).empty());
        // 缓存引用稳定
        const auto& FirstMessage = Prism::Fault::CachedMessage(Prism::Fault::Code::IoError);
        const auto& SecondMessage = Prism::Fault::CachedMessage(Prism::Fault::Code::IoError);
        EXPECT_EQ(&FirstMessage, &SecondMessage);
    }

    /** @brief 检查故障分类名称和消息。 */
    TEST(PrismFault, Category)
    {
        EXPECT_STREQ(Prism::Fault::Category().name(), "Prism::fault");
        EXPECT_FALSE(
            Prism::Fault::Category().message(static_cast<int>(Prism::Fault::Code::GenericError)).empty());
    }

    /** @brief 检查标准错误码的值和分类。 */
    TEST(PrismFault, StdConversion)
    {
        const std::error_code ErrorCode = Prism::Fault::MakeErrorCode(Prism::Fault::Code::BadMessage);
        EXPECT_TRUE(ErrorCode);
        EXPECT_EQ(ErrorCode.value(), static_cast<int>(Prism::Fault::Code::BadMessage));
        EXPECT_EQ(ErrorCode.category(), Prism::Fault::Category());
    }

    /** @brief 检查 Boost 错误码保留故障值。 */
    TEST(PrismFault, BoostConversion)
    {
        const boost::system::error_code ErrorCode =
            Prism::Fault::MakeBoostErrorCode(Prism::Fault::Code::Timeout);
        EXPECT_TRUE(ErrorCode);
        EXPECT_EQ(ErrorCode.value(), static_cast<int>(Prism::Fault::Code::Timeout));
    }

    /** @brief 检查故障码及标准、Boost 错误码的成功失败判断。 */
    TEST(PrismFault, SucceededFailed)
    {
        EXPECT_TRUE(Prism::Fault::Succeeded(Prism::Fault::Code::Success));
        EXPECT_FALSE(Prism::Fault::Failed(Prism::Fault::Code::Success));

        EXPECT_TRUE(Prism::Fault::Failed(Prism::Fault::Code::IoError));
        EXPECT_FALSE(Prism::Fault::Succeeded(Prism::Fault::Code::IoError));

        // std::error_code 分支
        const std::error_code Ok;
        EXPECT_TRUE(Prism::Fault::Succeeded(Ok));
        EXPECT_FALSE(Prism::Fault::Failed(Ok));

        const std::error_code ErrorValue = Prism::Fault::MakeErrorCode(Prism::Fault::Code::Canceled);
        EXPECT_TRUE(Prism::Fault::Failed(ErrorValue));

        // boost::system::error_code 分支
        const boost::system::error_code BoostOk;
        EXPECT_TRUE(Prism::Fault::Succeeded(BoostOk));
        const boost::system::error_code BoostError =
            Prism::Fault::MakeBoostErrorCode(Prism::Fault::Code::AuthFailed);
        EXPECT_TRUE(Prism::Fault::Failed(BoostError));
    }

    /** @brief 检查故障码可作为无序集合键。 */
    TEST(PrismFault, Hash)
    {
        std::unordered_set<Prism::Fault::Code> CodeSet;
        CodeSet.insert(Prism::Fault::Code::Success);
        CodeSet.insert(Prism::Fault::Code::IoError);
        EXPECT_EQ(CodeSet.size(), 2U);
        EXPECT_NE(CodeSet.find(Prism::Fault::Code::IoError), CodeSet.end());
    }

    /** @brief 验证异常到领域失败映射在全分支下的语义一致性。 */
    TEST(PrismFault, PropertyFromExceptionMapsAllClasses)
    {
        const auto EmptyDefault = Prism::Fault::FromException({});
        EXPECT_TRUE(EmptyDefault.Succeeded());
        const auto EmptyBlocked =
            Prism::Fault::FromException({}, Prism::Fault::Code::IoError, Prism::Fault::Code::Blocked);
        EXPECT_EQ(EmptyBlocked.Code, Prism::Fault::Code::Blocked);

        const auto BadAlloc = Prism::Fault::FromException(std::make_exception_ptr(std::bad_alloc()));
        EXPECT_EQ(BadAlloc.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(BadAlloc.Native, std::make_error_code(std::errc::not_enough_memory));

        const std::array<std::errc, 4> Errors{std::errc::connection_reset, std::errc::connection_refused,
            std::errc::timed_out, std::errc::broken_pipe};
        for (const auto ErrcValue : Errors)
        {
            const auto Native = std::make_error_code(ErrcValue);
            const auto StdResult =
                Prism::Fault::FromException(std::make_exception_ptr(std::system_error(Native)));
            EXPECT_EQ(StdResult.Native, Native);
            EXPECT_EQ(StdResult.Code, Prism::Fault::ToCode(Native));

            const boost::system::error_code BoostNative(Native);
            const auto BoostResult = Prism::Fault::FromException(
                std::make_exception_ptr(boost::system::system_error(BoostNative)));
            EXPECT_EQ(BoostResult.Native, Native);
            EXPECT_EQ(BoostResult.Code, Prism::Fault::ToCode(Native));
        }

        const auto FallbackResult = Prism::Fault::FromException(
            std::make_exception_ptr(std::runtime_error("unexpected")), Prism::Fault::Code::GenericError);
        EXPECT_EQ(FallbackResult.Code, Prism::Fault::Code::GenericError);
    }

} // namespace
