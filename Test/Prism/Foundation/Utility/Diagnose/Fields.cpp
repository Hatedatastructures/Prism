/**
 * @file Fields.cpp
 * @brief 字段编译期类型约束、截断和敏感值处理测试。
 */

#include <gtest/gtest.h>

#include <Prism/Foundation/Utility/Diagnose/FieldCodec.hpp>
#include <Prism/Foundation/Utility/Diagnose/FieldKey.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogContext.hpp>
#include <Prism/Foundation/Utility/Diagnose/Detail/CtxSnap.hpp>

#include <string>
#include <string_view>
#include <utility>

namespace
{

    using Prism::Diagnose::FieldId;
    using Prism::Diagnose::FieldValueCompatible;
    using Prism::Diagnose::Fields::NativeError;
    using Prism::Diagnose::Fields::Route;
    using Prism::Diagnose::Fields::Session;
    using Prism::Diagnose::Fields::Worker;
    using Prism::Diagnose::LogContext;
    using Prism::Diagnose::RenderMode;
    using Prism::Diagnose::Detail::CapturedField;
    using Prism::Diagnose::Detail::CtxSnap;

    static_assert(FieldValueCompatible<decltype(Worker), Prism::WorkerId>);
    static_assert(!FieldValueCompatible<decltype(Worker), Prism::SessionId>);
    static_assert(FieldValueCompatible<decltype(Route), std::string_view>);
    static_assert(FieldValueCompatible<decltype(Route), std::string>);

    /**
     * @brief 捕获实际上下文快照并取出指定字段。
     * @param Context 同步借用的日志上下文。
     * @param Id 要查找的字段标识。
     * @return 拥有型字段；捕获或查找失败时记录测试失败并返回默认字段。
     */
    auto CaptureField(const LogContext& Context, const FieldId Id)
        -> CapturedField
    {
        CtxSnap Snapshot;
        if (!Snapshot.Capture(Context))
        {
            ADD_FAILURE() << "context capture failed";
            return {};
        }
        auto Captured = Snapshot.Decode(RenderMode::Structured, {});
        for (auto& Field : Captured.Fields)
        {
            if (Field.Id == Id)
            {
                return std::move(Field);
            }
        }
        ADD_FAILURE() << "field not found";
        return {};
    }

    /** @brief 检查短文本在 UTF-8 边界截断及长度。 */
    TEST(PrismDiagnose, ContextTruncatesShortTextAtUtf8Boundaries)
    {
        std::string Input;
        for (std::size_t Index = 0; Index < 32U; ++Index)
        {
            Input.append("路");
        }

        const auto Context = LogContext::Empty().With(Route, Input);
        ASSERT_FALSE(Context.Failed());
        const auto Encoded = CaptureField(Context, FieldId::Route);
        std::string Expected;
        for (std::size_t Index = 0; Index < 16U; ++Index)
        {
            Expected.append("路");
        }
        Expected.append("...[truncated]");

        EXPECT_TRUE(Encoded.Truncated);
        EXPECT_EQ(Encoded.Text, Expected);
        EXPECT_LE(Encoded.Text.size(), 64U);
    }

    /** @brief 检查敏感字段的编码结果已脱敏。 */
    TEST(PrismDiagnose, ContextRedactsSensitiveDescriptorBeforeCapture)
    {
        constexpr std::string_view Canary{"token=field-canary"};
        const auto Persistent = LogContext::Empty().With(NativeError, Canary);
        const auto Transient = LogContext::Empty().TryWith(NativeError, Canary);
        ASSERT_FALSE(Persistent.Failed());
        ASSERT_TRUE(Transient.has_value());
        for (const auto* Context : {&Persistent, &*Transient})
        {
            const auto Encoded = CaptureField(*Context, FieldId::NativeError);
            EXPECT_EQ(Encoded.Text, "token=<redacted>");
            EXPECT_EQ(Encoded.Text.find("field-canary"), std::string::npos);
            EXPECT_FALSE(Encoded.Truncated);
        }
    }

    /** @brief 检查含转义引号的秘密值被脱敏。 */
    TEST(PrismDiagnose, ContextRedactsSensitiveValuesWithEscapedQuotes)
    {
        constexpr std::string_view Input{R"({"password":"prefix\"suffix-canary","token":"token-tail"})"};
        const auto Context = LogContext::Empty().With(NativeError, Input);
        ASSERT_FALSE(Context.Failed());
        const auto Encoded = CaptureField(Context, FieldId::NativeError);

        EXPECT_EQ(Encoded.Text, R"({"password":"<redacted>","token":"<redacted>"})");
        EXPECT_EQ(Encoded.Text.find("suffix-canary"), std::string::npos);
        EXPECT_EQ(Encoded.Text.find("token-tail"), std::string::npos);
        EXPECT_FALSE(Encoded.Truncated);
    }

    /** @brief 检查 worker 和 session 标识编码值。 */
    TEST(PrismDiagnose, ContextNumericIdentityPreservesStrongTypes)
    {
        const auto Context = LogContext::Empty()
                                 .With(Worker, Prism::WorkerId{41})
                                 .With(Session, Prism::SessionId{73});
        ASSERT_FALSE(Context.Failed());
        ASSERT_TRUE(Context.WorkerId());
        ASSERT_TRUE(Context.SessionId());
        EXPECT_EQ(Context.WorkerId()->Value(), 41U);
        EXPECT_EQ(Context.SessionId()->Value(), 73U);
    }

} // namespace
