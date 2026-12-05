/** @file Errors.cpp @brief 启动与资源异常的错误码和来源位置回归。 */
#include <Prism/Foundation/Exception/Deviant.hpp>
#include <Prism/Foundation/Fault/Category.hpp>

#include <gtest/gtest.h>

#include <format>
#include <source_location>
#include <string>
#include <string_view>
#include <type_traits>

namespace
{
    namespace Fault = Prism::Fault;

    /** @brief 使用生产异常基类的错误码、来源位置与输出格式。 */
    class ExposedDeviant final : public Prism::Exception::Deviant
    {
    public:
        using Prism::Exception::Deviant::Deviant;

        /** @brief 返回输出中使用的测试异常名称。 @return 固定文本 EXPOSED。 */
        [[nodiscard]] auto TypeName() const noexcept
            -> std::string_view override
        {
            return "EXPOSED";
        }
    };
} // namespace

TEST(ExceptionDeviant, AbstractBase)
    {
        // Deviant 为抽象基类：必须实现 TypeName() 才能实例化
        static_assert(std::is_abstract_v<Prism::Exception::Deviant>);
        const ExposedDeviant Error(Fault::MakeErrorCode(Fault::Code::Eof));
        EXPECT_EQ(Error.TypeName(), "EXPOSED");
    }

TEST(ExceptionDeviant, ConstructWithCodeAndDesc)
    {
        // 错误码 + 描述：What() = "Message: desc"
        const ExposedDeviant Error(Fault::MakeErrorCode(Fault::Code::Eof), "Stream ended");
        EXPECT_EQ(std::string(Error.what()), "eof: Stream ended");
    }

TEST(ExceptionDeviant, ConstructWithCodeNoDesc)
    {
        // 仅错误码：What() = 错误码消息本身
        const ExposedDeviant Error(Fault::MakeErrorCode(Fault::Code::Timeout));
        EXPECT_EQ(std::string(Error.what()), "timeout");
    }

TEST(ExceptionDeviant, ConstructWithStringGenericError)
    {
        // 字符串构造：回退到 generic_error 错误码
        const ExposedDeviant Error(std::string("legacy Message"));
        EXPECT_EQ(Error.ErrorCode().value(), static_cast<int>(Fault::Code::GenericError));
        EXPECT_EQ(std::string(Error.what()), "generic_error: legacy Message");
    }

TEST(ExceptionDeviant, ConstructFormatted)
    {
        // 格式化构造：格式参数被替换
        const ExposedDeviant Error(std::source_location::current(), "format Error {}", 42);
        EXPECT_EQ(std::string(Error.what()), "generic_error: format Error 42");
    }

TEST(ExceptionDeviant, ErrorCodeAccessors)
    {
        // ErrorCode() 保留值与分类
        const ExposedDeviant Error(Fault::MakeErrorCode(Fault::Code::ParseError), "bad");
        const auto &Code = Error.ErrorCode();
        EXPECT_EQ(Code.value(), static_cast<int>(Fault::Code::ParseError));
        EXPECT_EQ(std::string_view(Code.category().name()), "Prism::fault");
        EXPECT_EQ(Code.message(), "parse_error");
    }

TEST(ExceptionDeviant, LocationAndFilename)
    {
        // 位置捕获：文件名、行号有效；Filename() 仅纯文件名
        const ExposedDeviant Error(Fault::MakeErrorCode(Fault::Code::Eof));
        const auto &Location = Error.Location();
        ASSERT_TRUE(Location.file_name());
        EXPECT_TRUE(std::string_view(Location.file_name()).ends_with("Errors.cpp"));
        EXPECT_GT(Location.line(), 0);

        const std::string FileName = Error.Filename();
        EXPECT_EQ(FileName, "Errors.cpp");
        EXPECT_EQ(FileName.find('/'), std::string::npos);
        EXPECT_EQ(FileName.find('\\'), std::string::npos);
    }

TEST(ExceptionDeviant, DumpExactFormat)
    {
        // Dump() 完整格式：[Filename:line] [TYPE:value] Message
        const ExposedDeviant Error(Fault::MakeErrorCode(Fault::Code::Eof), "Stream ended");
        const std::string Expected = std::format("[{}:{}] [EXPOSED:{}] {}", Error.Filename(),
                                                 Error.Location().line(), Error.ErrorCode().value(),
                                                 Error.what());
        EXPECT_EQ(Error.Dump(), Expected);
    }

TEST(ExceptionDeviant, CopySemantics)
    {
        // 拷贝：错误码、消息与 Dump 完全一致
        const ExposedDeviant Original(Fault::MakeErrorCode(Fault::Code::ConnectionReset), "peer Reset");
        const ExposedDeviant Copied(Original);
        EXPECT_EQ(Copied.ErrorCode().value(), Original.ErrorCode().value());
        EXPECT_STREQ(Copied.what(), Original.what());
        EXPECT_EQ(Copied.Dump(), Original.Dump());
    }

TEST(ExceptionDeviant, TypeNameOverride)
    {
        // 子类实现 TypeName()，Dump() 中体现
        const ExposedDeviant Error(Fault::MakeErrorCode(Fault::Code::Eof), "x");
        EXPECT_TRUE(Error.Dump().contains("[EXPOSED:3]"));
    }
