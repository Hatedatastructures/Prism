/** @file FieldProp.cpp
 * @brief 通过请求和响应入口核对 HTTP 字段字节规则。
 */
#include <Prism/Infra/Http/RequestFields.hpp>
#include <Prism/Infra/Http/ResponseFields.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

namespace
{
    auto CheckLength(const std::string& Digits, const std::optional<std::uint64_t> Expected)
        -> void
    {
        SCOPED_TRACE(Digits);
        const auto Block = "Content-Length: " + Digits;
        const auto Request = Prism::Http11::HeaderFields::Parse(Block);
        const auto Response = Prism::Http11::ParseResponseHeaders(Block, false);
        ASSERT_EQ(Request.has_value(), Expected.has_value());
        ASSERT_EQ(Response.has_value(), Expected.has_value());
        if (Expected)
        {
            EXPECT_EQ(Request->ContentLength, *Expected);
            EXPECT_EQ(Response->ContentLength, *Expected);
        }
    }
} // namespace

TEST(HttpFieldText, RequestAndResponseAgreeWithAllByteValues)
{
    constexpr std::string_view Tokens{
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~"};
    for (unsigned int Byte = 0; Byte < 256U; ++Byte)
    {
        SCOPED_TRACE(Byte);
        const auto Character = static_cast<char>(static_cast<unsigned char>(Byte));
        const auto NameBlock = std::string(1, Character) + ":x";
        const bool NameAllowed = Tokens.find(Character) != std::string_view::npos;
        EXPECT_EQ(Prism::Http11::HeaderFields::Parse(NameBlock).has_value(), NameAllowed);
        EXPECT_EQ(Prism::Http11::ParseResponseHeaders(NameBlock, false).has_value(), NameAllowed);

        const auto ValueBlock = std::string("X:v") + Character + "z";
        const bool ValueAllowed = Byte == 9U || (Byte >= 32U && Byte != 127U);
        EXPECT_EQ(Prism::Http11::HeaderFields::Parse(ValueBlock).has_value(), ValueAllowed);
        EXPECT_EQ(Prism::Http11::ParseResponseHeaders(ValueBlock, false).has_value(), ValueAllowed);
    }
}

TEST(HttpFieldText, MediaTypeIgnoresAsciiCaseOuterWhitespaceAndParameters)
{
    constexpr std::string_view Lower{"audio/ogg"};
    constexpr std::array<std::size_t, 8> Letters{0, 1, 2, 3, 4, 6, 7, 8};
    constexpr std::array<std::string_view, 3> Padding{"", " ", "\t "};
    constexpr std::array<std::string_view, 2> Suffixes{"", "; key=value"};
    for (unsigned int Mask = 0; Mask < 256U; ++Mask)
    {
        std::string Media(Lower);
        for (std::size_t Bit = 0; Bit < Letters.size(); ++Bit)
        {
            if ((Mask & (1U << Bit)) != 0)
            {
                Media[Letters[Bit]] = static_cast<char>(Media[Letters[Bit]] - ('a' - 'A'));
            }
        }
        for (const auto Ows : Padding)
        {
            for (const auto Suffix : Suffixes)
            {
                std::string Block{"cOnTeNt-TyPe:"};
                Block.append(Ows).append(Media).append(Ows).append(Suffix);
                SCOPED_TRACE(Block);
                const auto Request = Prism::Http11::HeaderFields::Parse(Block);
                const auto Response = Prism::Http11::ParseResponseHeaders(Block, false);
                ASSERT_TRUE(Request.has_value());
                ASSERT_TRUE(Response.has_value());
                EXPECT_TRUE(Request->ContentTypeIs(Lower));
                EXPECT_TRUE(Response->ContentTypeIs(Lower));
                EXPECT_FALSE(Request->ContentTypeIs("audio/og"));
                EXPECT_FALSE(Response->ContentTypeIs("audio/og"));
            }
        }
    }
}

TEST(HttpFieldText, DecimalLengthRangeAndDuplicatePolicies)
{
    constexpr auto MaxLength = std::numeric_limits<std::uint64_t>::max();
    for (unsigned int Digit = 0; Digit < 10U; ++Digit)
    {
        const auto Last = static_cast<char>('0' + Digit);
        for (const auto Zeros : {0U, 1U, 17U})
        {
            const auto Prefix = std::string(Zeros, '0');
            CheckLength(Prefix + Last, Digit);
            const auto Boundary = Prefix + "1844674407370955161" + Last;
            if (Digit <= 5U)
            {
                CheckLength(Boundary, MaxLength - (5U - Digit));
            }
            else
            {
                CheckLength(Boundary, std::nullopt);
            }
        }
    }
    for (const auto Invalid : {"", "-1", "+1", "1x", "1 0", "0xff"})
    {
        CheckLength(Invalid, std::nullopt);
    }
    for (unsigned int First = 0; First < 10U; ++First)
    {
        for (unsigned int Second = 0; Second < 10U; ++Second)
        {
            const auto Block =
                "Content-Length: " + std::to_string(First) + "\r\nContent-Length: " + std::to_string(Second);
            SCOPED_TRACE(Block);
            EXPECT_FALSE(Prism::Http11::HeaderFields::Parse(Block).has_value());
            EXPECT_EQ(Prism::Http11::ParseResponseHeaders(Block, false).has_value(), First == Second);
            const auto Ignored = Prism::Http11::ParseResponseHeaders(Block, true);
            ASSERT_TRUE(Ignored.has_value());
            EXPECT_EQ(Ignored->ContentLength, Second);
            EXPECT_EQ(Ignored->ContentLengthFieldCount, 2U);
        }
    }
}

TEST(HttpFieldText, TransferCodingListsRetainRequestAndResponsePolicies)
{
    struct CodingCase final
    {
        std::string_view Text;
        bool Valid;
        bool Chunked;
    };

    constexpr std::array Parts{CodingCase{"gzip", true, false}, CodingCase{"gZiP; n=tOk", true, false},
        CodingCase{R"(ext ; p = "x,\"y" ; q="")", true, false}, CodingCase{"ChUnKeD", true, true},
        CodingCase{"chunked; p=x", false, false}, CodingCase{"gzip; k=", false, false},
        CodingCase{"ext; p=\"x\\", false, false}, CodingCase{"", false, false}};
    constexpr std::array<std::string_view, 3> Joins{",", " \t,\t ", "\r\nTransfer-Encoding: "};
    for (const auto& First : Parts)
    {
        for (const auto& Second : Parts)
        {
            for (const auto Join : Joins)
            {
                std::string Block{"Transfer-Encoding: \t"};
                Block.append(First.Text).append(Join).append(Second.Text).append(" \t");
                SCOPED_TRACE(Block);
                const auto Expected = First.Valid && !First.Chunked && Second.Valid;
                const auto Request = Prism::Http11::HeaderFields::Parse(Block);
                EXPECT_EQ(Request.has_value(), Expected && Second.Chunked);
                if (Request)
                {
                    EXPECT_TRUE(Request->HasTransferEncoding);
                    EXPECT_TRUE(Request->FinalTransferCodingChunked);
                }
                for (const bool IgnoreFraming : {false, true})
                {
                    const auto Response = Prism::Http11::ParseResponseHeaders(Block, IgnoreFraming);
                    ASSERT_EQ(Response.has_value(), Expected);
                    if (Response)
                    {
                        EXPECT_TRUE(Response->HasTransferEncoding);
                        EXPECT_EQ(Response->FinalTransferCodingChunked, Second.Chunked);
                        EXPECT_EQ(Response->TransferCodingCount, 2U);
                    }
                }
            }
        }
    }
}
