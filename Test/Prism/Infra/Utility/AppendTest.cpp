#include <Prism/Infra/Text/FixedText.hpp>
#include <Prism/Infra/Text/Hex.hpp>
#include <Prism/Infra/Text/Redaction.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <random>
#include <string>
#include <string_view>

namespace
{
    using Prism::Text::FixedText;

    constexpr char Sample[] = "a\0B\xff"
                              "c123456789";
    constexpr std::string_view Bytes{Sample, sizeof(Sample) - 1U};

    template <std::size_t Capacity>
    auto CheckAppendPairs()
        -> void
    {
        for (std::size_t First = 0; First <= Bytes.size(); ++First)
        {
            for (std::size_t Next = 0; Next <= Bytes.size(); ++Next)
            {
                SCOPED_TRACE(::testing::Message() << Capacity << '/' << First << '/' << Next);
                const auto Prefix = Bytes.substr(0, First);
                const auto Suffix = Bytes.substr(Bytes.size() - Next);
                FixedText<Capacity> Text(Prefix);
                Text.Append(Suffix);
                Text.Append({});
                const auto Expected = std::string(Prefix).append(Suffix);
                EXPECT_EQ(Text.View(), std::string_view(Expected).substr(0, Capacity));
                EXPECT_EQ(Text.Empty(), Text.View().empty());
                EXPECT_EQ(Text.Truncated(), Expected.size() > Capacity);
            }
        }
    }

    TEST(FixedText, AppendKeepsTheBoundedPrefixAndOverflowFlag)
    {
        CheckAppendPairs<0U>();
        CheckAppendPairs<1U>();
        CheckAppendPairs<8U>();
        CheckAppendPairs<16U>();
    }

    TEST(FixedText, BorrowedSlicesMatchSuccessivePushBacks)
    {
        constexpr std::size_t Capacity = 8U;
        const auto Full = Bytes.substr(0, Capacity);
        for (std::size_t Size = 0; Size <= Capacity; ++Size)
        {
            for (std::size_t Offset = 0; Offset <= Capacity; ++Offset)
            {
                for (std::size_t Count = 0; Count <= Capacity - Offset; ++Count)
                {
                    SCOPED_TRACE(::testing::Message() << Size << '/' << Offset << '/' << Count);
                    FixedText<Capacity> Text(Full);
                    auto Reference = Text;
                    const auto Source = Text.View().substr(Offset, Count);
                    const auto ReferenceSource = Reference.View().substr(Offset, Count);
                    Text = FixedText<Capacity>(Full.substr(0, Size));
                    Reference = Text;
                    for (const auto Character : ReferenceSource)
                    {
                        Reference.PushBack(Character);
                    }
                    Text.Append(Source);
                    EXPECT_EQ(Text.View(), Reference.View());
                    EXPECT_EQ(Text.Truncated(), Reference.Truncated());
                }
            }
        }
    }

    TEST(FixedText, NumberFailurePreservesPrefixAndTruncationAcrossLaterAppends)
    {
        FixedText<4U> Text;
        Text.AppendNumber(12);
        EXPECT_EQ(Text.View(), "12");
        EXPECT_FALSE(Text.Truncated());
        Text.AppendNumber(345);
        EXPECT_EQ(Text.View(), "12");
        EXPECT_TRUE(Text.Truncated());
        Text.Append("ab");
        EXPECT_EQ(Text.View(), "12ab");
        EXPECT_TRUE(Text.Truncated());
    }

    TEST(Redaction, PropertyRedactsSensitiveAssignmentsAndIsIdempotent)
    {
        constexpr std::array<std::string_view, 6> SensitiveNames{"password", "Token", "API_KEY", "Secret",
            "Refresh-Token", "psk"};
        constexpr std::array<std::string_view, 4> BenignNames{"token_id", "user", "port", "mode"};
        std::mt19937_64 Rng(0x52454441ULL);
        for (int Case = 0; Case < 120; ++Case)
        {
            std::string Input;
            std::vector<std::string> Secrets;
            std::vector<std::string> BenignValues;
            const int Terms = static_cast<int>(Rng() % 5) + 1;
            for (int Term = 0; Term < Terms; ++Term)
            {
                if (Term > 0)
                {
                    Input.push_back(' ');
                }
                char Sep = ':';
                if ((Rng() % 2) == 0)
                {
                    Sep = '=';
                }
                if ((Rng() % 2) == 0)
                {
                    const auto Name = SensitiveNames[Rng() % SensitiveNames.size()];
                    const auto Secret = "secval_" + std::to_string(Case) + "_" + std::to_string(Term);
                    Secrets.push_back(Secret);
                    Input.append(Name);
                    Input.push_back(Sep);
                    if ((Rng() % 2) == 0)
                    {
                        Input.push_back('"');
                        Input.append(Secret);
                        Input.append("\\\"tail\"");
                    }
                    else
                    {
                        Input.append(Secret);
                    }
                }
                else
                {
                    const auto Name = BenignNames[Rng() % BenignNames.size()];
                    const auto Value = "pubval_" + std::to_string(Case) + "_" + std::to_string(Term);
                    BenignValues.push_back(Value);
                    Input.append(Name);
                    Input.push_back(Sep);
                    Input.append(Value);
                }
            }
            const auto Once = Prism::Text::RedactSensitiveText(Input);
            const auto Twice = Prism::Text::RedactSensitiveText(Once);
            EXPECT_EQ(Twice, Once);
            for (const auto& Secret : Secrets)
            {
                EXPECT_EQ(Once.find(Secret), std::string::npos);
            }
            for (const auto& Value : BenignValues)
            {
                EXPECT_NE(Once.find(Value), std::string::npos);
            }
        }
    }

    TEST(Hex, PropertyEncodeDecodeRoundtripAndRejectsInvalidChars)
    {
        for (int ByteValue = 0; ByteValue < 256; ++ByteValue)
        {
            const auto Ch = static_cast<char>(ByteValue);
            const auto Nibble = Prism::Text::HexNibble(Ch);
            if (Ch >= '0' && Ch <= '9')
            {
                EXPECT_EQ(Nibble, Ch - '0');
            }
            else if (Ch >= 'a' && Ch <= 'f')
            {
                EXPECT_EQ(Nibble, Ch - 'a' + 10);
            }
            else if (Ch >= 'A' && Ch <= 'F')
            {
                EXPECT_EQ(Nibble, Ch - 'A' + 10);
            }
            else
            {
                EXPECT_EQ(Nibble, -1);
            }
        }

        std::mt19937_64 Rng(0x48455850ULL);
        for (int Case = 0; Case < 150; ++Case)
        {
            const std::size_t Len = static_cast<std::size_t>(Rng() % 65U);
            std::vector<std::uint8_t> Bytes(Len);
            for (auto& Item : Bytes)
            {
                Item = static_cast<std::uint8_t>(Rng());
            }
            const auto Encoded = Prism::Text::EncodeHexLower(Bytes);
            ASSERT_EQ(Encoded.size(), Len * 2U);
            for (std::size_t I = 0; I < Len; ++I)
            {
                const int Hi = Prism::Text::HexNibble(Encoded[I * 2U]);
                const int Lo = Prism::Text::HexNibble(Encoded[I * 2U + 1U]);
                const int HiUpper = Prism::Text::HexNibble(
                    static_cast<char>(std::toupper(static_cast<unsigned char>(Encoded[I * 2U]))));
                ASSERT_GE(Hi, 0);
                ASSERT_GE(Lo, 0);
                EXPECT_EQ(HiUpper, Hi);
                EXPECT_EQ(static_cast<std::uint8_t>((Hi << 4) | Lo), Bytes[I]);
            }
        }

        const std::array<std::uint8_t, 8> SampleFixed{1U, 2U, 3U, 4U, 0x0aU, 0xbcU, 0xdeU, 0xf0U};
        const auto FixedHex = Prism::Text::EncodeHexLowerArray(SampleFixed);
        EXPECT_EQ(std::string_view(FixedHex.data(), FixedHex.size()), "010203040abcdef0");
    }
} // namespace
