/**
 * @file CodingList.cpp
 * @brief 解析 HTTP 传输构建及其参数。
 */
#include "CodingList.hpp"

#include "FieldText.hpp"

namespace Prism::Http11
{
    namespace
    {
        auto SkipOws(std::string_view Value, std::size_t& Offset) noexcept
            -> void
        {
            while (Offset < Value.size() && (Value[Offset] == ' ' || Value[Offset] == '\t'))
            {
                ++Offset;
            }
        }

        [[nodiscard]] auto ReadToken(std::string_view Value, std::size_t& Offset) noexcept
            -> std::string_view
        {
            const auto Start = Offset;
            while (Offset < Value.size() && FieldText::IsTokenChar(Value[Offset]))
            {
                ++Offset;
            }
            return Value.substr(Start, Offset - Start);
        }

        [[nodiscard]] auto ParseQuotedValue(std::string_view Value, std::size_t& Offset) noexcept
            -> bool
        {
            if (Offset == Value.size() || Value[Offset++] != '"')
            {
                return false;
            }
            while (Offset < Value.size())
            {
                const auto Character = Value[Offset++];
                if (Character == '"')
                {
                    return true;
                }
                if (Character == '\\')
                {
                    if (Offset == Value.size() || !FieldText::IsFieldValueChar(Value[Offset++]))
                    {
                        return false;
                    }
                }
                else if (!FieldText::IsFieldValueChar(Character))
                {
                    return false;
                }
            }
            return false;
        }
    } // namespace

    auto CodingList::Append(std::string_view Value) noexcept
        -> bool
    {
        Value = FieldText::TrimOws(Value);
        if (Value.empty())
        {
            return false;
        }
        auto Next = *this;
        std::size_t Offset = 0;
        while (Offset < Value.size())
        {
            SkipOws(Value, Offset);
            const auto Coding = ReadToken(Value, Offset);
            if (Coding.empty() || Next.FinalChunked)
            {
                return false;
            }
            bool HasParameters = false;
            while (true)
            {
                SkipOws(Value, Offset);
                if (Offset == Value.size() || Value[Offset] != ';')
                {
                    break;
                }
                HasParameters = true;
                ++Offset;
                SkipOws(Value, Offset);
                if (ReadToken(Value, Offset).empty())
                {
                    return false;
                }
                SkipOws(Value, Offset);
                if (Offset == Value.size() || Value[Offset++] != '=')
                {
                    return false;
                }
                SkipOws(Value, Offset);
                if (Offset == Value.size())
                {
                    return false;
                }
                if (Value[Offset] == '"')
                {
                    if (!ParseQuotedValue(Value, Offset))
                    {
                        return false;
                    }
                }
                else if (ReadToken(Value, Offset).empty())
                {
                    return false;
                }
            }
            const auto IsChunked = FieldText::EqualAscii(Coding, "chunked");
            if (IsChunked && HasParameters)
            {
                return false;
            }
            Next.FinalChunked = IsChunked;
            ++Next.Count;
            if (Offset == Value.size())
            {
                *this = Next;
                return true;
            }
            if (Value[Offset++] != ',')
            {
                return false;
            }
        }
        return false;
    }
} // namespace Prism::Http11
