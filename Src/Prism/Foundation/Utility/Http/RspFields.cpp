/**
 * @file RspFields.cpp
 * @brief HTTP/1.1 响应头和 trailer framing 校验实现。
 */
#include <Prism/Foundation/Utility/Http/RspFields.hpp>

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string_view>
#include <system_error>

namespace Prism::Http11
{
    namespace
    {
        [[nodiscard]] auto IsDigit(const char Character) noexcept
            -> bool
        {
            return Character >= '0' && Character <= '9';
        }

        [[nodiscard]] auto IsTokenChar(const char Character) noexcept
            -> bool
        {
            const auto Byte = static_cast<unsigned char>(Character);
            if ((Byte >= 'A' && Byte <= 'Z') || (Byte >= 'a' && Byte <= 'z') || (Byte >= '0' && Byte <= '9'))
            {
                return true;
            }
            constexpr std::string_view Punctuation{"!#$%&'*+-.^_`|~"};
            return Punctuation.find(Character) != std::string_view::npos;
        }

        [[nodiscard]] auto IsFieldValueChar(const char Character) noexcept
            -> bool
        {
            const auto Byte = static_cast<unsigned char>(Character);
            return Byte == '\t' || (Byte >= 0x20U && Byte != 0x7fU);
        }

        auto TrimTrailingOws(std::string_view& Value) noexcept
            -> void
        {
            while (!Value.empty() && (Value.back() == ' ' || Value.back() == '\t'))
            {
                Value.remove_suffix(1);
            }
        }

        [[nodiscard]] auto TrimOws(std::string_view Value) noexcept
            -> std::string_view
        {
            while (!Value.empty() && (Value.front() == ' ' || Value.front() == '\t'))
            {
                Value.remove_prefix(1);
            }
            TrimTrailingOws(Value);
            return Value;
        }

        [[nodiscard]] auto ResponseIequals(std::string_view Left, std::string_view Right) noexcept
            -> bool
        {
            if (Left.size() != Right.size())
            {
                return false;
            }
            for (std::size_t Index = 0; Index < Left.size(); ++Index)
            {
                auto A = static_cast<unsigned char>(Left[Index]);
                auto B = static_cast<unsigned char>(Right[Index]);
                if (A >= 'A' && A <= 'Z')
                {
                    A = static_cast<unsigned char>(A + ('a' - 'A'));
                }
                if (B >= 'A' && B <= 'Z')
                {
                    B = static_cast<unsigned char>(B + ('a' - 'A'));
                }
                if (A != B)
                {
                    return false;
                }
            }
            return true;
        }

        /** @brief 记录响应传输编码中分块编码的位置和数量。 */
        struct TransferCodingState final
        {
            bool ChunkedSeen{false};
            bool FinalChunked{false};
            std::size_t Count{0};
        };

        /** @brief 借用一个响应字段的名称和值。 */
        struct ResponseField final
        {
            std::string_view Name;
            std::string_view Value;
        };

        /** @brief 配置响应字段解析对正文分帧及尾部字段的处理。 */
        struct ResponseFieldParseOptions final
        {
            bool IgnoreBodyFraming{false};
            bool Trailer{false};
        };

        /** @brief 保存响应字段解析选项、传输编码和提取结果。 */
        struct ResponseFieldParseState final
        {
            ResponseFieldParseOptions Options;
            TransferCodingState TransferCodings;
            RspFields Metadata;
        };

        [[nodiscard]] auto ParseDecimal(std::string_view Value, std::uint64_t& Output) noexcept
            -> bool
        {
            if (Value.empty())
            {
                return false;
            }
            for (const auto Character : Value)
            {
                if (!IsDigit(Character))
                {
                    return false;
                }
            }
            const auto [Next, ErrorCode] = std::from_chars(Value.data(), Value.data() + Value.size(), Output);
            return ErrorCode == std::errc{} && Next == Value.data() + Value.size();
        }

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
            while (Offset < Value.size() && IsTokenChar(Value[Offset]))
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
                    if (Offset == Value.size() || !IsFieldValueChar(Value[Offset++]))
                    {
                        return false;
                    }
                }
                else if (!IsFieldValueChar(Character))
                {
                    return false;
                }
            }
            return false;
        }

        [[nodiscard]] auto ParseTransferCodingValue(std::string_view Value,
                                                    TransferCodingState& State) noexcept
            -> bool
        {
            Value = TrimOws(Value);
            if (Value.empty())
            {
                return false;
            }
            std::size_t Offset = 0;
            while (Offset < Value.size())
            {
                SkipOws(Value, Offset);
                const auto Coding = ReadToken(Value, Offset);
                if (Coding.empty() || State.ChunkedSeen)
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
                const auto IsChunked = ResponseIequals(Coding, "chunked");
                if (IsChunked && HasParameters)
                {
                    return false;
                }
                State.ChunkedSeen = State.ChunkedSeen || IsChunked;
                State.FinalChunked = IsChunked;
                ++State.Count;
                SkipOws(Value, Offset);
                if (Offset == Value.size())
                {
                    return true;
                }
                if (Value[Offset++] != ',')
                {
                    return false;
                }
            }
            return false;
        }

        [[nodiscard]] auto ParseFieldLine(std::string_view Line, ResponseField& Output) noexcept
            -> bool
        {
            if (Line.empty() || Line.front() == ' ' || Line.front() == '\t')
            {
                return false;
            }
            const auto Colon = Line.find(':');
            if (Colon == std::string_view::npos || Colon == 0U)
            {
                return false;
            }
            Output.Name = Line.substr(0, Colon);
            Output.Value = Line.substr(Colon + 1U);
            for (const auto Character : Output.Name)
            {
                if (!IsTokenChar(Character))
                {
                    return false;
                }
            }
            for (const auto Character : Output.Value)
            {
                if (!IsFieldValueChar(Character))
                {
                    return false;
                }
            }
            return true;
        }

        [[nodiscard]] auto IsForbiddenTrailer(std::string_view Name) noexcept
            -> bool
        {
            return ResponseIequals(Name, "content-length") || ResponseIequals(Name, "transfer-encoding") ||
                ResponseIequals(Name, "trailer") || ResponseIequals(Name, "connection") ||
                ResponseIequals(Name, "host") || ResponseIequals(Name, "upgrade");
        }

        [[nodiscard]] auto ApplyResponseField(const ResponseField& Field,
                                              ResponseFieldParseState& State) noexcept
            -> bool
        {
            if (State.Options.Trailer && IsForbiddenTrailer(Field.Name))
            {
                return false;
            }
            const auto Value = TrimOws(Field.Value);
            if (ResponseIequals(Field.Name, "content-length"))
            {
                std::uint64_t Length = 0;
                if (!ParseDecimal(Value, Length))
                {
                    return false;
                }
                if (State.Metadata.HasContentLength && State.Metadata.ContentLength != Length &&
                    !State.Options.IgnoreBodyFraming)
                {
                    return false;
                }
                State.Metadata.HasContentLength = true;
                State.Metadata.ContentLength = Length;
                ++State.Metadata.ContentLengthFieldCount;
                return true;
            }
            if (ResponseIequals(Field.Name, "transfer-encoding"))
            {
                if (!ParseTransferCodingValue(Value, State.TransferCodings))
                {
                    return false;
                }
                State.Metadata.HasTransferEncoding = true;
                State.Metadata.FinalTransferCodingChunked = State.TransferCodings.FinalChunked;
                return true;
            }
            if (ResponseIequals(Field.Name, "content-type"))
            {
                if (State.Metadata.ContentTypeFieldCount == 0U)
                {
                    State.Metadata.ContentType = Value;
                }
                ++State.Metadata.ContentTypeFieldCount;
            }
            return true;
        }

        [[nodiscard]] auto ParseFields(std::string_view Block, ResponseFieldParseOptions Options)
            -> std::expected<RspFields, Error>
        {
            if (Block.size() > MaxResponseHeaderBlockBytes)
            {
                return std::unexpected(Error::BadLength);
            }

            ResponseFieldParseState State{.Options = Options};
            while (!Block.empty())
            {
                const auto Next = Block.find("\r\n");
                auto Line = Block;
                if (Next == std::string_view::npos)
                {
                    Block = {};
                }
                else
                {
                    Line = Block.substr(0, Next);
                    Block = Block.substr(Next + 2U);
                }
                ResponseField Field;
                if (!ParseFieldLine(Line, Field) || !ApplyResponseField(Field, State))
                {
                    return std::unexpected(Error::BadMessage);
                }
            }
            if (!Options.IgnoreBodyFraming && State.Metadata.HasContentLength &&
                State.Metadata.HasTransferEncoding)
            {
                return std::unexpected(Error::BadMessage);
            }
            State.Metadata.FinalTransferCodingChunked = State.TransferCodings.FinalChunked;
            State.Metadata.TransferCodingCount = State.TransferCodings.Count;
            return State.Metadata;
        }
    } // namespace

    auto RspFields::ContentTypeIs(const std::string_view Expected) const noexcept
        -> bool
    {
        if (ContentTypeFieldCount == 0U || ContentType.empty())
        {
            return false;
        }
        const auto Separator = ContentType.find(';');
        auto MediaType = ContentType;
        if (Separator != std::string_view::npos)
        {
            MediaType = ContentType.substr(0, Separator);
        }
        return ResponseIequals(TrimOws(MediaType), Expected);
    }

    auto ParseResponseHeaders(std::string_view Block, const bool IgnoreBodyFraming)
        -> std::expected<RspFields, Error>
    {
        return ParseFields(Block, {.IgnoreBodyFraming = IgnoreBodyFraming, .Trailer = false});
    }

    auto ValidateResponseTrailers(const std::string_view Block) noexcept
        -> Error
    {
        const auto Result = ParseFields(Block, {.IgnoreBodyFraming = false, .Trailer = true});
        if (!Result)
        {
            return Result.error();
        }
        return Error::None;
    }

} // namespace Prism::Http11
