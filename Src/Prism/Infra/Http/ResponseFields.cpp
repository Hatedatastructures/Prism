/**
 * @file ResponseFields.cpp
 * @brief HTTP/1.1 响应头和 trailer framing 校验实现。
 */
#include <Prism/Infra/Http/ResponseFields.hpp>

#include <cstddef>
#include <expected>
#include <string_view>

#include "CodingList.hpp"
#include "FieldText.hpp"

namespace Prism::Http11
{
    namespace
    {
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

        /** @brief 保存响应字段解析选项、传输构建和提取结果。 */
        struct ResponseFieldParseState final
        {
            ResponseFieldParseOptions Options;
            CodingList TransferCodings;
            ResponseFields Metadata;
        };

        [[nodiscard]] auto IsForbiddenTrailer(std::string_view Name) noexcept
            -> bool
        {
            switch (Name.size())
            {
            case 4U:
                return FieldText::EqualAscii(Name, "host");
            case 7U:
                return FieldText::EqualAscii(Name, "trailer") || FieldText::EqualAscii(Name, "upgrade");
            case 10U:
                return FieldText::EqualAscii(Name, "connection");
            case 14U:
                return FieldText::EqualAscii(Name, "content-length");
            case 17U:
                return FieldText::EqualAscii(Name, "transfer-encoding");
            default:
                return false;
            }
        }

        [[nodiscard]] auto ApplyResponseField(const ResponseField& Field,
            ResponseFieldParseState& State) noexcept
            -> bool
        {
            if (State.Options.Trailer && IsForbiddenTrailer(Field.Name))
            {
                return false;
            }
            const auto Value = FieldText::TrimOws(Field.Value);
            switch (Field.Name.size())
            {
            case 12U:
                if (FieldText::EqualAscii(Field.Name, "content-type"))
                {
                    if (State.Metadata.ContentTypeFieldCount == 0U)
                    {
                        State.Metadata.ContentType = Value;
                    }
                    ++State.Metadata.ContentTypeFieldCount;
                }
                return true;
            case 14U:
                if (FieldText::EqualAscii(Field.Name, "content-length"))
                {
                    const auto Length = FieldText::ParseLength(Value);
                    if (!Length)
                    {
                        return false;
                    }
                    if (State.Metadata.HasContentLength && State.Metadata.ContentLength != *Length &&
                        !State.Options.IgnoreBodyFraming)
                    {
                        return false;
                    }
                    State.Metadata.HasContentLength = true;
                    State.Metadata.ContentLength = *Length;
                    ++State.Metadata.ContentLengthFieldCount;
                    return true;
                }
                return true;
            case 17U:
                if (FieldText::EqualAscii(Field.Name, "transfer-encoding"))
                {
                    if (!State.TransferCodings.Append(Value))
                    {
                        return false;
                    }
                    State.Metadata.HasTransferEncoding = true;
                    return true;
                }
                return true;
            default:
                return true;
            }
        }

        [[nodiscard]] auto ParseFields(std::string_view Block, ResponseFieldParseOptions Options)
            -> std::expected<ResponseFields, Error>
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
                if (!FieldText::SplitField(Line, Field.Name, Field.Value) ||
                    !ApplyResponseField(Field, State))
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

    auto ResponseFields::ContentTypeIs(const std::string_view Expected) const noexcept
        -> bool
    {
        return ContentTypeFieldCount != 0U && FieldText::MatchesMediaType(ContentType, Expected);
    }

    auto ParseResponseHeaders(std::string_view Block, const bool IgnoreBodyFraming)
        -> std::expected<ResponseFields, Error>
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
