/**
 * @file Redaction.hpp
 * @brief 中立文本的边界脱敏；字段比较不分配，引号值尊重反斜线转义。
 */

#pragma once

#include <Prism/Infra/Text/Ascii.hpp>

#include <cctype>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Text
{

    /**
     * @brief 判断 ASCII 字段名字节，不依赖 locale。
     * @param Value 待检查的字符。
     * @return 为 ASCII 字母、数字、下划线或连字符时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsFieldNameCharacter(char Value) noexcept
        -> bool;

    /**
     * @brief 检查字段名是否属于固定敏感字段集合。
     * @param Name 调用期间借用的字段名，按 ASCII 忽略大小写比较。
     * @return 命中集合返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsSensitiveField(std::string_view Name) noexcept
        -> bool;

    /**
     * @brief 检查字段名是否为 Authorization 或 Proxy-Authorization。
     * @param Name 调用期间借用的字段名，按 ASCII 忽略大小写比较。
     * @return 匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsAuthorizationField(std::string_view Name) noexcept
        -> bool;

    /**
     * @brief 检查文本开头的常见 HTTP 认证方案并返回方案字节长度。
     * @param Value 调用期间借用的文本。
     * @return 识别到 Bearer、Basic、Digest、Token、ApiKey、Negotiate、NTLM 或 HOBA 且后接空白或结尾时返回方案长度，否则返回零。
     */
    [[nodiscard]] auto AuthSchemeLength(std::string_view Value) noexcept
        -> std::size_t;

    /**
     * @brief 检查文本开头的 Bearer 方案及其边界。
     * @param Value 调用期间借用的文本。
     * @return 开头为不区分 ASCII 大小写的 Bearer，且后面为空或空白时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsBearerScheme(std::string_view Value) noexcept
        -> bool;

    /**
     * @brief 检查指定位置之后是否有字段赋值开头。
     * @param Input 调用期间借用的文本。
     * @param Position 检查的起始字节偏移。
     * @return 跳过空白后为非空字段名及等号或冒号时返回 true，否则返回 false。
     */
    [[nodiscard]] auto LooksLikeAssignment(std::string_view Input, std::size_t Position) noexcept
        -> bool;

    /** @brief 一个已识别 HTTP 认证方案字段的语法位置；只同步借用输入。 */
    struct AuthorizationValue final
    {
        /** @brief 借用的完整输入文本。 */
        std::string_view Input;
        /** @brief 认证方案在输入中的起始字节偏移。 */
        std::size_t Position;
        /** @brief 字段名后的等号或冒号。 */
        char Separator;
        /** @brief 已识别认证方案名的字节长度，默认为 Bearer 的 6 字节。 */
        std::size_t SchemeLength{6U};
    };

    /**
     * @brief 追加 HTTP 认证方案值的脱敏结果。
     * @tparam OutputType 支持 Append 和 PushBack 的写入器类型。
     * @param Value 输入及已识别的认证方案位置；Position 与 SchemeLength 必须指向完整方案。
     * @param Output 接收追加文本的写入器。
     * @return 输入中下一个未消费字节的偏移。
     */
    template <typename OutputType>
    [[nodiscard]] inline auto AppendRedactedBearer(AuthorizationValue Value, OutputType& Output)
        -> std::size_t
    {
        const auto Input = Value.Input;
        const auto Separator = Value.Separator;
        const auto SchemeLength = Value.SchemeLength;
        auto Probe = Value.Position;
        if (Separator == ':')
        {
            Output.Append(Input.substr(Probe, SchemeLength));
            Probe += SchemeLength;
            while (Probe < Input.size() && std::isspace(static_cast<unsigned char>(Input[Probe])) != 0)
            {
                Output.PushBack(Input[Probe++]);
            }
            Output.Append("<redacted>");
            while (Probe < Input.size() && !std::isspace(static_cast<unsigned char>(Input[Probe])) &&
                Input[Probe] != ',' && Input[Probe] != '}' && Input[Probe] != ']')
            {
                ++Probe;
            }
        }
        else
        {
            Output.Append("<redacted>");
            Probe += SchemeLength;
            const auto NextField = Probe;
            while (Probe < Input.size() && std::isspace(static_cast<unsigned char>(Input[Probe])) != 0)
            {
                ++Probe;
            }
            if (LooksLikeAssignment(Input, Probe))
            {
                Probe = NextField;
            }
            else
            {
                while (Probe < Input.size() && !std::isspace(static_cast<unsigned char>(Input[Probe])) &&
                    Input[Probe] != ',' && Input[Probe] != '}' && Input[Probe] != ']')
                {
                    ++Probe;
                }
            }
        }
        return Probe;
    }

    /**
     * @brief 脱敏常见 key=value、key:value 和 JSON 风格的敏感字段。
     * @tparam OutputType 支持 Append 和 PushBack 的写入器类型。
     * @param Input 调用期间借用的文本，须在写入期间保持有效且不变。
     * @param Output 接收追加文本的写入器，不清空已有内容。
     * @note 只处理固定字段名集合，不能识别任意格式的敏感信息。
     */
    template <typename OutputType>
    inline auto AppendRedactedText(std::string_view Input, OutputType& Output)
        -> void
    {
        std::size_t LiteralStart = 0;
        const auto FlushLiterals = [Input, &Output, &LiteralStart](const std::size_t End)
        {
            if (End > LiteralStart)
            {
                Output.Append(Input.substr(LiteralStart, End - LiteralStart));
                LiteralStart = End;
            }
        };
        std::size_t Index = 0;
        while (Index < Input.size())
        {
            const bool Boundary = Index == 0 || !IsFieldNameCharacter(Input[Index - 1]);
            if (!Boundary || !IsFieldNameCharacter(Input[Index]))
            {
                ++Index;
                continue;
            }

            const auto NameStart = Index;
            while (Index < Input.size() && IsFieldNameCharacter(Input[Index]))
            {
                ++Index;
            }
            const auto NameEnd = Index;
            const auto Name = Input.substr(NameStart, NameEnd - NameStart);

            auto Probe = NameEnd;
            if (Probe < Input.size() && (Input[Probe] == '"' || Input[Probe] == '\''))
            {
                ++Probe;
            }
            while (Probe < Input.size() && std::isspace(static_cast<unsigned char>(Input[Probe])) != 0)
            {
                ++Probe;
            }
            if (Probe >= Input.size() || (Input[Probe] != '=' && Input[Probe] != ':') ||
                !IsSensitiveField(Name))
            {
                continue;
            }

            const char Separator = Input[Probe];
            FlushLiterals(Probe + 1U);
            ++Probe;
            const auto WsStart = Probe;
            while (Probe < Input.size() && std::isspace(static_cast<unsigned char>(Input[Probe])) != 0)
            {
                ++Probe;
            }
            if (Probe > WsStart)
            {
                Output.Append(Input.substr(WsStart, Probe - WsStart));
            }

            if ((Separator == ':' || Separator == '=') && IsAuthorizationField(Name) &&
                Probe < Input.size())
            {
                if (const auto SchemeLen = AuthSchemeLength(Input.substr(Probe)); SchemeLen > 0U)
                {
                    Index = AppendRedactedBearer({Input, Probe, Separator, SchemeLen}, Output);
                    LiteralStart = Index;
                    continue;
                }
            }

            if (Probe < Input.size() && (Input[Probe] == '"' || Input[Probe] == '\''))
            {
                const char Quote = Input[Probe++];
                Output.PushBack(Quote);
                Output.Append("<redacted>");
                while (Probe < Input.size() && Input[Probe] != Quote)
                {
                    if (Input[Probe] == '\\' && Probe + 1U < Input.size())
                    {
                        Probe += 2U;
                    }
                    else
                    {
                        ++Probe;
                    }
                }
                if (Probe < Input.size())
                {
                    Output.PushBack(Input[Probe++]);
                }
            }
            else
            {
                Output.Append("<redacted>");
                while (Probe < Input.size() && !std::isspace(static_cast<unsigned char>(Input[Probe])) &&
                    Input[Probe] != ',' && Input[Probe] != '}' && Input[Probe] != ']')
                {
                    ++Probe;
                }
            }
            Index = Probe;
            LiteralStart = Index;
        }
        FlushLiterals(Input.size());
    }

    /** @brief 固定目标文本写入器；容量满后只记录截断，不分配。 */
    class BoundedText final
    {
    public:
        /**
         * @brief 借用固定容量的输出缓冲。
         * @param Output 写入目标；使用写入器期间须保持有效。
         */
        explicit BoundedText(const std::span<char> Output) noexcept : Output_(Output)
        {
        }

        /**
         * @brief 追加字符；容量已满时记录截断。
         * @param Value 待追加字符。
         */
        auto PushBack(const char Value) noexcept
            -> void;

        /**
         * @brief 追加文本；容量已满时记录截断。
         * @param Value 调用期间借用的文本。
         */
        auto Append(const std::string_view Value) noexcept
            -> void;

        /**
         * @brief 追加文本。
         * @param Value 调用期间借用的文本。
         * @return 当前写入器的引用。
         */
        auto operator+=(const std::string_view Value) noexcept -> BoundedText&;

        /**
         * @brief 获取写入长度。
         * @return 已写入的字符数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Size_;
        }

        /**
         * @brief 检查是否截断。
         * @return 发生截断时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Truncated() const noexcept
            -> bool
        {
            return Truncated_;
        }

    private:
        /** @brief 借用的输出缓冲。 */
        std::span<char> Output_;
        /** @brief 已写入的字符数。 */
        std::size_t Size_{0U};
        /** @brief 是否曾因容量不足截断。 */
        bool Truncated_{false};
    };

    /** @brief 动态字符串只在后台/冷路径使用，领域操作名称不受 std 容器拼写影响。 */
    class StringWriter final
    {
    public:
        /**
         * @brief 借用要追加的字符串。
         * @param Output 写入目标；使用写入器期间须保持有效。
         */
        explicit StringWriter(std::string& Output) noexcept;

        /**
         * @brief 追加文本。
         * @param Value 调用期间借用的文本。
         */
        auto Append(const std::string_view Value)
            -> void;

        /**
         * @brief 追加字符。
         * @param Value 待追加字符。
         */
        auto PushBack(const char Value)
            -> void;

    private:
        /** @brief 借用的输出字符串。 */
        std::string& Output_;
    };

    /**
     * @brief 创建拥有型脱敏字符串。
     * @param Input 调用期间借用的文本。
     * @return 固定敏感字段集合中可识别值被替换后的文本。
     * @note 不能识别任意格式的敏感信息。
     */
    [[nodiscard]] auto RedactSensitiveText(std::string_view Input)
        -> std::string;

} // namespace Prism::Text
