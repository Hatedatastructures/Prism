/**
 * @file Qpack.cpp
 * @brief QPACK 构建、解析与 wire 解析实现。
 */
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Protocols/Http/V2/Huffman.hpp>
#include <Prism/Protocols/Http/V3/Qpack.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Http3::Qpack::Detail
{

    /** @brief QPACK 静态表中的名称和值。 */
    struct StaticEntry
    {
        /** @brief 静态头字段名称。 */
        std::string_view Name;
        /** @brief 静态头字段值，与公共头字段的命名一致。 */
        std::string_view value;
    };

    /** @brief RFC 9204 附录 A 的 99 个静态表条目。 */
    inline constexpr std::array<StaticEntry, 99> StaticTable = {
        StaticEntry{":authority", ""},
        StaticEntry{":path", "/"},
        StaticEntry{"age", "0"},
        StaticEntry{"content-disposition", ""},
        StaticEntry{"content-length", "0"},
        StaticEntry{"cookie", ""},
        StaticEntry{"date", ""},
        StaticEntry{"etag", ""},
        StaticEntry{"if-modified-since", ""},
        StaticEntry{"if-none-match", ""},
        StaticEntry{"last-modified", ""},
        StaticEntry{"link", ""},
        StaticEntry{"location", ""},
        StaticEntry{"referer", ""},
        StaticEntry{"set-cookie", ""},
        StaticEntry{":method", "CONNECT"},
        StaticEntry{":method", "DELETE"},
        StaticEntry{":method", "GET"},
        StaticEntry{":method", "HEAD"},
        StaticEntry{":method", "OPTIONS"},
        StaticEntry{":method", "POST"},
        StaticEntry{":method", "PUT"},
        StaticEntry{":scheme", "http"},
        StaticEntry{":scheme", "https"},
        StaticEntry{":status", "103"},
        StaticEntry{":status", "200"},
        StaticEntry{":status", "304"},
        StaticEntry{":status", "404"},
        StaticEntry{":status", "503"},
        StaticEntry{"accept", "*/*"},
        StaticEntry{"accept", "application/dns-message"},
        StaticEntry{"accept-encoding", "gzip, deflate, br"},
        StaticEntry{"accept-ranges", "bytes"},
        StaticEntry{"access-control-allow-headers", "cache-control"},
        StaticEntry{"access-control-allow-headers", "content-type"},
        StaticEntry{"access-control-allow-origin", "*"},
        StaticEntry{"cache-control", "max-age=0"},
        StaticEntry{"cache-control", "max-age=2592000"},
        StaticEntry{"cache-control", "max-age=604800"},
        StaticEntry{"cache-control", "no-cache"},
        StaticEntry{"cache-control", "no-store"},
        StaticEntry{"cache-control", "public, max-age=31536000"},
        StaticEntry{"content-encoding", "br"},
        StaticEntry{"content-encoding", "gzip"},
        StaticEntry{"content-type", "application/dns-message"},
        StaticEntry{"content-type", "application/javascript"},
        StaticEntry{"content-type", "application/json"},
        StaticEntry{"content-type", "application/x-www-form-urlencoded"},
        StaticEntry{"content-type", "image/gif"},
        StaticEntry{"content-type", "image/jpeg"},
        StaticEntry{"content-type", "image/png"},
        StaticEntry{"content-type", "text/css"},
        StaticEntry{"content-type", "text/html; charset=utf-8"},
        StaticEntry{"content-type", "text/plain"},
        StaticEntry{"content-type", "text/plain;charset=utf-8"},
        StaticEntry{"range", "bytes=0-"},
        StaticEntry{"strict-transport-security", "max-age=31536000"},
        StaticEntry{"strict-transport-security", "max-age=31536000; includesubdomains"},
        StaticEntry{"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
        StaticEntry{"vary", "accept-encoding"},
        StaticEntry{"vary", "origin"},
        StaticEntry{"x-content-type-options", "nosniff"},
        StaticEntry{"x-xss-protection", "1; mode=block"},
        StaticEntry{":status", "100"},
        StaticEntry{":status", "204"},
        StaticEntry{":status", "206"},
        StaticEntry{":status", "302"},
        StaticEntry{":status", "400"},
        StaticEntry{":status", "403"},
        StaticEntry{":status", "421"},
        StaticEntry{":status", "425"},
        StaticEntry{":status", "500"},
        StaticEntry{"accept-language", ""},
        StaticEntry{"access-control-allow-credentials", "FALSE"},
        StaticEntry{"access-control-allow-credentials", "TRUE"},
        StaticEntry{"access-control-allow-headers", "*"},
        StaticEntry{"access-control-allow-methods", "get"},
        StaticEntry{"access-control-allow-methods", "get, post, options"},
        StaticEntry{"access-control-allow-methods", "options"},
        StaticEntry{"access-control-expose-headers", "content-length"},
        StaticEntry{"access-control-request-headers", "content-type"},
        StaticEntry{"access-control-request-method", "get"},
        StaticEntry{"access-control-request-method", "post"},
        StaticEntry{"alt-svc", "clear"},
        StaticEntry{"authorization", ""},
        StaticEntry{"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"},
        StaticEntry{"early-data", "1"},
        StaticEntry{"expect-ct", ""},
        StaticEntry{"forwarded", ""},
        StaticEntry{"if-range", ""},
        StaticEntry{"origin", ""},
        StaticEntry{"purpose", "prefetch"},
        StaticEntry{"server", ""},
        StaticEntry{"timing-allow-origin", "*"},
        StaticEntry{"upgrade-insecure-requests", "1"},
        StaticEntry{"user-agent", ""},
        StaticEntry{"x-forwarded-for", ""},
        StaticEntry{"x-frame-options", "deny"},
        StaticEntry{"x-frame-options", "sameorigin"},
    };

    /**
     * @brief 检查静态表字段名是否包含大写字母。
     * @return 全部不含大写字母时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto ValidateStaticTableNames()
        -> bool
    {
        for (const auto& Entry : StaticTable)
        {
            for (const auto Character : Entry.Name)
            {
                if (Character >= 'A' && Character <= 'Z')
                {
                    return false;
                }
            }
        }
        return true;
    }

    static_assert(ValidateStaticTableNames(), "QPACK static table names must be lowercase");

    /** @brief 构建器按值查找的静态表条目。 */
    struct EncoderValueEntry
    {
        /** @brief 用于匹配的字段值，与公共头字段的命名一致。 */
        std::string_view value;
        /** @brief 匹配时使用的静态表索引。 */
        std::uint8_t index;
    };

    /** @brief 构建器按名称查找的静态表范围。 */
    struct EncoderNameEntry
    {
        /** @brief 用于匹配的字段名。 */
        std::string_view Name;
        /** @brief 该名称首次出现的静态表索引。 */
        std::uint8_t FirstIndex;
        /** @brief 对应值范围在构建器值表中的起始位置。 */
        std::uint16_t ValueOffset;
        /** @brief 对应值范围内的条目数。 */
        std::uint8_t ValueCount;
    };

    /** @brief 构建器字段值与静态表索引的查找表。 */
    inline constexpr std::array<EncoderValueEntry, 78> EncoderValues = {
        EncoderValueEntry{"CONNECT", 15},
        EncoderValueEntry{"DELETE", 16},
        EncoderValueEntry{"GET", 17},
        EncoderValueEntry{"HEAD", 18},
        EncoderValueEntry{"OPTIONS", 19},
        EncoderValueEntry{"POST", 20},
        EncoderValueEntry{"PUT", 21},
        EncoderValueEntry{"/", 1},
        EncoderValueEntry{"103", 24},
        EncoderValueEntry{"200", 25},
        EncoderValueEntry{"304", 26},
        EncoderValueEntry{"404", 27},
        EncoderValueEntry{"503", 28},
        EncoderValueEntry{"100", 63},
        EncoderValueEntry{"204", 64},
        EncoderValueEntry{"206", 65},
        EncoderValueEntry{"302", 66},
        EncoderValueEntry{"400", 67},
        EncoderValueEntry{"403", 68},
        EncoderValueEntry{"421", 69},
        EncoderValueEntry{"425", 70},
        EncoderValueEntry{"500", 71},
        EncoderValueEntry{"http", 22},
        EncoderValueEntry{"https", 23},
        EncoderValueEntry{"0", 2},
        EncoderValueEntry{"0", 4},
        EncoderValueEntry{"*/*", 29},
        EncoderValueEntry{"application/dns-message", 30},
        EncoderValueEntry{"gzip, deflate, br", 31},
        EncoderValueEntry{"bytes", 32},
        EncoderValueEntry{"cache-control", 33},
        EncoderValueEntry{"content-type", 34},
        EncoderValueEntry{"*", 75},
        EncoderValueEntry{"*", 35},
        EncoderValueEntry{"max-age=0", 36},
        EncoderValueEntry{"max-age=2592000", 37},
        EncoderValueEntry{"max-age=604800", 38},
        EncoderValueEntry{"no-cache", 39},
        EncoderValueEntry{"no-store", 40},
        EncoderValueEntry{"public, max-age=31536000", 41},
        EncoderValueEntry{"br", 42},
        EncoderValueEntry{"gzip", 43},
        EncoderValueEntry{"application/dns-message", 44},
        EncoderValueEntry{"application/javascript", 45},
        EncoderValueEntry{"application/json", 46},
        EncoderValueEntry{"application/x-www-form-urlencoded", 47},
        EncoderValueEntry{"image/gif", 48},
        EncoderValueEntry{"image/jpeg", 49},
        EncoderValueEntry{"image/png", 50},
        EncoderValueEntry{"text/css", 51},
        EncoderValueEntry{"text/html; charset=utf-8", 52},
        EncoderValueEntry{"text/plain", 53},
        EncoderValueEntry{"text/plain;charset=utf-8", 54},
        EncoderValueEntry{"bytes=0-", 55},
        EncoderValueEntry{"max-age=31536000", 56},
        EncoderValueEntry{"max-age=31536000; includesubdomains", 57},
        EncoderValueEntry{"max-age=31536000; includesubdomains; preload", 58},
        EncoderValueEntry{"accept-encoding", 59},
        EncoderValueEntry{"origin", 60},
        EncoderValueEntry{"nosniff", 61},
        EncoderValueEntry{"1; mode=block", 62},
        EncoderValueEntry{"FALSE", 73},
        EncoderValueEntry{"TRUE", 74},
        EncoderValueEntry{"get", 76},
        EncoderValueEntry{"get, post, options", 77},
        EncoderValueEntry{"options", 78},
        EncoderValueEntry{"content-length", 79},
        EncoderValueEntry{"content-type", 80},
        EncoderValueEntry{"get", 81},
        EncoderValueEntry{"post", 82},
        EncoderValueEntry{"clear", 83},
        EncoderValueEntry{"script-src 'none'; object-src 'none'; base-uri 'none'", 85},
        EncoderValueEntry{"1", 86},
        EncoderValueEntry{"prefetch", 91},
        EncoderValueEntry{"*", 93},
        EncoderValueEntry{"1", 94},
        EncoderValueEntry{"deny", 97},
        EncoderValueEntry{"sameorigin", 98},
    };

    /** @brief 构建器字段名称及其值范围的查找表。 */
    inline constexpr std::array<EncoderNameEntry, 52> EncoderNames = {
        EncoderNameEntry{":method", 15, 0, 7},
        EncoderNameEntry{":path", 1, 7, 1},
        EncoderNameEntry{":status", 24, 8, 14},
        EncoderNameEntry{":scheme", 22, 22, 2},
        EncoderNameEntry{":authority", 0, 24, 0},
        EncoderNameEntry{"age", 2, 24, 1},
        EncoderNameEntry{"content-disposition", 3, 25, 0},
        EncoderNameEntry{"content-length", 4, 25, 1},
        EncoderNameEntry{"cookie", 5, 26, 0},
        EncoderNameEntry{"date", 6, 26, 0},
        EncoderNameEntry{"etag", 7, 26, 0},
        EncoderNameEntry{"if-modified-since", 8, 26, 0},
        EncoderNameEntry{"if-none-match", 9, 26, 0},
        EncoderNameEntry{"last-modified", 10, 26, 0},
        EncoderNameEntry{"link", 11, 26, 0},
        EncoderNameEntry{"location", 12, 26, 0},
        EncoderNameEntry{"referer", 13, 26, 0},
        EncoderNameEntry{"set-cookie", 14, 26, 0},
        EncoderNameEntry{"accept", 29, 26, 2},
        EncoderNameEntry{"accept-encoding", 31, 28, 1},
        EncoderNameEntry{"accept-ranges", 32, 29, 1},
        EncoderNameEntry{"access-control-allow-headers", 33, 30, 3},
        EncoderNameEntry{"access-control-allow-origin", 35, 33, 1},
        EncoderNameEntry{"cache-control", 36, 34, 6},
        EncoderNameEntry{"content-encoding", 42, 40, 2},
        EncoderNameEntry{"content-type", 44, 42, 11},
        EncoderNameEntry{"range", 55, 53, 1},
        EncoderNameEntry{"strict-transport-security", 56, 54, 3},
        EncoderNameEntry{"vary", 59, 57, 2},
        EncoderNameEntry{"x-content-type-options", 61, 59, 1},
        EncoderNameEntry{"x-xss-protection", 62, 60, 1},
        EncoderNameEntry{"accept-language", 72, 61, 0},
        EncoderNameEntry{"access-control-allow-credentials", 73, 61, 2},
        EncoderNameEntry{"access-control-allow-methods", 76, 63, 3},
        EncoderNameEntry{"access-control-expose-headers", 79, 66, 1},
        EncoderNameEntry{"access-control-request-headers", 80, 67, 1},
        EncoderNameEntry{"access-control-request-method", 81, 68, 2},
        EncoderNameEntry{"alt-svc", 83, 70, 1},
        EncoderNameEntry{"authorization", 84, 71, 0},
        EncoderNameEntry{"content-security-policy", 85, 71, 1},
        EncoderNameEntry{"early-data", 86, 72, 1},
        EncoderNameEntry{"expect-ct", 87, 73, 0},
        EncoderNameEntry{"forwarded", 88, 73, 0},
        EncoderNameEntry{"if-range", 89, 73, 0},
        EncoderNameEntry{"origin", 90, 73, 0},
        EncoderNameEntry{"purpose", 91, 73, 1},
        EncoderNameEntry{"server", 92, 74, 0},
        EncoderNameEntry{"timing-allow-origin", 93, 74, 1},
        EncoderNameEntry{"upgrade-insecure-requests", 94, 75, 1},
        EncoderNameEntry{"user-agent", 95, 76, 0},
        EncoderNameEntry{"x-forwarded-for", 96, 76, 0},
        EncoderNameEntry{"x-frame-options", 97, 76, 2},
    };

    /**
     * @brief 校验构建查找表与静态表的名称和值一致。
     * @return 条目均匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto ValidateEncoderTables()
        -> bool
    {
        for (const auto& Entry : EncoderNames)
        {
            if (StaticTable[Entry.FirstIndex].Name != Entry.Name)
            {
                return false;
            }
            for (std::size_t I = 0; I < Entry.ValueCount; ++I)
            {
                const auto& Value = EncoderValues[Entry.ValueOffset + I];
                if (StaticTable[Value.index].Name != Entry.Name ||
                    StaticTable[Value.index].value != Value.value)
                {
                    return false;
                }
            }
        }
        return true;
    }

    static_assert(ValidateEncoderTables(), "encoder 表与静态表不一致");

    /**
     * @brief 在静态构建表中查找字段名。
     * @param Name 字段名。
     * @return 命中时返回静态名称条目指针；未命中返回空指针。
     */
    [[nodiscard]] auto LookupEncoderName(std::string_view Name)
        -> const EncoderNameEntry*;

} // namespace Prism::Http3::Qpack::Detail

namespace Prism::Http3::Qpack
{
    namespace Detail
    {
        /** @brief 已解析的前缀整数及其消费长度。 */
        struct DecodedInteger final
        {
            /** @brief 解析得到的整数值。 */
            std::uint64_t Value;
            /** @brief 消费的字节数。 */
            std::size_t Consumed;
        };

        /** @brief 一个 QPACK wire 整数的值、前缀位宽与控制位。 */
        struct EncodedInteger final
        {
            /** @brief 第一个字节中用于整数的位数，范围为 1 至 8。 */
            std::uint8_t PrefixBits;
            /** @brief 待构建的整数值。 */
            std::uint64_t Value;
            /** @brief 首字节的控制位，整数前缀内的位须为零。 */
            std::uint8_t PrefixPattern;
        };

        [[nodiscard]] auto ReadVarint(std::span<const std::uint8_t> Input, std::uint8_t PrefixBits)
            -> std::optional<DecodedInteger>
        {
            if (Input.empty() || PrefixBits == 0 || PrefixBits > 8)
            {
                return std::nullopt;
            }
            const std::uint64_t PrefixMask = (1ULL << PrefixBits) - 1;
            std::uint64_t Result = Input[0] & PrefixMask;
            std::size_t Offset = 1;
            if (Result < PrefixMask)
            {
                return DecodedInteger{Result, Offset};
            }
            std::uint64_t Shift = 0;
            while (Offset < Input.size())
            {
                const auto Byte = Input[Offset++];
                const auto Chunk = static_cast<std::uint64_t>(Byte & 0x7F);
                if (Shift >= 64 || Chunk > (std::numeric_limits<std::uint64_t>::max() - Result) >> Shift)
                {
                    return std::nullopt;
                }
                Result += Chunk << Shift;
                if ((Byte & 0x80) == 0)
                {
                    return DecodedInteger{Result, Offset};
                }
                Shift += 7;
                if (Shift > 63)
                {
                    return std::nullopt;
                }
            }
            return std::nullopt;
        }

        [[nodiscard]] auto WriteVarint(std::span<std::uint8_t> Output, EncodedInteger Integer)
            -> std::size_t
        {
            const auto PrefixBits = Integer.PrefixBits;
            const auto Value = Integer.Value;
            const auto PrefixPattern = Integer.PrefixPattern;
            if (PrefixBits == 0 || PrefixBits > 8)
            {
                return 0;
            }
            const std::uint64_t PrefixMask = (1ULL << PrefixBits) - 1;
            if ((static_cast<std::uint64_t>(PrefixPattern) & PrefixMask) != 0)
            {
                return 0;
            }
            std::size_t Count = 0;
            if (Value < PrefixMask)
            {
                if (Output.empty())
                {
                    return 0;
                }
                Output[0] = static_cast<std::uint8_t>(PrefixPattern | Value);
                return 1;
            }
            if (Output.empty())
            {
                return 0;
            }
            Output[0] = static_cast<std::uint8_t>(PrefixPattern | PrefixMask);
            Count = 1;
            auto Rest = Value - PrefixMask;
            while (Rest >= 128)
            {
                if (Output.size() <= Count)
                {
                    return 0;
                }
                Output[Count++] = static_cast<std::uint8_t>((Rest & 0x7F) | 0x80);
                Rest >>= 7;
            }
            if (Output.size() <= Count)
            {
                return 0;
            }
            Output[Count++] = static_cast<std::uint8_t>(Rest);
            return Count;
        }

        /**
         * @brief 解析字面量名称。
         * @param Input 输入字节序列。
         * @param[in,out] Offset 当前解析偏移；失败时也可能已经前进。
         * @param[out] Output 成功时接收解析出的名称。
         * @return 解析成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ParseName(std::span<const std::uint8_t> Input, std::size_t& Offset,
            std::string& Output)
            -> bool
        {
            if (Offset >= Input.size())
            {
                return false;
            }
            const bool Huffman = (Input[Offset] & 0x08) != 0;
            const auto Integer = ReadVarint(Input.subspan(Offset), 3);
            if (!Integer)
            {
                return false;
            }
            Offset += Integer->Consumed;
            const auto Length = Integer->Value;
            if (Length > Input.size() - Offset)
            {
                return false;
            }
            if (Length > HeaderLimits::MaxFieldBytes)
            {
                return false;
            }
            if (Huffman)
            {
                std::array<std::uint8_t, 255> Stack;
                std::size_t Estimate = Stack.size() + 1;
                if (Length <= Stack.size() / 2)
                {
                    Estimate = static_cast<std::size_t>(Length) * 2;
                }
                if (Estimate <= Stack.size())
                {
                    std::size_t OutputLength = 0;
                    if (!Prism::HttpCompression::HuffmanDecodeTo(
                            Input.subspan(Offset, static_cast<std::size_t>(Length)), Stack, OutputLength))
                    {
                        return false;
                    }
                    if (OutputLength > HeaderLimits::MaxFieldBytes)
                    {
                        return false;
                    }
                    Offset += static_cast<std::size_t>(Length);
                    Output.assign(reinterpret_cast<const char*>(Stack.data()), OutputLength);
                    return true;
                }
                std::vector<std::uint8_t> Heap;
                if (!Prism::HttpCompression::HuffmanDecode(
                        Input.subspan(Offset, static_cast<std::size_t>(Length)), Heap))
                {
                    return false;
                }
                if (Heap.size() > HeaderLimits::MaxFieldBytes)
                {
                    return false;
                }
                Offset += static_cast<std::size_t>(Length);
                Output.assign(reinterpret_cast<const char*>(Heap.data()), Heap.size());
                return true;
            }
            Offset += static_cast<std::size_t>(Length);
            Output.assign(
                reinterpret_cast<const char*>(Input.data() + Offset - static_cast<std::ptrdiff_t>(Length)),
                static_cast<std::size_t>(Length));
            return true;
        }

        /**
         * @brief 解析字面量值。
         * @param Input 输入字节序列。
         * @param[in,out] Offset 当前解析偏移；失败时也可能已经前进。
         * @param[out] Output 成功时接收解析出的值。
         * @return 解析成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ParseValue(std::span<const std::uint8_t> Input, std::size_t& Offset,
            std::string& Output)
            -> bool
        {
            if (Offset >= Input.size())
            {
                return false;
            }
            const bool Huffman = (Input[Offset] & 0x80) != 0;
            const auto Integer = ReadVarint(Input.subspan(Offset), 7);
            if (!Integer)
            {
                return false;
            }
            Offset += Integer->Consumed;
            const auto Length = Integer->Value;
            if (Length > Input.size() - Offset)
            {
                return false;
            }
            if (Length > HeaderLimits::MaxFieldBytes)
            {
                return false;
            }
            if (Huffman)
            {
                std::array<std::uint8_t, 255> Stack;
                std::size_t Estimate = Stack.size() + 1;
                if (Length <= Stack.size() / 2)
                {
                    Estimate = static_cast<std::size_t>(Length) * 2;
                }
                if (Estimate <= Stack.size())
                {
                    std::size_t OutputLength = 0;
                    if (!Prism::HttpCompression::HuffmanDecodeTo(
                            Input.subspan(Offset, static_cast<std::size_t>(Length)), Stack, OutputLength))
                    {
                        return false;
                    }
                    if (OutputLength > HeaderLimits::MaxFieldBytes)
                    {
                        return false;
                    }
                    Offset += static_cast<std::size_t>(Length);
                    Output.assign(reinterpret_cast<const char*>(Stack.data()), OutputLength);
                    return true;
                }
                std::vector<std::uint8_t> Heap;
                if (!Prism::HttpCompression::HuffmanDecode(
                        Input.subspan(Offset, static_cast<std::size_t>(Length)), Heap))
                {
                    return false;
                }
                if (Heap.size() > HeaderLimits::MaxFieldBytes)
                {
                    return false;
                }
                Offset += static_cast<std::size_t>(Length);
                Output.assign(reinterpret_cast<const char*>(Heap.data()), Heap.size());
                return true;
            }
            Offset += static_cast<std::size_t>(Length);
            Output.assign(
                reinterpret_cast<const char*>(Input.data() + Offset - static_cast<std::ptrdiff_t>(Length)),
                static_cast<std::size_t>(Length));
            return true;
        }

    } // namespace Detail

    namespace Detail
    {
        [[nodiscard]] constexpr auto BuildSortedEncoderNameIndices() noexcept
            -> std::array<std::uint8_t, EncoderNames.size()>
        {
            std::array<std::uint8_t, EncoderNames.size()> Indices{};
            for (std::size_t I = 0; I < Indices.size(); ++I)
            {
                Indices[I] = static_cast<std::uint8_t>(I);
            }
            for (std::size_t I = 1; I < Indices.size(); ++I)
            {
                const auto Key = Indices[I];
                const auto KeyName = EncoderNames[Key].Name;
                std::size_t Pos = I;
                while (Pos > 0 && EncoderNames[Indices[Pos - 1]].Name > KeyName)
                {
                    Indices[Pos] = Indices[Pos - 1];
                    --Pos;
                }
                Indices[Pos] = Key;
            }
            return Indices;
        }

        inline constexpr auto SortedEncoderNameIndices = BuildSortedEncoderNameIndices();
    } // namespace Detail

    auto Detail::LookupEncoderName(const std::string_view Name)
        -> const Detail::EncoderNameEntry*
    {
        const auto It = std::lower_bound(SortedEncoderNameIndices.begin(), SortedEncoderNameIndices.end(),
            Name, [](const std::uint8_t Index, const std::string_view Target) noexcept
            { return EncoderNames[Index].Name < Target; });
        if (It != SortedEncoderNameIndices.end() && EncoderNames[*It].Name == Name)
        {
            return &EncoderNames[*It];
        }
        return nullptr;
    }

    /**
     * @brief 解析一个 QPACK 头块
     * @param Data 构建数据（不含 HTTP/3 帧头）
     * @param MemoryResource 内存资源
     * @return 解析出的头字段列表；失败或合法空头块均返回空列表。
     */
    [[nodiscard]] auto DecodeHeaderBlock(std::span<const std::uint8_t> Data,
        const Prism::Memory::ResourcePointer MemoryResource)
        -> Prism::Memory::Vector<HeaderField>
    {
        Prism::Memory::Vector<HeaderField> Fields(MemoryResource);
        if (Data.size() > HeaderLimits::MaxHeaderSectionBytes)
        {
            return Fields;
        }
        Fields.reserve(8);
        const auto Fail = [&]() -> Prism::Memory::Vector<HeaderField>
        {
            Fields.clear();
            return std::move(Fields);
        };
        std::size_t Offset = 0;
        const auto RequiredCount = Detail::ReadVarint(Data.subspan(Offset), 8);
        if (!RequiredCount)
        {
            return Fail();
        }
        Offset += RequiredCount->Consumed;
        if (RequiredCount->Value != 0)
        {
            return Fail();
        }

        if (Offset > Data.size())
        {
            return Fail();
        }
        const auto Base = Detail::ReadVarint(Data.subspan(Offset), 7);
        if (!Base)
        {
            return Fail();
        }
        Offset += Base->Consumed;
        if (Base->Value != 0)
        {
            return Fail();
        }

        while (Offset < Data.size())
        {
            if (Fields.size() >= HeaderLimits::MaxHeaderFields)
            {
                return Fail();
            }
            const auto First = Data[Offset];
            if ((First & 0x80) != 0)
            {
                if ((First & 0x40) == 0)
                {
                    return Fail();
                }
                const auto Index = Detail::ReadVarint(Data.subspan(Offset), 6);
                if (!Index)
                {
                    return Fail();
                }
                Offset += Index->Consumed;
                if (Index->Value >= Detail::StaticTable.size())
                {
                    return Fail();
                }
                HeaderField Field{};
                Field.Name.assign(Detail::StaticTable[Index->Value].Name);
                Field.value.assign(Detail::StaticTable[Index->Value].value);
                Fields.push_back(std::move(Field));
            }
            else if ((First & 0xC0) == 0x40)
            {
                if ((First & 0x10) == 0)
                {
                    return Fail();
                }
                const auto Index = Detail::ReadVarint(Data.subspan(Offset), 4);
                if (!Index)
                {
                    return Fail();
                }
                Offset += Index->Consumed;
                if (Index->Value >= Detail::StaticTable.size())
                {
                    return Fail();
                }
                HeaderField Field{};
                Field.Name.assign(Detail::StaticTable[Index->Value].Name);
                if (!Detail::ParseValue(Data, Offset, Field.value))
                {
                    return Fail();
                }
                Fields.push_back(std::move(Field));
            }
            else if ((First & 0xE0) == 0x20)
            {
                HeaderField Field{};
                if (!Detail::ParseName(Data, Offset, Field.Name) ||
                    !Detail::ParseValue(Data, Offset, Field.value))
                {
                    return Fail();
                }
                Fields.push_back(std::move(Field));
            }
            else if ((First & 0xE0) == 0x00)
            {
                return Fail();
            }
            else
            {
                return Fail();
            }
        }
        return Fields;
    }

    namespace Detail
    {
        /** @brief 向借用的输出缓冲构建 HTTP/3 字段。 */
        struct EncoderBuffer
        {
            explicit EncoderBuffer(std::span<std::uint8_t> OutputValue) : Output(OutputValue)
            {
            }

            [[nodiscard]] auto AppendVarint(std::uint64_t Value, std::uint8_t PrefixBits,
                std::uint8_t PrefixPattern)
                -> bool
            {
                std::array<std::uint8_t, 16> Encoded{};
                const auto EncodedLength =
                    Detail::WriteVarint(Encoded, EncodedInteger{PrefixBits, Value, PrefixPattern});
                if (EncodedLength == 0 || Offset > Output.size() || EncodedLength > Output.size() - Offset)
                {
                    return false;
                }
                std::memcpy(Output.data() + Offset, Encoded.data(), EncodedLength);
                Offset += EncodedLength;
                return true;
            }

            [[nodiscard]] auto AppendString(std::string_view Value, std::uint8_t PrefixBits,
                std::uint8_t HuffFlag)
                -> bool
            {
                std::array<std::uint8_t, 255> Stack;
                std::array<std::uint8_t, 16> LengthBuffer;
                std::size_t EncodedLength = 0;
                const std::uint8_t* EncodedData = nullptr;
                std::vector<std::uint8_t> Heap;
                if (Value.size() <= Stack.size() / 4)
                {
                    EncodedLength = Prism::HttpCompression::HuffmanEncodeTo(Value, Stack);
                    if (EncodedLength == 0 && !Value.empty())
                    {
                        return false;
                    }
                    EncodedData = Stack.data();
                }
                else
                {
                    if (!Prism::HttpCompression::HuffmanEncode(Value, Heap))
                    {
                        return false;
                    }
                    EncodedLength = Heap.size();
                    EncodedData = Heap.data();
                }
                const auto LengthPrefix =
                    Detail::WriteVarint(LengthBuffer, EncodedInteger{PrefixBits, EncodedLength, HuffFlag});
                if (LengthPrefix == 0 || Offset > Output.size() || LengthPrefix > Output.size() - Offset ||
                    EncodedLength > Output.size() - Offset - LengthPrefix)
                {
                    return false;
                }
                std::memcpy(Output.data() + Offset, LengthBuffer.data(), LengthPrefix);
                Offset += LengthPrefix;
                if (EncodedLength > 0)
                {
                    std::memcpy(Output.data() + Offset, EncodedData, EncodedLength);
                    Offset += EncodedLength;
                }
                return true;
            }

            std::span<std::uint8_t> Output;
            std::size_t Offset{0};
        };
    } // namespace Detail

    /**
     * @brief 构建 QPACK 头块前缀
     * @param Output 输出缓冲区
     * @return 写入字节数
     */
    [[nodiscard]] auto EncodePrefix(std::span<std::uint8_t> Output)
        -> std::size_t
    {
        if (Output.size() < 2)
        {
            return 0;
        }
        Output[0] = 0x00;
        Output[1] = 0x00;
        return 2;
    }

    /**
     * @brief 构建一个 QPACK 头字段
     * @param Name 字段名
     * @param Value 字段值
     * @param Output 输出缓冲区
     * @return 写入字节数；失败返回 0
     */
    [[nodiscard]] auto EncodeLiteral(std::string_view Name, std::string_view Value,
        std::span<std::uint8_t> Output)
        -> std::size_t
    {
        Detail::EncoderBuffer Encoder(Output);
        if (const auto* Entry = Detail::LookupEncoderName(Name))
        {
            for (std::size_t I = 0; I < Entry->ValueCount; ++I)
            {
                const auto& StaticValue = Detail::EncoderValues[Entry->ValueOffset + I];
                if (StaticValue.value == Value)
                {
                    if (!Encoder.AppendVarint(StaticValue.index, 6, 0xC0))
                    {
                        return 0;
                    }
                    return Encoder.Offset;
                }
            }
            if (Entry->ValueCount == 0 && Value.empty())
            {
                if (!Encoder.AppendVarint(Entry->FirstIndex, 6, 0xC0))
                {
                    return 0;
                }
                return Encoder.Offset;
            }
            if (!Encoder.AppendVarint(Entry->FirstIndex, 4, 0x50) || !Encoder.AppendString(Value, 7, 0x80))
            {
                return 0;
            }
            return Encoder.Offset;
        }

        if (!Encoder.AppendString(Name, 3, 0x20 | 0x08) || !Encoder.AppendString(Value, 7, 0x80))
        {
            return 0;
        }
        return Encoder.Offset;
    }

} // namespace Prism::Http3::Qpack
