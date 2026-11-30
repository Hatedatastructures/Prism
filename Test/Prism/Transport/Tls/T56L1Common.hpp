/** @file T56L1Common.hpp @brief T56-L1 process-write experiment 的 test-only 契约。 */
#pragma once

#include <openssl/sha.h>

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace Prism::Test::T56L1
{
    constexpr std::size_t PayloadBytes = 64U * 1024U;
    constexpr std::size_t TlsRecordHeaderBytes = 5;
    constexpr std::size_t TlsRecordContentOverhead = 17;
    constexpr std::size_t TlsRecordWireOverhead = 22;
    constexpr std::size_t TlsRecordMaxLength = 16U * 1024U + 1U + 16U;
    constexpr std::uint32_t ChildTimeoutMs = 30'000;

    enum class Arm : std::uint8_t
    {
        Raw1,
        Raw4,
        Fallback,
        Direct
    };

    [[nodiscard]] inline auto ArmName(const Arm Value) -> std::string_view
    {
        switch (Value)
        {
        case Arm::Raw1:
            return "raw1";
        case Arm::Raw4:
            return "raw4";
        case Arm::Fallback:
            return "fallback";
        case Arm::Direct:
            return "direct";
        }
        return "invalid";
    }

    [[nodiscard]] inline auto ParseArm(const std::string_view Text, Arm& Value) -> bool
    {
        if (Text == "raw1")
            Value = Arm::Raw1;
        else if (Text == "raw4")
            Value = Arm::Raw4;
        else if (Text == "fallback")
            Value = Arm::Fallback;
        else if (Text == "direct")
            Value = Arm::Direct;
        else
            return false;
        return true;
    }

    [[nodiscard]] inline auto IsTlsArm(const Arm Value) noexcept -> bool
    {
        return Value == Arm::Fallback || Value == Arm::Direct;
    }

    struct EventNames final
    {
        std::string Ready;
        std::string BaseAcked;
        std::string Start;
        std::string Done;
        std::string LogGo;
        std::string ResultReady;
        std::string Stop;
        std::string Fail;
    };

    [[nodiscard]] inline auto MakeEventNames(const std::string_view RunId) -> EventNames
    {
        const auto Prefix = std::string{"Local\\T56L1-"} + std::string{RunId} + "-";
        return {Prefix + "Ready", Prefix + "BaseAcked", Prefix + "Start", Prefix + "Done", Prefix + "LogGo",
            Prefix + "ResultReady", Prefix + "Stop", Prefix + "Fail"};
    }

    struct ProcessIoCounters final
    {
        std::uint64_t ReadOperationCount{0};
        std::uint64_t WriteOperationCount{0};
        std::uint64_t OtherOperationCount{0};
        std::uint64_t ReadTransferCount{0};
        std::uint64_t WriteTransferCount{0};
        std::uint64_t OtherTransferCount{0};
    };

    [[nodiscard]] inline auto IoDelta(const ProcessIoCounters& Before, const ProcessIoCounters& After)
        -> ProcessIoCounters
    {
        return {After.ReadOperationCount - Before.ReadOperationCount,
            After.WriteOperationCount - Before.WriteOperationCount,
            After.OtherOperationCount - Before.OtherOperationCount,
            After.ReadTransferCount - Before.ReadTransferCount,
            After.WriteTransferCount - Before.WriteTransferCount,
            After.OtherTransferCount - Before.OtherTransferCount};
    }

    struct ChildResult final
    {
        std::string Arm;
        std::size_t UpperCalls{0};
        std::size_t UpperBytes{0};
        std::size_t RecordCount{0};
        std::string RecordLengths{"[]"};
        std::size_t CiphertextBytes{0};
        std::size_t RecordContentBytes{0};
        std::size_t RecordWireBytes{0};
        std::size_t EmptyRecordCount{0};
        std::size_t UnparsedTail{0};
        bool Completed{false};
        bool TimedOut{false};
        int Failure{0};
        std::string FailureReason;
        std::string DirectStatus{"not_run"};
        std::string DirectLeaseProbe{"not_run"};
        bool DirectSelected{false};
        std::size_t WrapperStartWrites{0};
        std::size_t WrapperBytes{0};
        std::string PartialMode{"none"};
        std::string TcpInfoStatus{"not_run"};
        std::string EtwStatus{"not_attempted"};
        bool HandshakeBeforeBaseline{false};
        bool StdioInWindow{false};
        bool PeerReadInParent{false};
        bool CloseAfterSnapshot{false};
    };

    [[nodiscard]] inline auto MakePayload(std::byte Value) -> std::vector<std::byte>
    {
        return std::vector<std::byte>(PayloadBytes, Value);
    }

    [[nodiscard]] inline auto Hex(const unsigned char* Bytes, const std::size_t Size) -> std::string
    {
        static constexpr char Digits[] = "0123456789ABCDEF";
        std::string Result(Size * 2U, '0');
        for (std::size_t Index = 0; Index < Size; ++Index)
        {
            Result[Index * 2U] = Digits[Bytes[Index] >> 4U];
            Result[Index * 2U + 1U] = Digits[Bytes[Index] & 0x0FU];
        }
        return Result;
    }

    [[nodiscard]] inline auto Sha256File(const std::filesystem::path& Path) -> std::string
    {
        std::ifstream Input(Path, std::ios::binary);
        if (!Input)
            return {};
        SHA256_CTX State{};
        if (SHA256_Init(&State) != 1)
            return {};
        std::array<unsigned char, 64U * 1024U> Buffer{};
        while (Input)
        {
            Input.read(reinterpret_cast<char*>(Buffer.data()), static_cast<std::streamsize>(Buffer.size()));
            const auto Count = Input.gcount();
            if (Count > 0 && SHA256_Update(&State, Buffer.data(), static_cast<std::size_t>(Count)) != 1)
                return {};
        }
        std::array<unsigned char, SHA256_DIGEST_LENGTH> Digest{};
        if (SHA256_Final(Digest.data(), &State) != 1)
            return {};
        return Hex(Digest.data(), Digest.size());
    }

    struct ParsedRecords final
    {
        std::vector<std::uint16_t> Lengths;
        std::size_t ContentBytes{0};
        std::size_t WireBytes{0};
        std::size_t EmptyRecordCount{0};
        std::size_t UnparsedTail{0};
        bool Valid{true};
    };

    [[nodiscard]] inline auto ParseRecords(const std::span<const std::byte> Ciphertext) -> ParsedRecords
    {
        ParsedRecords Result;
        std::size_t Offset = 0;
        while (Offset + TlsRecordHeaderBytes <= Ciphertext.size())
        {
            const auto Type = std::to_integer<std::uint8_t>(Ciphertext[Offset]);
            const auto Length =
                static_cast<std::size_t>((std::to_integer<std::uint8_t>(Ciphertext[Offset + 3U]) << 8U) |
                    std::to_integer<std::uint8_t>(Ciphertext[Offset + 4U]));
            if (Type != 0x17U || Length < TlsRecordContentOverhead || Length > TlsRecordMaxLength)
            {
                Result.Valid = false;
                break;
            }
            if (Offset + TlsRecordHeaderBytes + Length > Ciphertext.size())
                break;
            Result.Lengths.push_back(static_cast<std::uint16_t>(Length));
            Result.ContentBytes += Length - TlsRecordContentOverhead;
            Result.WireBytes += TlsRecordHeaderBytes + Length;
            if (Length == TlsRecordContentOverhead)
                ++Result.EmptyRecordCount;
            Offset += TlsRecordHeaderBytes + Length;
        }
        Result.UnparsedTail = Ciphertext.size() - Offset;
        return Result;
    }

    [[nodiscard]] inline auto LengthsJson(const std::span<const std::uint16_t> Lengths) -> std::string
    {
        std::ostringstream Output;
        Output << '[';
        for (std::size_t Index = 0; Index < Lengths.size(); ++Index)
        {
            if (Index != 0)
                Output << ',';
            Output << Lengths[Index];
        }
        Output << ']';
        return Output.str();
    }

    [[nodiscard]] inline auto ParseLengthsJson(const std::string_view Text) -> std::vector<std::uint64_t>
    {
        std::vector<std::uint64_t> Result;
        std::size_t Offset = 0;
        while (Offset < Text.size() && Text[Offset] != '[')
            ++Offset;
        if (Offset == Text.size())
            return Result;
        ++Offset;
        while (Offset < Text.size())
        {
            while (Offset < Text.size() && (Text[Offset] == ',' || Text[Offset] == ' '))
                ++Offset;
            if (Offset >= Text.size() || Text[Offset] == ']')
                break;
            std::uint64_t Value = 0;
            const auto Parsed = std::from_chars(Text.data() + Offset, Text.data() + Text.size(), Value);
            if (Parsed.ec != std::errc{})
                return {};
            Result.push_back(Value);
            Offset = static_cast<std::size_t>(Parsed.ptr - Text.data());
        }
        return Result;
    }

    [[nodiscard]] inline auto JsonString(const std::string_view Value) -> std::string
    {
        std::string Result{"\""};
        for (const auto Character : Value)
        {
            switch (Character)
            {
            case '\\':
                Result += "\\\\";
                break;
            case '"':
                Result += "\\\"";
                break;
            case '\n':
                Result += "\\n";
                break;
            case '\r':
                Result += "\\r";
                break;
            case '\t':
                Result += "\\t";
                break;
            default:
                if (static_cast<unsigned char>(Character) < 0x20U)
                {
                    std::ostringstream Escaped;
                    Escaped << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                            << static_cast<unsigned>(static_cast<unsigned char>(Character));
                    Result += Escaped.str();
                }
                else
                    Result += Character;
                break;
            }
        }
        Result += '"';
        return Result;
    }

    [[nodiscard]] inline auto SerializeChildResult(const ChildResult& Result) -> std::string
    {
        std::ostringstream Output;
        Output << "{\"schema\":\"t56-l1-io/1\",\"arm\":" << JsonString(Result.Arm)
               << ",\"upperCalls\":" << Result.UpperCalls << ",\"upperBytes\":" << Result.UpperBytes
               << ",\"recordCount\":" << Result.RecordCount << ",\"recordLengths\":" << Result.RecordLengths
               << ",\"ciphertextBytes\":" << Result.CiphertextBytes
               << ",\"recordContentBytes\":" << Result.RecordContentBytes
               << ",\"recordWireBytes\":" << Result.RecordWireBytes
               << ",\"emptyRecordCount\":" << Result.EmptyRecordCount
               << ",\"unparsedTail\":" << Result.UnparsedTail
               << ",\"completed\":" << (Result.Completed ? "true" : "false")
               << ",\"timedOut\":" << (Result.TimedOut ? "true" : "false")
               << ",\"failure\":" << Result.Failure
               << ",\"failureReason\":" << JsonString(Result.FailureReason)
               << ",\"directStatus\":" << JsonString(Result.DirectStatus)
               << ",\"directLeaseProbe\":" << JsonString(Result.DirectLeaseProbe)
               << ",\"directSelected\":" << (Result.DirectSelected ? "true" : "false")
               << ",\"wrapperStartWrites\":" << Result.WrapperStartWrites
               << ",\"wrapperBytes\":" << Result.WrapperBytes
               << ",\"partialMode\":" << JsonString(Result.PartialMode)
               << ",\"tcpInfoStatus\":" << JsonString(Result.TcpInfoStatus)
               << ",\"etwStatus\":" << JsonString(Result.EtwStatus)
               << ",\"handshakeBeforeBaseline\":" << (Result.HandshakeBeforeBaseline ? "true" : "false")
               << ",\"stdioInWindow\":" << (Result.StdioInWindow ? "true" : "false")
               << ",\"peerReadInParent\":" << (Result.PeerReadInParent ? "true" : "false")
               << ",\"closeAfterSnapshot\":" << (Result.CloseAfterSnapshot ? "true" : "false") << "}\n";
        return Output.str();
    }

    [[nodiscard]] inline auto ParseUnsigned(const std::string_view Text, std::uint64_t& Value) -> bool
    {
        const auto Begin = Text.data();
        const auto End = Begin + Text.size();
        const auto Result = std::from_chars(Begin, End, Value);
        return Result.ec == std::errc{} && Result.ptr == End;
    }

    [[nodiscard]] inline auto FindJsonValue(const std::string_view Text, const std::string_view Key,
        std::string_view& Value) -> bool
    {
        const auto Pattern = "\"" + std::string{Key} + "\"";
        const auto KeyOffset = Text.find(Pattern.data(), 0, Pattern.size());
        if (KeyOffset == std::string_view::npos)
            return false;
        auto Offset = Text.find(':', KeyOffset + Pattern.size());
        if (Offset == std::string_view::npos)
            return false;
        ++Offset;
        while (Offset < Text.size() && (Text[Offset] == ' ' || Text[Offset] == '\t'))
            ++Offset;
        if (Offset >= Text.size())
            return false;
        if (Text[Offset] == '"')
        {
            const auto Begin = ++Offset;
            while (Offset < Text.size() && Text[Offset] != '"')
            {
                if (Text[Offset] == '\\' && Offset + 1U < Text.size())
                    ++Offset;
                ++Offset;
            }
            if (Offset >= Text.size())
                return false;
            Value = Text.substr(Begin, Offset - Begin);
            return true;
        }
        if (Text[Offset] == '[')
        {
            const auto Begin = Offset;
            int Depth = 0;
            for (; Offset < Text.size(); ++Offset)
            {
                if (Text[Offset] == '[')
                    ++Depth;
                else if (Text[Offset] == ']' && --Depth == 0)
                {
                    Value = Text.substr(Begin, Offset - Begin + 1U);
                    return true;
                }
            }
            return false;
        }
        const auto Begin = Offset;
        while (Offset < Text.size() && Text[Offset] != ',' && Text[Offset] != '}')
            ++Offset;
        Value = Text.substr(Begin, Offset - Begin);
        return true;
    }

    [[nodiscard]] inline auto ParseChildResult(const std::string& Text, ChildResult& Result) -> bool
    {
        const std::string_view Document{Text.data(), Text.size()};
        std::string_view Value;
        if (!FindJsonValue(Document, "schema", Value) || Value != "t56-l1-io/1")
            return false;
        const auto ReadText = [&Document](const std::string_view Key, std::string& Output) -> bool
        {
            std::string_view Field;
            if (!FindJsonValue(Document, Key, Field))
                return false;
            Output = std::string{Field};
            return true;
        };
        const auto ReadU64 = [&Document](const std::string_view Key, std::uint64_t& Number) -> bool
        {
            std::string_view Field;
            return FindJsonValue(Document, Key, Field) && ParseUnsigned(Field, Number);
        };
        const auto ReadBool = [&Document](const std::string_view Key, bool& Output) -> bool
        {
            std::string_view Field;
            if (!FindJsonValue(Document, Key, Field) || (Field != "true" && Field != "false"))
                return false;
            Output = Field == "true";
            return true;
        };
        std::uint64_t Number = 0;
        if (!ReadText("arm", Result.Arm) || !ReadText("recordLengths", Result.RecordLengths) ||
            !ReadText("failureReason", Result.FailureReason) ||
            !ReadText("directStatus", Result.DirectStatus) ||
            !ReadText("directLeaseProbe", Result.DirectLeaseProbe) ||
            !ReadText("partialMode", Result.PartialMode) ||
            !ReadText("tcpInfoStatus", Result.TcpInfoStatus) || !ReadText("etwStatus", Result.EtwStatus) ||
            !ReadU64("upperCalls", Number))
            return false;
        Result.UpperCalls = static_cast<std::size_t>(Number);
        if (!ReadU64("upperBytes", Number))
            return false;
        Result.UpperBytes = static_cast<std::size_t>(Number);
        if (!ReadU64("recordCount", Number))
            return false;
        Result.RecordCount = static_cast<std::size_t>(Number);
        if (!ReadU64("ciphertextBytes", Number))
            return false;
        Result.CiphertextBytes = static_cast<std::size_t>(Number);
        if (!ReadU64("recordContentBytes", Number))
            return false;
        Result.RecordContentBytes = static_cast<std::size_t>(Number);
        if (!ReadU64("recordWireBytes", Number))
            return false;
        Result.RecordWireBytes = static_cast<std::size_t>(Number);
        if (!ReadU64("emptyRecordCount", Number))
            return false;
        Result.EmptyRecordCount = static_cast<std::size_t>(Number);
        if (!ReadU64("unparsedTail", Number))
            return false;
        Result.UnparsedTail = static_cast<std::size_t>(Number);
        if (!ReadBool("completed", Result.Completed) || !ReadBool("timedOut", Result.TimedOut) ||
            !ReadU64("failure", Number))
            return false;
        Result.Failure = static_cast<int>(Number);
        if (!ReadBool("directSelected", Result.DirectSelected) || !ReadU64("wrapperStartWrites", Number))
            return false;
        Result.WrapperStartWrites = static_cast<std::size_t>(Number);
        if (!ReadU64("wrapperBytes", Number))
            return false;
        Result.WrapperBytes = static_cast<std::size_t>(Number);
        if (!ReadBool("handshakeBeforeBaseline", Result.HandshakeBeforeBaseline) ||
            !ReadBool("stdioInWindow", Result.StdioInWindow) ||
            !ReadBool("peerReadInParent", Result.PeerReadInParent) ||
            !ReadBool("closeAfterSnapshot", Result.CloseAfterSnapshot))
            return false;
        Arm ParsedArm{};
        return ParseArm(Result.Arm, ParsedArm);
    }
} // namespace Prism::Test::T56L1
