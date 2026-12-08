/**
 * @file LogRecord.cpp
 * @brief 按接收记录锁定的 epoch 渲染日志行。
 */
#include <Prism/Telemetry/Diagnostic/Context/Parser.hpp>
#include <Prism/Telemetry/Diagnostic/Sink/LogRecord.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <string>

#if defined(_WIN32)
namespace
{
    [[nodiscard]] auto ConvertLocalTime(const std::time_t* Clock, std::tm* Local) noexcept
        -> bool
    {
        return ::localtime_s(Local, Clock) == 0;
    }
} // namespace
#else
namespace
{
    [[nodiscard]] auto ConvertLocalTime(const std::time_t* Clock, std::tm* Local) noexcept
        -> bool
    {
        return ::localtime_r(Clock, Local) != nullptr;
    }
} // namespace
#endif

namespace Prism::Diagnose::Detail
{
    namespace
    {
        /**
         * @brief 将本地毫秒时间戳直接追加到输出字符串末尾。
         * @param Output 接收时间戳文本的目标字符串。
         * @param Milliseconds 系统 epoch 毫秒数。
         */
        auto AppendHumanTimestamp(std::string& Output, const std::uint64_t Milliseconds)
            -> void
        {
            const auto Point = std::chrono::system_clock::time_point{
                std::chrono::milliseconds{static_cast<std::int64_t>(Milliseconds)}};
            const auto WholeSeconds = std::chrono::floor<std::chrono::seconds>(Point);
            const auto Clock = std::chrono::system_clock::to_time_t(WholeSeconds);
            std::tm Local{};
            if (!ConvertLocalTime(&Clock, &Local))
            {
                return;
            }
            std::array<char, 32> Buffer{};
            const auto Length = std::strftime(Buffer.data(), Buffer.size(), "[%Y-%m-%d %H:%M:%S", &Local);
            if (Length == 0U)
            {
                return;
            }
            const auto Fraction = static_cast<unsigned>(Milliseconds % 1000U);
            Output.append(Buffer.data(), Length);
            Output.push_back('.');
            Output.push_back(static_cast<char>('0' + (Fraction / 100U)));
            Output.push_back(static_cast<char>('0' + ((Fraction / 10U) % 10U)));
            Output.push_back(static_cast<char>('0' + (Fraction % 10U)));
            Output.append("] ");
        }
    } // namespace

    auto FormatHumanTimestamp(const std::uint64_t Milliseconds)
        -> std::string
    {
        std::string Result;
        Result.reserve(32U);
        AppendHumanTimestamp(Result, Milliseconds);
        return Result;
    }

    auto BuildPayload(const SubmissionRecord& Record)
        -> std::string
    {
        if (Record.Context.Mode == RenderMode::Structured)
        {
            auto Payload = CtxDecoder::RenderStructured(Record);
            if (!Payload.empty() && Payload.back() == '\n')
            {
                Payload.pop_back();
            }
            return Payload;
        }
        std::string Payload;
        Payload.reserve(64U + Record.Context.Prefix.View().size() + Record.Message.size());
        AppendHumanTimestamp(Payload, Record.TimestampMilliseconds);
        if (Record.Level == LogLevel::Access)
        {
            Payload.append("[Info] ");
        }
        else
        {
            Payload.push_back('[');
            Payload.append(LogLevelName(Record.Level));
            Payload.append("] ");
        }
        CtxDecoder::AppendHuman(Payload, Record.Context, Record.Message);
        if (Record.MessageTruncated)
        {
            Payload.append(" [MessageTruncated=true]");
        }
        return Payload;
    }
} // namespace Prism::Diagnose::Detail
