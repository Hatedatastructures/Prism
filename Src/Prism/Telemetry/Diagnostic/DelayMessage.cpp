/**
 * @file DelayMessage.cpp
 * @brief 固定快照消息的非模板存储操作。
 */
#include <Prism/Telemetry/Diagnostic/Context/LogMessage.hpp>

#include <Prism/Infra/Crypto/Operation.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <locale>
#include <span>
#include <string_view>

namespace Prism::Diagnose::Detail
{
    auto FormatIterator::operator=(const char Value) noexcept -> FormatIterator&
    {
        if (Output_->Written < Output_->Storage.size())
        {
            Output_->Storage[Output_->Written++] = Value;
        }
        else
        {
            Output_->Truncated = true;
        }
        return *this;
    }

    auto DelayMsg::RenderFormat(const std::string_view Format, const std::format_args Arguments)
        -> RenderedMessage
    {
        std::array<char, RenderBytes> Storage;
        FormatOutput Output{Storage};
        std::vformat_to(FormatIterator(Output), std::locale::classic(), Format, Arguments);
        if (Output.Truncated)
        {
            Output.Written = Text::FinishTruncatedUtf8(Storage);
        }
        return {std::string(Storage.data(), Output.Written), Output.Truncated};
    }

    auto DelayMsg::Reset() noexcept
        -> void
    {
        const Crypto::SecretWipe TextCleanup(
            std::span(reinterpret_cast<std::uint8_t*>(Storage_.data()), Used_));
        const Crypto::SecretWipe ArgumentCleanup(
            std::span(reinterpret_cast<std::uint8_t*>(Arguments_.data()), Arguments_.size()));
        Used_ = 0U;
        Format_ = {};
        Render_ = nullptr;
    }

    auto DelayMsg::CaptureText(const std::string_view Text, const FmtLimits& Limits) noexcept
        -> Prism::Fault::Failure
    {
        Reset();
        if (!Limits.Valid())
        {
            return {Prism::Fault::Code::InvalidArgument};
        }
        if (Text.size() > Limits.WorkBytes || !CopyText(Text, Format_))
        {
            return {Prism::Fault::Code::OversizedMsg};
        }
        Render_ = &RenderText;
        return {};
    }

    auto DelayMsg::CopyText(const std::string_view Text, std::string_view& Output) noexcept
        -> bool
    {
        if (Text.size() > Storage_.size() - Used_)
        {
            return false;
        }
        if (!Text.empty())
        {
            std::memcpy(Storage_.data() + Used_, Text.data(), Text.size());
        }
        Output = {Storage_.data() + Used_, Text.size()};
        Used_ += Text.size();
        return true;
    }
} // namespace Prism::Diagnose::Detail
