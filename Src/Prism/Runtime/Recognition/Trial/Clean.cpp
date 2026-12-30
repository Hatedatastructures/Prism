/**
 * @file Clean.cpp
 * @brief MixedTrial 控制终态与传输清理实现。
 */
#include <Prism/Runtime/Recognition/Controller.hpp>
#include <Prism/Runtime/Recognition/Trial/Clean.hpp>
#include <Prism/Runtime/Recognition/Trial/Types.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <system_error>
#include <utility>

namespace Prism::Recognition
{
    auto TrialClean::EffectiveDeadline(const RecognitionControl& Control) const
        -> RecognitionControl::Clock::time_point
    {
        return detail::EffectiveDeadline(Profile_->Budget(), Control);
    }

    auto TrialClean::SetControlTerminal(MixedTrialTerminalRequest Request) const
        -> bool
    {
        return detail::SetControlTerminal(detail::TerminalCheckRequest{Request.Result, Request.Control,
            Request.Deadline, Request.Buffer, Request.Inbound, Request.InvokeCancel});
    }

    auto TrialClean::CommitPrepared(MixedTrialCommitRequest Request) const
        -> Net::awaitable<RecognizeResult>
    {
        co_return co_await detail::CommitPreparedCandidate(detail::CommitPreparedInput{
            std::move(Request.Result), std::move(Request.Prepared), Request.Handle,
            std::move(Request.Inbound), std::move(Request.Control), Request.Buffer, Request.Deadline,
            Trace_, false});
    }
} // namespace Prism::Recognition
