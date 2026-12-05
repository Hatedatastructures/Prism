/** @file ReplyDone.cpp @brief 响应完整写出的 strand owner 实现。 */
#include <Prism/Operations/ReplyDone.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Operations
{
    /** @brief 保存响应交付回执的执行域、等待器和结果。 */
    struct ReplyDone::State final
    {
        /**
         * @brief 创建串行访问状态的 strand 和绑定该 strand 的计时器。
         * @param ExecutorValue 按值接收的基础执行器；上下文由外部保活。
         */
        explicit State(Net::any_io_executor ExecutorValue)
            : Strand(Net::make_strand(std::move(ExecutorValue))), Timer(Strand)
        {
        }

        /** @brief 串行处理回执结果和计时器的执行域。 */
        Net::strand<Net::any_io_executor> Strand;
        /** @brief 等待截止时间或被完成操作唤醒的计时器。 */
        Net::steady_timer Timer;
        /** @brief 已接受的本地写出结果；未回报时为空。 */
        std::optional<Outcome> Result;
        /** @brief 唤醒等待者时计时器取消操作产生的失败。 */
        std::optional<Prism::Fault::Failure> TimerFailure;
        /** @brief 回执结果在 strand 上记录时的单调时钟时间。 */
        Deadline CompletedAt{};
        /** @brief 是否已开始尚无结果时的首次等待。 */
        bool WaitStarted{false};
        /** @brief 已开始的计时器等待是否已经返回或抛出异常。 */
        bool WaitFinished{false};
    };

    auto ReplyDone::Create(Net::any_io_executor Executor)
        -> ReplyDone
    {
        return ReplyDone{std::make_shared<State>(std::move(Executor))};
    }

    auto ReplyDone::WaitAsync(const Deadline Limit) const
        -> Net::awaitable<Outcome>
    {
        const auto StateValue = State_;
        try
        {
            co_return co_await Net::co_spawn(StateValue->Strand, WaitOnStrand(StateValue, Limit),
                                             Net::use_awaitable);
        }
        catch (...)
        {
            co_return std::unexpected(FailureFromException(std::current_exception()));
        }
    }

    auto ReplyDone::CompleteAsync(Outcome Result) const
        -> Net::awaitable<Completion>
    {
        const auto StateValue = State_;
        try
        {
            co_return co_await Net::co_spawn(
                StateValue->Strand, CompleteOnStrand(StateValue, std::move(Result)), Net::use_awaitable);
        }
        catch (...)
        {
            co_return std::unexpected(FailureFromException(std::current_exception()));
        }
    }

    auto ReplyDone::FailureFromException(const std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        if (!Exception)
        {
            return {Prism::Fault::Code::Blocked};
        }
        try
        {
            std::rethrow_exception(Exception);
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (...)
        {
            return {Prism::Fault::Code::Blocked};
        }
    }

    auto ReplyDone::WaitOnStrand(const std::shared_ptr<State>& StateValue, const Deadline Limit)
        -> Net::awaitable<Outcome>
    {
        if (StateValue->Result)
        {
            if (StateValue->TimerFailure)
            {
                co_return std::unexpected(*StateValue->TimerFailure);
            }
            if (StateValue->CompletedAt <= Limit)
            {
                co_return *StateValue->Result;
            }
            co_return std::unexpected(TimeoutFailure());
        }
        if (StateValue->WaitStarted)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }

        StateValue->WaitStarted = true;
        StateValue->Timer.expires_at(Limit);
        boost::system::error_code Error;
        try
        {
            co_await StateValue->Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        }
        catch (...)
        {
            StateValue->WaitFinished = true;
            co_return std::unexpected(FailureFromException(std::current_exception()));
        }
        StateValue->WaitFinished = true;
        if (StateValue->Result)
        {
            if (StateValue->TimerFailure)
            {
                co_return std::unexpected(*StateValue->TimerFailure);
            }
            if (StateValue->CompletedAt > Limit)
            {
                co_return std::unexpected(TimeoutFailure());
            }
            co_return *StateValue->Result;
        }
        if (!Error)
        {
            co_return std::unexpected(TimeoutFailure());
        }
        co_return std::unexpected(
            Prism::Fault::Failure{Prism::Fault::Code::Blocked, static_cast<std::error_code>(Error)});
    }

    auto ReplyDone::CompleteOnStrand(const std::shared_ptr<State>& StateValue, Outcome Result)
        -> Net::awaitable<Completion>
    {
        if (StateValue->Result || StateValue->WaitFinished)
        {
            co_return false;
        }
        StateValue->Result = std::move(Result);
        StateValue->CompletedAt = std::chrono::steady_clock::now();
        try
        {
            (void)StateValue->Timer.cancel();
        }
        catch (...)
        {
            StateValue->TimerFailure = FailureFromException(std::current_exception());
            co_return std::unexpected(*StateValue->TimerFailure);
        }
        co_return true;
    }

    auto ReplyDone::TimeoutFailure() noexcept
        -> Prism::Fault::Failure
    {
        return {Prism::Fault::Code::Timeout, std::make_error_code(std::errc::timed_out)};
    }

    ReplyDone::ReplyDone(std::shared_ptr<State> StateValue)
        : State_(std::move(StateValue))
    {
    }
} // namespace Prism::Operations
