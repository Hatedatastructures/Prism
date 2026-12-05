/**
 * @file BoundOp.hpp
 * @brief 应用停机阶段的有界 typed drain owner。
 * @details 超时仅请求取消，不代表排空完成。
 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace Prism::Application::Shutdown::ShutdownOperation
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief application drain 的 typed 完成结果。 */
    using DrainOutcome = std::expected<void, Prism::Fault::Failure>;

    /** @brief 有界操作协调器接收的内部完成信号。 */
    enum class Signal : unsigned char
    {
        /** @brief 原 drain operation 已完成并退栈。 */
        Operation,
        /** @brief deadline timer handler 已进入并发送信号。 */
        Deadline,
    };

    /** @brief 一次拥有型应用 drain、截止时间与原控制上下文。 */
    struct Request final
    {
        /** @brief 协调期间保活的应用运行状态。 */
        std::shared_ptr<Prism::Application::App::AppState> RuntimePin;
        /** @brief 操作与 deadline 共用的绝对截止时间。 */
        std::chrono::steady_clock::time_point Deadline;
        /** @brief 按值移交协调器的类型化 drain 操作。 */
        Net::awaitable<DrainOutcome> Operation;
    };

    /** @brief 原操作是否真实完成及其正式 typed 结果。 */
    struct WaitResult final
    {
        /** @brief 原操作完成且 deadline handler 已退栈。 */
        bool Completed{false};
        /** @brief 操作、超时或协调过程记录的首个结果。 */
        DrainOutcome Outcome{};
    };

    /**
     * @brief 取回有界操作的原始 typed failure。
     * @param Result 借用的等待结果。
     * @return 结果含失败时返回原 failure；成功结果没有 cause 时返回 Blocked。
     */
    [[nodiscard]] inline auto FailureFromReceipt(const WaitResult& Result) noexcept
        -> Prism::Fault::Failure
    {
        if (!Result.Outcome)
        {
            return Result.Outcome.error();
        }
        return {Prism::Fault::Code::Blocked};
    }

    /** @brief 持有原控制 context、串行 executor、timer、取消信号与 completion 状态。 */
    struct State final
    {
        /** @brief 交付操作或 deadline 完成信号的通道类型。 */
        using SignalChannel = Net::experimental::channel<void(boost::system::error_code, Signal)>;

        /**
         * @brief 绑定应用控制上下文和共同截止时间。
         * @param RuntimeValue 按值接收并保活的应用运行状态。
         * @param DeadlineValue 操作与 timer 共用的绝对截止时间。
         */
        State(std::shared_ptr<Prism::Application::App::AppState> RuntimeValue,
              const std::chrono::steady_clock::time_point DeadlineValue)
            : RuntimePin(std::move(RuntimeValue)), ContextPin(RuntimePin->ControlContext),
              Serial(ContextPin->Io.get_executor()), Timer(Serial), Events(Serial, 2), Deadline(DeadlineValue)
        {
        }

        /** @brief 协调期间保活的应用运行状态。 */
        std::shared_ptr<Prism::Application::App::AppState> RuntimePin;
        /** @brief 晚于串行域、timer 和取消信号析构的控制 context。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> ContextPin;
        /** @brief 串行化操作、deadline 与 completion 的执行域。 */
        Net::strand<Net::any_io_executor> Serial;
        /** @brief 绑定共同截止时间的 timer。 */
        Net::steady_timer Timer;
        /** @brief 容量为两个完成信号的内部通道。 */
        SignalChannel Events;
        /** @brief 超时时向原 drain operation 发出取消的信号。 */
        Net::cancellation_signal Cancellation;
        /** @brief 操作与 timer 共用的绝对截止时间。 */
        std::chrono::steady_clock::time_point Deadline;
        /** @brief 操作、超时或协调过程记录的首个结果。 */
        DrainOutcome Outcome{};
        /** @brief true 表示 timer handler 已进入，false 表示尚未进入。 */
        bool DeadlineFinished{false};
        /** @brief true 表示原操作完成回调已进入，false 表示操作尚未退栈。 */
        bool OperationFinished{false};
        /** @brief true 表示 timer 在操作完成前到期，false 表示未记录超时。 */
        bool TimedOut{false};
        /** @brief true 表示已请求取消 timer，false 表示尚未请求。 */
        bool DeadlineCancelRequested{false};
    };

    /**
     * @brief 只在尚无首因时记录 typed failure。
     * @param Owner 借用并更新的协调状态。
     * @param FailureValue 候选首个 typed failure。
     */
    inline auto RecordFailure(State& Owner, const Prism::Fault::Failure FailureValue) noexcept
        -> void
    {
        if (Owner.Outcome)
        {
            Owner.Outcome = std::unexpected(FailureValue);
        }
    }

    /**
     * @brief 从异常边界生成 application failure。
     * @param ExceptionValue 借用的异常；空值表示调用方未提供异常。
     * @return system error 保留原生 cause；空值或其它异常返回 Blocked。
     */
    [[nodiscard]] inline auto FailureFromException(const std::exception_ptr& ExceptionValue) noexcept
        -> Prism::Fault::Failure
    {
        if (!ExceptionValue)
        {
            return {Prism::Fault::Code::Blocked};
        }
        try
        {
            std::rethrow_exception(ExceptionValue);
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::Blocked};
        }
    }

    /**
     * @brief 记录首个失败并把原异常交给控制上下文的 fatal owner。
     * @param Owner 借用并更新的协调状态。
     * @param ExceptionValue 按值接收的待记录异常。
     */
    inline auto RecordException(State& Owner, const std::exception_ptr ExceptionValue) noexcept
        -> void
    {
        RecordFailure(Owner, FailureFromException(ExceptionValue));
        Owner.ContextPin->Fatal->Publish(ExceptionValue);
    }

    /**
     * @brief 保留 timer 的原生错误并向控制上下文发布异常。
     * @param Owner 借用并更新的协调状态。
     * @param Error 按值接收的原生错误。
     */
    inline auto RecordNativeError(State& Owner, const boost::system::error_code Error) noexcept
        -> void
    {
        RecordFailure(Owner, Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        try
        {
            throw boost::system::system_error(Error);
        }
        catch (...)
        {
            Owner.ContextPin->Fatal->Publish(std::current_exception());
        }
    }

    /**
     * @brief 记录内部 channel 拒绝通知并发布 fatal。
     * @param Owner 借用并更新的协调状态。
     */
    inline auto RecordSignalFailure(State& Owner) noexcept
        -> void
    {
        RecordFailure(Owner, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        try
        {
            throw std::runtime_error("关闭完成通知被拒绝");
        }
        catch (...)
        {
            Owner.ContextPin->Fatal->Publish(std::current_exception());
        }
    }

    /**
     * @brief 在串行域向等待协程投递完成信号。
     * @param Owner 借用并使用的协调状态。
     * @param Value 要投递的操作或 deadline 信号。
     */
    inline auto Notify(State& Owner, const Signal Value) noexcept
        -> void
    {
        try
        {
            if (!Owner.Events.try_send(boost::system::error_code{}, Value))
            {
                RecordSignalFailure(Owner);
            }
        }
        catch (...)
        {
            RecordException(Owner, std::current_exception());
        }
    }

    /**
     * @brief 完成 deadline timer 并按到期状态记录结果。
     * @param Owner 串行域保活并更新的协调状态。
     * @param Error timer 交付的原生错误。
     */
    inline auto OnDeadline(const std::shared_ptr<State>& Owner,
                           const boost::system::error_code Error) noexcept
        -> void
    {
        Owner->DeadlineFinished = true;
        const bool ExpectedCancel = Error == Net::error::operation_aborted && Owner->DeadlineCancelRequested;
        if (Error && !ExpectedCancel)
        {
            RecordNativeError(*Owner, Error);
        }
        else if (!Error && !Owner->OperationFinished)
        {
            Owner->TimedOut = true;
            RecordFailure(*Owner,
                          Prism::Fault::Failure{Prism::Fault::Code::Timeout,
                                                std::make_error_code(std::errc::timed_out)});
        }
        Notify(*Owner, Signal::Deadline);
    }

    /**
     * @brief 判断异常是否为本次 deadline 主动取消所致。
     * @param ExceptionValue 借用的待检查异常。
     * @return 异常表示 operation aborted/canceled 时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsExpectedTimeoutCancellation(const std::exception_ptr& ExceptionValue) noexcept
        -> bool
    {
        if (!ExceptionValue)
        {
            return false;
        }
        try
        {
            std::rethrow_exception(ExceptionValue);
        }
        catch (const boost::system::system_error& Error)
        {
            return Error.code() == Net::error::operation_aborted;
        }
        catch (const std::system_error& Error)
        {
            return Error.code() == std::make_error_code(std::errc::operation_canceled);
        }
        catch (...)
        {
            return false;
        }
    }

    /**
     * @brief 在原操作退栈后保存结果、取消 timer 并通知协调器。
     * @param Owner 串行域保活并更新的协调状态。
     * @param ExceptionValue 协程抛出的异常；正常完成时为空。
     * @param Outcome 按值接收的原操作 typed 结果。
     */
    inline auto OnOperationComplete(const std::shared_ptr<State>& Owner,
                                    const std::exception_ptr ExceptionValue, DrainOutcome Outcome) noexcept
        -> void
    {
        Owner->OperationFinished = true;
        if (ExceptionValue)
        {
            if (Owner->TimedOut && IsExpectedTimeoutCancellation(ExceptionValue))
            {
                RecordFailure(*Owner, FailureFromException(ExceptionValue));
            }
            else
            {
                RecordException(*Owner, ExceptionValue);
            }
        }
        else if (!Outcome && Owner->Outcome)
        {
            Owner->Outcome = std::unexpected(Outcome.error());
        }
        Owner->DeadlineCancelRequested = true;
        try
        {
            Owner->Timer.cancel();
        }
        catch (...)
        {
            RecordException(*Owner, std::current_exception());
        }
        Notify(*Owner, Signal::Operation);
    }

    /**
     * @brief 在串行域启动原 drain operation。
     * @param Owner 协调器保活并使用的共享状态。
     * @param Operation 按值移交的原 drain 协程。
     * @return 同步启动并登记 completion 时返回 true；启动抛出时返回 false。
     */
    [[nodiscard]] inline auto StartOperation(const std::shared_ptr<State>& Owner,
                                             Net::awaitable<DrainOutcome> Operation) noexcept
        -> bool
    {
        try
        {
            Net::co_spawn(
                Owner->Serial, std::move(Operation),
                Net::bind_cancellation_slot(
                    Owner->Cancellation.slot(),
                    [Owner](std::exception_ptr ExceptionValue, DrainOutcome Outcome) noexcept
                    { OnOperationComplete(Owner, std::move(ExceptionValue), std::move(Outcome)); }));
            return true;
        }
        catch (...)
        {
            RecordException(*Owner, std::current_exception());
            Owner->DeadlineCancelRequested = true;
            try
            {
                Owner->Timer.cancel();
            }
            catch (...)
            {
                RecordException(*Owner, std::current_exception());
            }
            return false;
        }
    }

    /**
     * @brief 启动共同 deadline timer。
     * @param Owner 协调器保活并使用的共享状态。
     * @return timer 设置和异步等待登记成功时返回 true；抛出时返回 false。
     */
    [[nodiscard]] inline auto StartDeadline(const std::shared_ptr<State>& Owner) noexcept
        -> bool
    {
        try
        {
            Owner->Timer.expires_at(Owner->Deadline);
            Owner->Timer.async_wait([Owner](const boost::system::error_code Error) noexcept
                                    { OnDeadline(Owner, Error); });
            return true;
        }
        catch (...)
        {
            RecordException(*Owner, std::current_exception());
            return false;
        }
    }

    /**
     * @brief 等待 deadline handler 完成并通过串行域 fence。
     * @param Owner 协调器保活并使用的共享状态。
     * @return handler 已真实退栈时返回 true；接收或 post 失败时返回 false。
     */
    [[nodiscard]] inline auto WaitForDeadlineRetirement(const std::shared_ptr<State>& Owner)
        -> Net::awaitable<bool>
    {
        while (!Owner->DeadlineFinished)
        {
            boost::system::error_code Error;
            const auto Event =
                co_await Owner->Events.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                RecordNativeError(*Owner, Error);
                co_return false;
            }
            if (Event == Signal::Deadline)
            {
                break;
            }
        }
        try
        {
            co_await Net::post(Owner->Serial, Net::use_awaitable);
            co_return true;
        }
        catch (...)
        {
            RecordException(*Owner, std::current_exception());
            co_return false;
        }
    }

    /**
     * @brief 在唯一串行域协调原操作和 deadline。
     * @param Owner 协调器保活并使用的共享状态。
     * @param Operation 按值移交的原 drain 协程。
     * @return 操作与 timer handler 均完成时返回等待结果；否则 Completed 为 false。
     * @details 超时仅取消，不计作物理排空完成。
     */
    [[nodiscard]] inline auto Run(const std::shared_ptr<State>& Owner, Net::awaitable<DrainOutcome> Operation)
        -> Net::awaitable<WaitResult>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (!StartDeadline(Owner))
        {
            co_return WaitResult{false, Owner->Outcome};
        }
        const bool Started = StartOperation(Owner, std::move(Operation));
        if (Started)
        {
            boost::system::error_code Error;
            const auto FirstEvent =
                co_await Owner->Events.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                RecordNativeError(*Owner, Error);
            }
            else if (FirstEvent == Signal::Deadline && Owner->TimedOut)
            {
                Owner->Cancellation.emit(Net::cancellation_type::all);
            }
        }
        bool DeadlineRetired = false;
        if (!Owner->DeadlineFinished)
        {
            DeadlineRetired = co_await WaitForDeadlineRetirement(Owner);
        }
        else
        {
            try
            {
                co_await Net::post(Owner->Serial, Net::use_awaitable);
                DeadlineRetired = true;
            }
            catch (...)
            {
                RecordException(*Owner, std::current_exception());
            }
        }
        if (!Started || !Owner->OperationFinished || !DeadlineRetired)
        {
            co_return WaitResult{false, Owner->Outcome};
        }
        co_return WaitResult{true, Owner->Outcome};
    }

    /**
     * @brief 在应用 RuntimeState 上有界等待 typed drain。
     * @param RequestValue 按值持有 RuntimeState、共同 deadline 与 typed drain 协程。
     * @return 原操作与 deadline 的完成状态及首个 typed failure；超时请求取消，不保证 drain 已完成。
     * @note 在途 completion 与失败运行时继续保活操作和 context。ContextPin 晚于 executor 与 timer 销毁；
     *       Completed 为真时 deadline handler 已经过同一 Serial fence 退栈。
     */
    [[nodiscard]] inline auto Await(Request RequestValue)
        -> Net::awaitable<WaitResult>
    {
        if (!RequestValue.RuntimePin || !RequestValue.RuntimePin->ControlContext)
        {
            co_return WaitResult{false, std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked})};
        }
        auto Owner = std::make_shared<State>(std::move(RequestValue.RuntimePin), RequestValue.Deadline);
        try
        {
            co_return co_await Net::co_spawn(Owner->Serial, Run(Owner, std::move(RequestValue.Operation)),
                                             Net::use_awaitable);
        }
        catch (...)
        {
            const auto ExceptionValue = std::current_exception();
            const auto Cause = FailureFromException(ExceptionValue);
            Owner->ContextPin->Fatal->Publish(ExceptionValue);
            co_return WaitResult{false, std::unexpected(Cause)};
        }
    }

} // namespace Prism::Application::Shutdown::ShutdownOperation
