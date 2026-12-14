/** @file Controller.hpp @brief 识别控制协调器的私有协程与清理实现。 */
#pragma once

#include <Prism/Runtime/Recognition/Config.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <cstdint>
#include <exception>
#include <limits>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Recognition
{
    class ProbeBuf;

    namespace detail
    {
        /**
         * @brief 判断错误是否表示取消。
         * @param Error 调用期间借用的错误码。
         * @return 映射为取消时为 true，否则为 false。
         */
        [[nodiscard]] auto IsCancellationError(const std::error_code& Error) noexcept
            -> bool;

        /**
         * @brief 判断填充失败时是否仍可检查伴随 EOF 收到的新字节。
         * @param Fill 同步借用的本次填充结果。
         * @param Buffer 同步借用的探测缓冲及其终态。
         * @return 填充为 I/O 错误、增加了字节且终态为 EOF 时为 true，否则为 false。
         */
        [[nodiscard]] auto HasBufferedEof(const ProbeFillResult& Fill, const ProbeBuf& Buffer) noexcept
            -> bool;

        /**
         * @brief 将取消错误对应的候选状态归一为 I/O 错误。
         * @tparam Result 提供 Error 和 Status 的候选结果类型。
         * @param[in,out] Candidate 同步借用并按需更新的候选结果。
         */
        template <typename Result>
        inline auto NormalizeCandidateStatus(Result& Candidate)
            -> void
        {
            if (IsCancellationError(Candidate.Error))
            {
                Candidate.Status = RecognitionStatus::IoError;
            }
        }

        /**
         * @brief 必要时请求取消和关闭载体，不等待 drain。
         * @param Transport 按值持有的载体，可为空。
         * @return 本次请求中的首个异常；无异常时为空。
         */
        auto RequestTransportCleanup(SharedIoTransport Transport)
            -> std::exception_ptr;

        /**
         * @brief 请求载体清理，并在需要时等待活动排空。
         * @param Transport 按值持有的载体，可为空。
         * @return 等待本轮清理结束后返回首个异常；无异常时为空。
         * @note 清理等待屏蔽协程取消；已关闭或关闭请求获受理时才等待 drain。
         */
        auto CleanupTransport(SharedIoTransport Transport)
            -> Net::awaitable<std::exception_ptr>;

        /**
         * @brief 清理操作结果中可用的载体。
         * @tparam T 操作结果类型；有 Transport 成员时清理该载体。
         * @param[in,out] Value 借用的操作结果；须保持有效直至协程结束。
         * @return 等待清理结束并返回首个异常；无载体或无异常时为空。
         */
        template <typename T>
        auto CleanupOperationValue(T& Value)
            -> Net::awaitable<std::exception_ptr>
        {
            if constexpr (requires { Value.Transport; })
            {
                co_return co_await CleanupTransport(std::move(Value.Transport));
            }
            co_return std::exception_ptr{};
        }

        /** @brief 单协程直接竞速的共享状态，防止定时器或取消通道迟到回调悬垂。 */
        struct DirectRaceState final
        {
            /** @brief 未登记在时间轮中的哨兵槽位值。 */
            static constexpr std::size_t InvalidWheelSlot = (std::numeric_limits<std::size_t>::max)();

            /** @brief 业务操作是否已结束。 */
            bool Finished{false};
            /** @brief 当前在 CoarseRecognitionWheel 中的槽位索引，便于 O(1) 移除。 */
            std::size_t WheelSlot{InvalidWheelSlot};
            /** @brief 先行触发的控制事件。 */
            std::optional<RecognitionControlEvent> Event;
            /** @brief 取消载体动作抛出的首个异常。 */
            std::exception_ptr CancelFailure;
            /** @brief 控制触发时立即中止底层载体的回调。 */
            RecognitionControl::CancelFn CancelTransport;

            auto Trigger(const RecognitionControlEvent Kind) noexcept
                -> void
            {
                if (Finished || Event)
                {
                    return;
                }
                Event = Kind;
                if (CancelTransport)
                {
                    try
                    {
                        CancelTransport();
                    }
                    catch (...)
                    {
                        if (!CancelFailure)
                        {
                            CancelFailure = std::current_exception();
                        }
                    }
                }
            }
        };

        /** @brief 每工作线程共享粗粒度识别超时轮（余量 >= 500ms 启用），消除 TLS 握手期每连接 steady_timer 取消投递。 */
        struct CoarseRecognitionWheel final
        {
            struct Entry final
            {
                RecognitionControl::Clock::time_point Deadline;
                std::weak_ptr<DirectRaceState> Target;
            };

            std::uintptr_t ContextTag{0U};
            std::optional<Net::steady_timer> Timer;
            std::vector<Entry> Entries;
            std::size_t ActiveCount{0U};
            bool Armed{false};

            auto OnTick(const boost::system::error_code Error) noexcept -> void
            {
                if (Error || !Armed)
                    return;
                const auto Now = RecognitionControl::Clock::now();
                std::size_t WriteIdx = 0U;
                for (std::size_t ReadIdx = 0U; ReadIdx < Entries.size(); ++ReadIdx)
                {
                    auto Target = Entries[ReadIdx].Target.lock();
                    if (!Target || Target->Finished)
                    {
                        if (Target)
                        {
                            Target->WheelSlot = DirectRaceState::InvalidWheelSlot;
                        }
                        continue;
                    }
                    if (Now >= Entries[ReadIdx].Deadline)
                    {
                        Target->WheelSlot = DirectRaceState::InvalidWheelSlot;
                        Target->Trigger(RecognitionControlEvent::TimedOut);
                        continue;
                    }
                    if (WriteIdx != ReadIdx)
                    {
                        Entries[WriteIdx] = std::move(Entries[ReadIdx]);
                    }
                    Target->WheelSlot = WriteIdx;
                    ++WriteIdx;
                }
                Entries.resize(WriteIdx);
                if (ActiveCount == 0U && Entries.empty())
                {
                    Armed = false;
                    Timer.reset();
                    return;
                }
                ScheduleTick();
            }

            auto ScheduleTick() -> void
            {
                if (!Timer || !Armed)
                    return;
                Timer->expires_after(std::chrono::milliseconds(250));
                Timer->async_wait([this](const boost::system::error_code Error) noexcept { OnTick(Error); });
            }

            [[nodiscard]] auto Register(const Net::any_io_executor& Executor,
                const RecognitionControl::Clock::time_point Deadline,
                const std::shared_ptr<DirectRaceState>& Target) -> bool
            {
                const auto Tag = reinterpret_cast<std::uintptr_t>(&Executor.context());
                if (ContextTag != Tag)
                {
                    if (ActiveCount != 0U)
                        return false;
                    Armed = false;
                    Timer.reset();
                    Entries.clear();
                    ContextTag = Tag;
                }
                Target->WheelSlot = Entries.size();
                Entries.push_back(Entry{Deadline, Target});
                ++ActiveCount;
                if (!Armed)
                {
                    Timer.emplace(Executor);
                    Armed = true;
                    ScheduleTick();
                }
                return true;
            }

            auto Unregister(DirectRaceState& Target) noexcept -> void
            {
                const auto Slot = Target.WheelSlot;
                Target.WheelSlot = DirectRaceState::InvalidWheelSlot;
                if (Slot < Entries.size())
                {
                    const auto Last = Entries.size() - 1U;
                    if (Slot != Last)
                    {
                        Entries[Slot] = std::move(Entries[Last]);
                        if (auto Moved = Entries[Slot].Target.lock())
                        {
                            Moved->WheelSlot = Slot;
                        }
                    }
                    Entries.pop_back();
                }
                if (ActiveCount == 0U)
                    return;
                --ActiveCount;
                if (ActiveCount == 0U)
                {
                    Armed = false;
                    Entries.clear();
                    Timer.reset();
                }
            }
        };

        [[nodiscard]] inline auto GetThreadRecognitionWheel() noexcept -> CoarseRecognitionWheel&
        {
            static thread_local CoarseRecognitionWheel Wheel{};
            return Wheel;
        }

        /**
         * @brief 协调操作和取消控制，必要时等待操作退休。
         * @tparam T 操作的结果类型。
         * @param Operation 按值接收的异步操作。
         * @param Request 按值接收的控制回调和有效截止时刻。
         * @return 等待操作完成或受控操作退休，返回操作值及控制事件。
         * @note 控制或操作异常时先等待退休并处理迟到结果，再向调用方传播异常。
         */
        template <typename T>
        [[nodiscard]] auto AwaitWithControl(Net::awaitable<T> Operation, ControlRaceRequest Request)
            -> Net::awaitable<ControlRaceResult<T>>
        {
            ControlRaceResult<T> Result;
            const bool HasDeadline = Request.Deadline != RecognitionControl::Clock::time_point::max();
            if (!Request.Control.CancelChannel && !HasDeadline)
            {
                Result.Value = co_await std::move(Operation);
                co_return Result;
            }
            const auto Executor = co_await Net::this_coro::executor;
            if (Request.Control.IsCancelled())
            {
                if (Request.Control.CancelTransport)
                    Request.Control.CancelTransport();
                Result.Event = RecognitionControlEvent::Cancelled;
                Result.Controlled = true;
                co_return Result;
            }
            const auto Now = HasDeadline ? RecognitionControl::Clock::now()
                                         : RecognitionControl::Clock::time_point{};
            if (HasDeadline && Now >= Request.Deadline)
            {
                if (Request.Control.CancelTransport)
                    Request.Control.CancelTransport();
                Result.Event = RecognitionControlEvent::TimedOut;
                Result.Controlled = true;
                co_return Result;
            }
            auto Race = std::make_shared<DirectRaceState>();
            Race->CancelTransport = Request.Control.CancelTransport;
            std::optional<Net::steady_timer> Timer;
            bool UsesWheel = false;
            if (HasDeadline)
            {
                if (Request.Deadline - Now >= std::chrono::milliseconds(500) &&
                    GetThreadRecognitionWheel().Register(Executor, Request.Deadline, Race))
                {
                    UsesWheel = true;
                }
                else
                {
                    Timer.emplace(Executor, Request.Deadline);
                    Timer->async_wait(
                        [Race](const boost::system::error_code Error)
                        {
                            if (!Error)
                                Race->Trigger(RecognitionControlEvent::TimedOut);
                        });
                }
            }
            if (Request.Control.CancelChannel)
            {
                Request.Control.CancelChannel->async_receive(
                    [Race](const boost::system::error_code Error)
                    {
                        if (Error != Net::error::operation_aborted)
                            Race->Trigger(RecognitionControlEvent::Cancelled);
                    });
            }
            std::optional<T> Output;
            std::exception_ptr Failure;
            try
            {
                Output.emplace(co_await std::move(Operation));
            }
            catch (...)
            {
                Failure = std::current_exception();
            }
            Race->Finished = true;
            if (UsesWheel)
                GetThreadRecognitionWheel().Unregister(*Race);
            else if (Timer)
                (void)Timer->cancel();
            if (Request.Control.CancelChannel)
                Request.Control.CancelChannel->cancel();
            if (Race->Event)
            {
                Result.Event = *Race->Event;
                Result.Controlled = true;
                Failure = Race->CancelFailure;
            }
            else if (!Failure && Request.Control.IsCancelled())
            {
                Result.Event = RecognitionControlEvent::Cancelled;
                Result.Controlled = true;
            }
            if (!Failure && Output)
            {
                try
                {
                    Result.Value = std::move(*Output);
                }
                catch (...)
                {
                    Failure = std::current_exception();
                }
            }
            if (Failure)
            {
                if (Output)
                    (void)co_await CleanupOperationValue(*Output);
                std::rethrow_exception(Failure);
            }
            co_return Result;
        }

        /**
         * @brief 调用已设置的载体取消回调。
         * @param Control 调用期间借用的控制配置。
         * @note 回调异常向调用方传播。
         */
        auto InvokeCancel(const RecognitionControl& Control)
            -> void;

        /**
         * @brief 同步检查载体层级是否包含目标载体。
         * @param Outer 调用期间借用的外层载体句柄。
         * @param Target 调用期间借用的目标载体句柄。
         * @return 层级中找到同一对象时为 true；空句柄或未找到时为 false。
         */
        [[nodiscard]] auto ContainsTransport(const SharedIoTransport& Outer,
            const SharedIoTransport& Target) noexcept
            -> bool;

        /** @brief 持有识别清理时需要处理的返回载体和入站载体。 */
        struct CleanupTransportsRequest
        {
            /** @brief 识别操作返回的载体。 */
            SharedIoTransport Returned;
            /** @brief 原始入站载体。 */
            SharedIoTransport Inbound;
        };

        /**
         * @brief 清理提交结果和入站载体，避免重复清理互为层级的载体。
         * @param Request 按值接收的两个共享载体。
         * @return 等待本轮清理结束后返回首个异常；无异常时为空。
         */
        auto CleanupTransports(CleanupTransportsRequest Request)
            -> Net::awaitable<std::exception_ptr>;

        /**
         * @brief 存在清理异常时重新抛出。
         * @param Failure 按值接收的异常指针；为空时不操作。
         */
        auto RethrowCleanupFailure(std::exception_ptr Failure)
            -> void;

        /** @brief 保存识别取消动作及其入站载体。 */
        struct ArmedCancellation final
        {
            /** @brief 先执行的调用方取消回调；可为空。 */
            RecognitionControl::CancelFn Cancel;
            /** @brief 取消时请求清理的共享入站载体；可为空。 */
            SharedIoTransport Inbound;

            /**
             * @brief 执行调用方取消并请求清理入站载体。
             * @note 两步均尝试执行；存在异常时重新抛出首个异常。
             */
            auto operator()()
                -> void;
        };

        /**
         * @brief 创建组合调用方取消与入站载体清理的回调。
         * @param Cancel 按值接收的调用方取消回调；可为空。
         * @param Inbound 同步借用并复制到回调中的共享入站载体；可为空。
         * @return 返回持有回调和载体的组合取消动作。
         */
        auto ArmCancellation(RecognitionControl::CancelFn Cancel, const SharedIoTransport& Inbound)
            -> RecognitionControl::CancelFn;

        /**
         * @brief 校验控制配置并安装载体取消和关闭回调。
         * @param[in,out] Control 调用期间借用并更新的控制配置。
         * @param Inbound 调用期间借用的入站载体句柄；安装的回调共享持有该载体。
         * @param Deadline 本次识别使用的有效截止时刻。
         * @return 配置可用时为 true；等待或取消配置不受支持时为 false。
         * @note 调用方的状态查询回调若抛出异常，会向外传播。
         */
        auto ArmControl(RecognitionControl& Control, const SharedIoTransport& Inbound,
            RecognitionControl::Clock::time_point Deadline)
            -> bool;

        /**
         * @brief 更新识别结果的状态、错误、污染和成功标志。
         * @param Request 按值接收的更新条件；结果指针须非空有效。
         * @note 取消错误会将状态归一为 I/O 错误并设置取消标志。
         */
        auto SetResultStatus(ResultStatusRequest Request)
            -> void;

        /**
         * @brief 保留预读及载体；回放失败时保留原 owner 和首因。
         * @param Result 按值接收的识别结果。
         * @param Buffer 同步借用的预读缓冲。
         * @param Inbound 共享持有的原始载体。
         * @return 带回放载体或原载体的结果。
         */
        [[nodiscard]] auto CompleteBufferResult(RecognizeResult Result, ProbeBuf& Buffer,
            const SharedIoTransport& Inbound)
            -> RecognizeResult;

        /**
         * @brief 保存预读并交付无载体的识别结果。
         * @param Result 按值接收的识别结果。
         * @param Buffer 同步借用的预读缓冲。
         * @return 清除载体后的结果。
         */
        [[nodiscard]] auto CompleteNoTransportResult(RecognizeResult Result, ProbeBuf& Buffer)
            -> RecognizeResult;

        /**
         * @brief 按控制事件更新识别结果。
         * @param[in,out] Result 同步借用并更新的识别结果。
         * @param Event 控制事件；取消映射为取消错误，其他事件映射为超时。
         */
        auto SetControlStatus(RecognizeResult& Result, RecognitionControlEvent Event)
            -> void;

    } // namespace detail
} // namespace Prism::Recognition
