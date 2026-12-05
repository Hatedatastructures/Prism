/**
 * @file ModeHelp.hpp
 * @brief ConfiguredModeTest.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Runtime/Recognition/ConfigMode.hpp>
#include <Prism/Runtime/Recognition/TrialMode.hpp>
#include <Prism/Runtime/Recognition/Profile.hpp>
#include <Prism/Runtime/Recognition/ProbeBuf.hpp>
#include <Prism/Contract/Ingress/Protocol.hpp>
#include <Prism/Runtime/Recognition/Pipeline.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/RecogWire.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace rec = Prism::Recognition;

    /** @brief 创建配置模式探测测试使用的有界预读池。 @return 新建的共享字节池。 */
    auto MakeConfiguredProbeBytePool()
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        return std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
    }

    /** @brief 描述一次脚本化读取返回的数据和错误。 */
    struct ReadStep
    {
        /** @brief 当前读取步骤尚未消费的数据。 */
        std::vector<std::byte> Data;
        /** @brief 读取该步骤时交付的错误。 */
        std::error_code Error{};
    };

    /** @brief 按预设步骤或挂起状态模拟配置识别的入站载体。 */
    class ScriptedTransport final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建脚本载体。
         * @param Executor 结果回调使用的执行器。
         */
        explicit ScriptedTransport(Net::any_io_executor Executor)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor))
        {
        }

        /**
         * @brief 使后续读取等待唤醒。
         */
        auto SetPending()
            -> void
        {
            Pending_ = true;
        }

        /**
         * @brief 向读取脚本追加步骤。
         * @param Data 按值接收的待读数据。
         * @param Error 读取该步骤时交付的错误。
         */
        auto Push(std::vector<std::byte> Data, std::error_code Error = {})
            -> void
        {
            Steps_.push_back(ReadStep{std::move(Data), Error});
        }

        /**
         * @brief 使后续取消请求返回 Blocked。
         */
        auto FailOnCancel()
            -> void
        {
            FailCancel_ = true;
        }

        /**
         * @brief 使后续关闭请求返回 Blocked。
         */
        auto FailOnClose()
            -> void
        {
            FailClose_ = true;
        }

        /**
         * @brief 查看读取请求大小记录。
         * @return 载体持有的记录引用，载体销毁后失效。
         */
        auto ReadRequests() const
            -> const std::vector<std::size_t> &
        {
            return ReadRequests_;
        }

        /**
         * @brief 查询写入调用次数。
         * @return 收到的写入次数。
         */
        auto Writes() const noexcept
            -> std::size_t
        {
            return Writes_;
        }

        /**
         * @brief 查询关闭调用次数。
         * @return 收到的关闭次数。
         */
        auto Closes() const noexcept
            -> std::size_t
        {
            return Closes_;
        }

        /**
         * @brief 查询取消调用次数。
         * @return 收到的取消次数。
         */
        auto Cancels() const noexcept
            -> std::size_t
        {
            return Cancels_;
        }

        /**
         * @brief 查询等待读取是否已成功唤醒。
         * @return 成功唤醒为 true，否则为 false。
         */
        auto ReadCompleted() const noexcept
            -> bool
        {
            return ReadCompleted_;
        }

        /**
         * @brief 获取结果回调使用的执行器。
         * @return 构造时指定的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 执行脚本读取，或等待关闭、取消唤醒。
         * @param Buffer 输出缓冲，调用方须保留至完成回调。
         * @param Handler 按值接收的结果回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ReadRequests_.push_back(Buffer.size());
            if (Pending_)
            {
                auto Self = std::static_pointer_cast<ScriptedTransport>(shared_from_this());
                ReadWake_.async_receive(
                    [Self, Buffer, Handler = std::move(Handler)](boost::system::error_code Error) mutable
                    { Self->ResumeRead(Buffer, std::move(Handler), std::move(Error)); });
                return;
            }
            CompleteRead(Buffer, std::move(Handler));
        }

        /**
         * @brief 记录写入并投递成功结果。
         * @param Buffer 待模拟写入的缓冲。
         * @param Handler 按值接收的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            ++Writes_;
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler),
                                                  Prism::IoResult{Buffer.size(), {}});
        }

        /**
         * @brief 模拟写端关闭。
         * @param Handler 按值接收的成功回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
        }

        /**
         * @brief 记录关闭并唤醒等待读取。
         * @return 启用故障注入时返回 Blocked，否则成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++Closes_;
            (void)ReadWake_.try_send(boost::system::error_code{});
            if (FailClose_)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            return {};
        }

        /**
         * @brief 记录取消并唤醒等待读取。
         * @return 启用故障注入时返回 Blocked，否则成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            ++Cancels_;
            Canceled_ = true;
            (void)ReadWake_.try_send(boost::system::error_code{});
            if (FailCancel_)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            return {};
        }

        /**
         * @brief 查询是否尚未关闭。
         * @return 未收到关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Closes_ == 0;
        }

    private:
        /**
         * @brief 处理等待读取的唤醒。
         * @param Buffer 等待期间借用的输出缓冲。
         * @param Handler 按值接收的结果回调。
         * @param Error 等待本身的错误。
         * @note 等待出错或已取消时投递相应错误。
         */
        auto ResumeRead(std::span<std::byte> Buffer, Completion Handler,
                        boost::system::error_code Error)
            -> void
        {
            if (Error)
            {
                Prism::IoCarrier::PostResult(
                    Executor_, std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(static_cast<std::error_code>(Error))});
                return;
            }
            ReadCompleted_ = true;
            if (Canceled_)
            {
                Prism::IoCarrier::PostResult(
                    Executor_, std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))});
                return;
            }
            CompleteRead(Buffer, std::move(Handler));
        }

        /**
         * @brief 消费脚本步骤并投递读取结果。
         * @param Buffer 本次写入的输出缓冲。
         * @param Handler 按值接收的结果回调。
         */
        auto CompleteRead(std::span<std::byte> Buffer, Completion Handler)
            -> void
        {
            if (Steps_.empty())
            {
                Prism::IoCarrier::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
                return;
            }
            auto &Step = Steps_.front();
            const auto Count = (std::min)(Buffer.size(), Step.Data.size());
            std::copy_n(Step.Data.begin(), static_cast<std::ptrdiff_t>(Count), Buffer.begin());
            Step.Data.erase(Step.Data.begin(), Step.Data.begin() + static_cast<std::ptrdiff_t>(Count));
            auto Failure = Prism::Fault::FromNative(Step.Error);
            if (Step.Data.empty())
            {
                Steps_.pop_front();
            }
            Prism::IoCarrier::PostResult(
                Executor_, std::move(Handler), Prism::IoResult{Count, std::move(Failure)});
        }

        /** @brief 结果回调使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 唤醒挂起读取的通道。 */
        boost::asio::experimental::channel<void(boost::system::error_code)> ReadWake_{Executor_, 1};
        /** @brief 尚未完成的读取步骤。 */
        std::deque<ReadStep> Steps_;
        /** @brief 读取调用的缓冲长度记录。 */
        std::vector<std::size_t> ReadRequests_;
        /** @brief 收到的写入次数。 */
        std::size_t Writes_{0};
        /** @brief 收到的关闭次数。 */
        std::size_t Closes_{0};
        /** @brief 收到的取消次数。 */
        std::size_t Cancels_{0};
        /** @brief 读取是否进入等待。 */
        bool Pending_{false};
        /** @brief 是否已收到取消。 */
        bool Canceled_{false};
        /** @brief 等待读取是否已成功唤醒。 */
        bool ReadCompleted_{false};
        /** @brief 取消请求是否注入失败。 */
        bool FailCancel_{false};
        /** @brief 关闭请求是否注入失败。 */
        bool FailClose_{false};
    };

    /** @brief 记录配置识别候选的调用次数和测试行为。 */
    struct Calls
    {
        /** @brief 检查调用次数。 */
        std::size_t Inspect{0};
        /** @brief 准备调用次数。 */
        std::size_t Prepare{0};
        /** @brief 提交调用次数。 */
        std::size_t Commit{0};
        /** @brief 提交时是否返回空载体。 */
        bool ReturnEmptyOnCommit{false};
        /** @brief 提交时是否读取一个回放字节。 */
        bool ConsumeCommitReplay{false};
        /** @brief 可替代入站载体的提交结果。 */
        Prism::SharedIoCarrier ReturnedTransport{};
        /** @brief 可选的提交等待通道。 */
        std::shared_ptr<boost::asio::experimental::channel<void(boost::system::error_code)>> CommitGate{};
        /** @brief 通知已进入提交等待的可选通道。 */
        std::shared_ptr<boost::asio::experimental::channel<void(boost::system::error_code)>> CommitEntered{};
        /** @brief 提交是否等待通道。 */
        bool PendingCommit{false};
        /** @brief 准备回调是否已执行至返回前。 */
        bool PrepareCompleted{false};
        /** @brief 提交回调是否已执行至返回前。 */
        bool CommitCompleted{false};
        /** @brief 可选标志；准备回调执行时设为真。 */
        std::shared_ptr<bool> CancelAfterPrepare{};
        /** @brief 可选标志；提交回调执行时设为真。 */
        std::shared_ptr<bool> CancelAfterCommit{};
        /** @brief 提交回调是否曾收到非空准备状态。 */
        bool CommitSawPreparedState{false};
    };

    /**
     * @brief 复制整数列表为字节向量。
     * @param Values 待转换的字节值。
     * @return 按原顺序转换的字节。
     */
    auto Bytes(std::initializer_list<std::uint8_t> Values)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result;
        Result.reserve(Values.size());
        for (const auto Value : Values)
        {
            Result.push_back(static_cast<std::byte>(Value));
        }
        return Result;
    }

    /** @brief 提供配置识别测试的候选结果、路由和预算。 */
    struct ConfiguredProfileRequest
    {
        /** @brief 共享的候选调用状态。 */
        std::shared_ptr<Calls> State;
        /** @brief 准备回调返回的预设结果。 */
        rec::PrepareResult Prepare;
        /** @brief 提交回调使用的预设结果。 */
        rec::CommitResult Commit;
        /** @brief 检查候选所需的最小字节数。 */
        std::size_t MinimumBytes{3};
        /** @brief 保存的超时值；当前配置构造未读取。 */
        std::chrono::milliseconds Timeout{250};
        /** @brief 测试配置使用的路由绑定。 */
        std::vector<rec::RouteBinding> Routes;
        /** @brief 预读字节预算。 */
        std::size_t MaxProbeBytes{32};
        /** @brief 候选声明的协议类型。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Vless};
        /** @brief 候选识别类型。 */
        rec::CandidateKind Kind{rec::CandidateKind::Opaque};
        /** @brief 识别模式。 */
        rec::RecognitionMode Mode{rec::RecognitionMode::Configured};
        /** @brief 候选是否使用可用预读窗口。 */
        bool UseAvailableWindow{false};
    };

    /** @brief 持有配置化提交脚本和结果；每次调用接管本次 replay 与 prepared state。 */
    struct ConfiguredCommitOperation final
    {
        /** @brief 供提交脚本共享的调用状态。 */
        std::shared_ptr<Calls> State;
        /** @brief 可按脚本调整后返回的提交结果。 */
        rec::CommitResult CommitResult;

        /**
         * @brief 按脚本提交候选并选择返回载体。
         * @param Context 按值接收的提交上下文。
         * @return 等待可选门和配置的读取后返回结果；等待错误以异常传播。
         * @note 调用方须保活本操作对象直至协程结束。
         */
        auto operator()(rec::CommitContext Context)
            -> Net::awaitable<rec::CommitResult>
        {
            ++State->Commit;
            State->CommitSawPreparedState = State->CommitSawPreparedState ||
                                            static_cast<bool>(Context.PreparedState);
            if (State->CancelAfterCommit)
            {
                *State->CancelAfterCommit = true;
            }
            if (State->PendingCommit && State->CommitGate)
            {
                if (State->CommitEntered)
                {
                    (void)State->CommitEntered->try_send(boost::system::error_code{});
                }
                co_await State->CommitGate->async_receive(Net::use_awaitable);
            }
            if (State->ConsumeCommitReplay && Context.Inbound)
            {
                std::array<std::byte, 1> Prefix{};
                (void)co_await Context.Inbound->ReadSome(Prefix);
                auto Consumed = CommitResult;
                if (State->ReturnedTransport)
                {
                    Consumed.Transport = State->ReturnedTransport;
                }
                else
                {
                    Consumed.Transport = std::move(Context.Inbound);
                }
                State->CommitCompleted = true;
                co_return Consumed;
            }
            auto Result = CommitResult;
            if (State->ReturnEmptyOnCommit)
            {
                Result.Transport.reset();
                State->CommitCompleted = true;
                co_return Result;
            }
            if (!Result.Transport)
            {
                if (State->ReturnedTransport)
                {
                    Result.Transport = State->ReturnedTransport;
                }
                else
                {
                    Result.Transport = std::move(Context.Inbound);
                }
            }
            State->CommitCompleted = true;
            co_return Result;
        }
    };

    /**
     * @brief 编译配置模式测试使用的单候选配置。
     * @param Request 按值接收的候选结果、路由和预算。
     * @return 编译成功时返回共享配置，失败时返回空句柄。
     * @note 编译失败还会触发测试断言。
     */
    auto MakeConfiguredProfile(ConfiguredProfileRequest Request)
        -> rec::SharedProfile
    {
        const auto State = std::move(Request.State);
        auto PrepareResult = std::move(Request.Prepare);
        auto CommitResult = std::move(Request.Commit);
        const auto MinimumBytes = Request.MinimumBytes;
        rec::ProfileSpec Spec;
        Spec.Mode = Request.Mode;
        Spec.ConfiguredCandidate = rec::InvalidCandidate;
        if (Request.Mode == rec::RecognitionMode::Configured)
        {
            Spec.ConfiguredCandidate = rec::CandidateId{7};
        }
        Spec.Budget.MaxProbeBytes = Request.MaxProbeBytes;
        Spec.Budget.Timeout = Request.Timeout;
        Spec.Routes = std::move(Request.Routes);

        rec::CandidateSpec Candidate;
        Candidate.Id = 7;
        Candidate.Name = "configured";
        Candidate.Protocol = Request.Protocol;
        Candidate.Kind = Request.Kind;
        if (Request.Kind == rec::CandidateKind::TlsCarrier)
        {
            Candidate.Scheme = "native";
        }
        Candidate.RequiresAuthentication = true;
        Candidate.FirstBytes = {0xA1};
        Candidate.UseAvailableWindow = Request.UseAvailableWindow;
        Candidate.MinimumBytes = MinimumBytes;
        Candidate.Inspect = [State, MinimumBytes](const rec::ProbeSnapshot &Snapshot)
        {
            ++State->Inspect;
            if (Snapshot.Size() < MinimumBytes)
            {
                return rec::MatchState::NeedMore;
            }
            return rec::MatchState::Structural;
        };
        Candidate.Prepare = [State, PrepareResult](rec::PrepareContext) mutable -> Net::awaitable<rec::PrepareResult>
        {
            ++State->Prepare;
            if (State->CancelAfterPrepare)
            {
                *State->CancelAfterPrepare = true;
            }
            State->PrepareCompleted = true;
            co_return PrepareResult;
        };
        Candidate.Commit = ConfiguredCommitOperation{State, CommitResult};
        Spec.Candidates.push_back(std::move(Candidate));

        const auto Compiled = rec::Profile::Compile(std::move(Spec));
        EXPECT_TRUE(Compiled.has_value());
        if (!Compiled)
        {
            return rec::SharedProfile{};
        }
        return Compiled.value();
    }

    /**
     * @brief 启动测试协程并运行事件循环。
     * @tparam Factory 创建协程的可调用类型。
     * @param Io 用于驱动协程的事件循环。
     * @param FactoryFn 按值接收的协程工厂。
     * @note run 返回后重新抛出协程异常。
     */
    template <typename Factory>
    auto RunCoro(Net::io_context &Io, Factory FactoryFn)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, FactoryFn(), [&](std::exception_ptr Error)
                      {
                          Failure = Error;
                      });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 构造接受的准备结果。
     * @param Candidate 结果关联的候选标识。
     * @return 带测试准备状态的接受结果。
     */
    auto AcceptedPrepare(rec::CandidateId Candidate)
        -> rec::PrepareResult
    {
        rec::PrepareResult Result;
        Result.Candidate = Candidate;
        Result.Status = rec::RecognitionStatus::Accepted;
        Result.PreparedState = std::make_shared<std::uint8_t>(static_cast<std::uint8_t>(Candidate));
        return Result;
    }

    /**
     * @brief 构造接受的提交结果。
     * @param Candidate 结果关联的候选标识。
     * @return 关联该候选的接受结果。
     */
    auto AcceptedCommit(rec::CandidateId Candidate)
        -> rec::CommitResult
    {
        rec::CommitResult Result;
        Result.Candidate = Candidate;
        Result.Status = rec::RecognitionStatus::Accepted;
        return Result;
    }

    /**
     * @brief 等待定时器后返回控制事件。
     * @param Delay 定时延迟。
     * @param Event 到期后返回的事件。
     * @param Calls 调用方持有的非空计数器句柄，须保持至协程结束。
     * @return 定时成功后返回事件；等待错误以异常传播。
     */
    auto WaitForEvent(std::chrono::milliseconds Delay, rec::RecognitionControlEvent Event,
                      const std::shared_ptr<std::size_t> &Calls)
        -> Net::awaitable<rec::RecognitionControlEvent>
    {
        ++*Calls;
        const auto Executor = co_await Net::this_coro::executor;
        Net::steady_timer Timer(Executor);
        Timer.expires_after(Delay);
        co_await Timer.async_wait(Net::use_awaitable);
        co_return Event;
    }


































} // namespace
