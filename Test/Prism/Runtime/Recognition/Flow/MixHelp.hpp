/**
 * @file MixHelp.hpp
 * @brief MixedTrialModeTest.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

/**
 * @brief MixedTrial 识别协调器测试
 */

#include <Prism/Application/Composition/Recognition/Transport/TlsFactory.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>
#include <Prism/Runtime/Recognition/Profile/Types.hpp>
#include <Prism/Runtime/Recognition/Trial/Mode.hpp>
#include <Prism/Runtime/Recognition/Trial/Types.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/RecogWire.hpp>
#include <utility>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    namespace rec = Prism::Recognition;

    /** @brief 创建混合试探测试使用的有界预读池。 @return 新建的共享字节池。 */
    auto MakeMixedTrialProbeBytePool()
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        return std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
    }

    /** @brief 描述一次脚本化读取返回的数据和错误。 */
    struct ReadStep
    {
        /** @brief 当前读取步骤尚未消费的数据。 */
        std::vector<std::byte> Data;
        /** @brief 读取本步骤时交付的错误。 */
        std::error_code Error{};
    };

    /** @brief 按预设步骤或挂起状态模拟混合识别的入站载体。 */
    class ScriptedTransport final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 创建脚本载体。
         * @param Executor 结果回调使用的执行器。
         */
        explicit ScriptedTransport(Net::any_io_executor Executor)
            : Prism::IoTransport(Executor), Executor_(std::move(Executor))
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
         * @brief 查看读取请求大小记录。
         * @return 载体持有的记录引用，载体销毁后失效。
         */
        auto ReadRequests() const
            -> const std::vector<std::size_t>&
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
         * @brief 查询等待的读取是否已被成功唤醒。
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
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{Buffer.size(), {}});
        }

        /**
         * @brief 模拟写端关闭。
         * @param Handler 按值接收的成功回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
        }

        /**
         * @brief 记录关闭并唤醒等待读取。
         * @return 总是成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++Closes_;
            (void)ReadWake_.try_send(boost::system::error_code{});
            return {};
        }

        /**
         * @brief 记录取消并唤醒等待读取。
         * @return 总是成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            ++Cancels_;
            Canceled_ = true;
            (void)ReadWake_.try_send(boost::system::error_code{});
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
        auto ResumeRead(std::span<std::byte> Buffer, Completion Handler, boost::system::error_code Error)
            -> void
        {
            if (Error)
            {
                Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(static_cast<std::error_code>(Error))});
                return;
            }
            ReadCompleted_ = true;
            if (Canceled_)
            {
                Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                    Prism::IoResult{0,
                        Prism::Fault::FromNative(std::make_error_code(std::errc::operation_canceled))});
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
                Prism::IoTransport::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
                return;
            }
            auto& Step = Steps_.front();
            const auto Count = (std::min)(Buffer.size(), Step.Data.size());
            std::copy_n(Step.Data.begin(), static_cast<std::ptrdiff_t>(Count), Buffer.begin());
            Step.Data.erase(Step.Data.begin(), Step.Data.begin() + static_cast<std::ptrdiff_t>(Count));
            auto Failure = Prism::Fault::FromNative(Step.Error);
            if (Step.Data.empty())
            {
                Steps_.pop_front();
            }
            Prism::IoTransport::PostResult(Executor_, std::move(Handler),
                Prism::IoResult{Count, std::move(Failure)});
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
    };

    /** @brief 记录混合识别候选的检查、准备和提交状态。 */
    struct CandidateState
    {
        /** @brief 候选标识。 */
        rec::CandidateId Id{rec::InvalidCandidate};
        /** @brief 检查调用次数。 */
        std::size_t Inspect{0};
        /** @brief 准备调用次数。 */
        std::size_t Prepare{0};
        /** @brief 提交调用次数。 */
        std::size_t Commit{0};
        /** @brief 检查达到最小长度时是否报告结构匹配。 */
        bool Structural{true};
        /** @brief 创建测试状态时使用的认证标志。 */
        bool Authenticated{false};
        /** @brief 准备结果中的污染标志。 */
        bool Polluted{false};
        /** @brief 候选是否配置为回退候选。 */
        bool Fallback{false};
        /** @brief 提交时是否从入站载体读取一个字节。 */
        bool ReadOnCommit{false};
        /** @brief 提交时是否返回空载体。 */
        bool ReturnEmptyOnCommit{false};
        /** @brief 提交返回前是否取消并关闭结果载体。 */
        bool CloseReturnedTransportBeforeReturn{false};
        /** @brief 可替代入站载体的提交结果。 */
        Prism::SharedIoTransport ReturnedTransport{};
        /** @brief 可选的准备或提交等待通道。 */
        std::shared_ptr<boost::asio::experimental::channel<void(boost::system::error_code)>> Gate{};
        /** @brief 准备阶段是否等待通道。 */
        bool PendingPrepare{false};
        /** @brief 提交阶段是否等待通道。 */
        bool PendingCommit{false};
        /** @brief 检查阶段覆盖默认最小长度的值，零表示使用默认值。 */
        std::size_t InspectMinimum{0};
        /** @brief 候选声明的最小长度，零表示使用默认值。 */
        std::size_t CandidateMinimum{0};
        /** @brief 准备逻辑是否已走到返回前。 */
        bool PrepareCompleted{false};
        /** @brief 提交逻辑是否已通过等待阶段。 */
        bool CommitCompleted{false};
        /** @brief 首个候选用于测试配置的超时。 */
        std::chrono::milliseconds ProfileTimeout{250};
        /** @brief 准备结果使用的状态。 */
        rec::RecognitionStatus PrepareStatus{rec::RecognitionStatus::NoMatch};
        /** @brief 准备结果使用的错误。 */
        std::error_code PrepareError{};
        /** @brief 准备阶段要求更多数据的最小长度，零表示不检查。 */
        std::size_t PrepareMinimum{0};
        /** @brief 提交结果使用的状态。 */
        rec::RecognitionStatus CommitStatus{rec::RecognitionStatus::Accepted};
        /** @brief 提交结果使用的错误。 */
        std::error_code CommitError{};
        /** @brief 候选声明的协议类型。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Vless};
        /** @brief 候选识别类型。 */
        rec::CandidateKind Kind{rec::CandidateKind::Opaque};
        /** @brief 可选优先级；缺省使用候选编号。 */
        std::optional<std::uint16_t> Priority{};
        /** @brief 可选首字节；缺省使用测试默认值。 */
        std::optional<std::uint8_t> FirstByte{};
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

    /**
     * @brief 等待定时器后返回控制事件。
     * @param Delay 定时延迟。
     * @param Event 到期后返回的事件。
     * @param Calls 调用方持有的非空计数器句柄，须保持至协程结束。
     * @return 定时成功后返回事件；等待错误以异常传播。
     */
    auto WaitForEvent(std::chrono::milliseconds Delay, rec::RecognitionControlEvent Event,
        const std::shared_ptr<std::size_t>& Calls)
        -> Net::awaitable<rec::RecognitionControlEvent>
    {
        ++*Calls;
        const auto Executor = co_await Net::this_coro::executor;
        Net::steady_timer Timer(Executor);
        Timer.expires_after(Delay);
        co_await Timer.async_wait(Net::use_awaitable);
        co_return Event;
    }

    /** @brief 保存识别控制事件等待的延迟和计数器。 */
    struct WaitSourceRequest
    {
        /** @brief 等待事件的定时延迟。 */
        std::chrono::milliseconds Delay;
        /** @brief 等待成功后返回的事件。 */
        rec::RecognitionControlEvent Event;
        /** @brief 记录等待调用次数的共享计数器。 */
        std::shared_ptr<std::size_t> Calls;
        /** @brief 记录等待完成或抛错次数的共享计数器。 */
        std::shared_ptr<std::size_t> Completed;
    };

    /**
     * @brief 等待定时器并记录完成或异常。
     * @param Request 按值接收的事件、延迟和计数器。
     * @return 定时成功后返回事件；等待错误计数后继续抛出。
     */
    auto WaitForEventWithAck(WaitSourceRequest Request)
        -> Net::awaitable<rec::RecognitionControlEvent>
    {
        ++*Request.Calls;
        const auto Executor = co_await Net::this_coro::executor;
        Net::steady_timer Timer(Executor);
        Timer.expires_after(Request.Delay);
        try
        {
            co_await Timer.async_wait(Net::use_awaitable);
        }
        catch (...)
        {
            ++*Request.Completed;
            throw;
        }
        ++*Request.Completed;
        co_return Request.Event;
    }

    /** @brief 配置混合识别测试的候选、路由和预算。 */
    struct MixedProfileOptions final
    {
        /** @brief 用于生成测试候选的状态。 */
        std::vector<std::shared_ptr<CandidateState>> States;
        /** @brief 配置允许的最大密码试探次数。 */
        std::uint16_t MaxCryptoTrials{8};
        /** @brief 候选与检查默认使用的最小字节数。 */
        std::size_t MinimumBytes{2};
        /** @brief 交给配置的路由绑定。 */
        std::vector<rec::RouteBinding> Routes;
        /** @brief 预读字节预算。 */
        std::size_t MaxProbeBytes{32};
        /** @brief 默认候选标识。 */
        rec::CandidateId DefaultCandidate{rec::InvalidCandidate};
        /** @brief 识别模式。 */
        rec::RecognitionMode Mode{rec::RecognitionMode::MixedTrial};
        /** @brief 是否对配置编译成功作测试断言。 */
        bool ExpectCompile{true};
    };

    /**
     * @brief 按状态和前缀检查候选。
     * @param State 同步借用的非空候选状态。
     * @param MinimumBytes 状态未覆盖时使用的最小字节数。
     * @param Snapshot 同步借用的预读快照。
     * @return TLS 首字节不符时拒绝；字节不足时要求更多，否则按结构标志匹配或拒绝。
     */
    auto InspectCandidate(const std::shared_ptr<CandidateState>& State, const std::size_t MinimumBytes,
        const rec::ProbeSnapshot& Snapshot)
        -> rec::MatchState
    {
        ++State->Inspect;
        if (State->Kind == rec::CandidateKind::TlsCarrier)
        {
            const auto Data = Snapshot.Data();
            if (Data.empty() || std::to_integer<std::uint8_t>(Data.front()) != 0x16)
            {
                return rec::MatchState::Rejected;
            }
        }
        auto Required = State->InspectMinimum;
        if (Required == 0)
        {
            Required = MinimumBytes;
        }
        if (Snapshot.Size() < Required)
        {
            return rec::MatchState::NeedMore;
        }
        rec::MatchState Result;
        if (State->Structural)
        {
            Result = rec::MatchState::Structural;
        }
        else
        {
            Result = rec::MatchState::Rejected;
        }
        return Result;
    }

    /**
     * @brief 按脚本准备候选。
     * @param State 调用方持有的状态句柄，须保持至协程结束。
     * @param Context 按值接收的准备上下文。
     * @return 等待可选门后返回脚本状态；字节不足时标记需要更多数据，等待错误以异常传播。
     */
    auto PrepareCandidate(const std::shared_ptr<CandidateState>& State, rec::PrepareContext Context)
        -> Net::awaitable<rec::PrepareResult>
    {
        ++State->Prepare;
        if (State->PendingPrepare && State->Gate)
        {
            co_await State->Gate->async_receive(Net::use_awaitable);
        }
        rec::PrepareResult Result;
        Result.Candidate = Context.Candidate;
        Result.Status = State->PrepareStatus;
        Result.Error = State->PrepareError;
        Result.Polluted = State->Polluted;
        if (State->PrepareMinimum != 0 && Context.Snapshot.Size() < State->PrepareMinimum)
        {
            Result.Status = rec::RecognitionStatus::NoMatch;
            Result.NeedMore = true;
        }
        State->PrepareCompleted = true;
        co_return Result;
    }

    /**
     * @brief 按脚本提交候选和选择返回载体。
     * @param State 调用方持有的状态句柄，须保持至协程结束。
     * @param Context 按值接收的提交上下文。
     * @return 等待可选门和配置的读取后返回提交结果；等待错误以异常传播。
     */
    auto CommitCandidate(const std::shared_ptr<CandidateState>& State, rec::CommitContext Context)
        -> Net::awaitable<rec::CommitResult>
    {
        ++State->Commit;
        rec::CommitResult Result;
        Result.Candidate = Context.Candidate;
        Result.Status = State->CommitStatus;
        Result.Error = State->CommitError;
        if (State->PendingCommit && State->Gate)
        {
            co_await State->Gate->async_receive(Net::use_awaitable);
        }
        State->CommitCompleted = true;
        if (State->ReadOnCommit && Context.Inbound)
        {
            std::array<std::byte, 1> Prefix{};
            (void)co_await Context.Inbound->ReadSome(Prefix);
        }
        if (State->ReturnEmptyOnCommit)
        {
            Result.Transport.reset();
        }
        else if (State->ReturnedTransport)
        {
            Result.Transport = State->ReturnedTransport;
        }
        else
        {
            Result.Transport = std::move(Context.Inbound);
        }
        if (State->CloseReturnedTransportBeforeReturn && Result.Transport)
        {
            Result.Transport->Cancel();
            Result.Transport->Close();
        }
        co_return Result;
    }

    /**
     * @brief 从状态构造测试候选及其回调。
     * @param State 同步借用的状态句柄；生成的回调复制共享句柄。
     * @param MinimumBytes 候选和检查默认使用的最小字节数。
     * @return 包含检查、准备和提交回调的候选规格。
     */
    auto MakeCandidate(const std::shared_ptr<CandidateState>& State, const std::size_t MinimumBytes)
        -> rec::CandidateSpec
    {
        rec::CandidateSpec Candidate;
        Candidate.Id = State->Id;
        Candidate.Name = "candidate-" + std::to_string(State->Id);
        Candidate.Protocol = State->Protocol;
        Candidate.Kind = State->Kind;
        if (State->Kind == rec::CandidateKind::TlsCarrier)
        {
            Candidate.Scheme = "native";
        }
        Candidate.RequiresAuthentication = true;
        Candidate.Priority = State->Priority.value_or(State->Id);
        if (!State->Fallback)
        {
            Candidate.FirstBytes = {State->FirstByte.value_or(0xB2)};
        }
        Candidate.Fallback = State->Fallback;
        std::size_t CandidateMinimum;
        if (State->CandidateMinimum == 0)
        {
            CandidateMinimum = MinimumBytes;
        }
        else
        {
            CandidateMinimum = State->CandidateMinimum;
        }
        Candidate.MinimumBytes = CandidateMinimum;
        Candidate.Inspect = [State, MinimumBytes](const rec::ProbeSnapshot& Snapshot)
        { return InspectCandidate(State, MinimumBytes, Snapshot); };
        Candidate.Prepare = [State](rec::PrepareContext Context)
        { return PrepareCandidate(State, std::move(Context)); };
        Candidate.Commit = [State](rec::CommitContext Context)
        { return CommitCandidate(State, std::move(Context)); };
        return Candidate;
    }

    /**
     * @brief 编译混合识别测试配置。
     * @param Options 按值接收的候选、路由及预算。
     * @return 编译成功时返回共享配置，失败时返回空句柄。
     * @note ExpectCompile 为真时断言编译成功。
     */
    auto MakeMixedProfile(MixedProfileOptions Options)
        -> rec::SharedProfile
    {
        rec::ProfileSpec Spec;
        Spec.Mode = Options.Mode;
        Spec.Budget.MaxProbeBytes = Options.MaxProbeBytes;
        Spec.Budget.MaxCandidates = 16;
        Spec.Budget.MaxCryptoTrials = Options.MaxCryptoTrials;
        Spec.Budget.Timeout = std::chrono::milliseconds(250);
        if (!Options.States.empty())
        {
            Spec.Budget.Timeout = Options.States.front()->ProfileTimeout;
        }
        Spec.DefaultCandidate = Options.DefaultCandidate;
        Spec.Routes = std::move(Options.Routes);
        for (const auto& State : Options.States)
        {
            Spec.Candidates.push_back(MakeCandidate(State, Options.MinimumBytes));
        }
        const auto Compiled = rec::Profile::Compile(std::move(Spec));
        if (Options.ExpectCompile)
        {
            EXPECT_TRUE(Compiled.has_value());
        }
        if (!Compiled)
        {
            return rec::SharedProfile{};
        }
        return Compiled.value();
    }

    /**
     * @brief 用默认预算编译候选列表。
     * @param States 同步借用并复制的候选状态列表。
     * @return 编译成功时返回共享配置，失败时返回空句柄。
     */
    auto MakeMixedProfile(std::initializer_list<std::shared_ptr<CandidateState>> States)
        -> rec::SharedProfile
    {
        return MakeMixedProfile(MixedProfileOptions{std::vector<std::shared_ptr<CandidateState>>(States)});
    }

    /**
     * @brief 启动测试协程并运行事件循环至完成回调停止循环。
     * @tparam Factory 创建协程的可调用类型。
     * @param Io 用于驱动协程的事件循环。
     * @param FactoryFn 按值接收的协程工厂。
     * @note 完成回调停止 Io；协程异常在 run 返回后重新抛出。
     */
    template <typename Factory>
    auto RunCoro(Net::io_context& Io, Factory FactoryFn)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, FactoryFn(),
            [&](std::exception_ptr Error)
            {
                Failure = Error;
                Io.stop();
            });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 创建指定候选的测试状态。
     * @param Id 候选标识。
     * @param Authenticated 是否将准备结果设为接受。
     * @return 新建的共享候选状态。
     */
    auto MakeState(rec::CandidateId Id, bool Authenticated = false)
        -> std::shared_ptr<CandidateState>
    {
        auto State = std::make_shared<CandidateState>();
        State->Id = Id;
        State->Authenticated = Authenticated;
        State->PrepareStatus = rec::RecognitionStatus::NoMatch;
        if (Authenticated)
        {
            State->PrepareStatus = rec::RecognitionStatus::Accepted;
        }
        return State;
    }

} // namespace
