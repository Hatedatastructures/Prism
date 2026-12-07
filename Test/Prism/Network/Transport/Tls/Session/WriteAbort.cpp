/** @file WriteAbort.cpp @brief 真实 TLS fallback 写入取消的受控探针。 */
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include "../../Adapter/CancelSock.hpp"
#include "../Alloc/AbortLog.hpp"
#include "../Alloc/AbortState.hpp"
#include "TlsData.hpp"
#include "TlsFixture.hpp"

namespace
{
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 保持探针事件循环运行的工作守卫类型。 */
    using WorkGuard = Net::executor_work_guard<Net::io_context::executor_type>;

    AbortState::AbortState(const WriteMode ModeValue)
        : Worker(Net::any_io_executor(Io.get_executor())), Returned(Worker, 1), Deadline(Worker),
          Mode(ModeValue)
    {
        auto Sockets = Cost::ConnectLoopback(Worker);
        ServerLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(Sockets.Server));
        Gate = std::make_shared<GatedSocket>(ServerLeaf);
        if (!Gate->EnableWriteProbe(Worker))
            throw std::runtime_error("write probe requires the same strand as the socket");
        PeerLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(Sockets.Peer));
        Server =
            std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(Gate), Contexts.Server);
        Peer = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(PeerLeaf),
            Contexts.Client);
        // 仅控制测试协商偏好；握手后仍逐端核验实际套件。
        bssl::SSL_set_aes_hw_override_for_testing(Server->native_handle(), true);
        bssl::SSL_set_aes_hw_override_for_testing(Peer->native_handle(), true);
        if (SSL_set1_host(Peer->native_handle(), "localhost") != 1)
            throw std::runtime_error("could not set TLS peer hostname");
        if (Server->get_executor() != Net::any_io_executor(Worker) ||
            Peer->get_executor() != Net::any_io_executor(Worker))
            throw std::runtime_error("TLS streams did not retain the probe strand");
    }

    auto AbortState::CloseServer() noexcept
        -> void
    {
        if (ServerCloseAttempted)
            return;
        ServerCloseAttempted = true;
        try
        {
            ServerClose = Gate->Close();
        }
        catch (...)
        {
            if (!CleanupError)
                CleanupError = std::current_exception();
        }
    }

    auto AbortState::ClosePeer() noexcept
        -> void
    {
        if (PeerCloseAttempted)
            return;
        PeerCloseAttempted = true;
        try
        {
            PeerClose = PeerLeaf->Close();
        }
        catch (...)
        {
            if (!CleanupError)
                CleanupError = std::current_exception();
        }
    }

    auto AbortState::Timeout(const boost::system::error_code Error)
        -> void
    {
        if (Error == Net::error::operation_aborted || TimedOut)
            return;
        TimedOut = true;
        LogWitness(*this, "deadline");
        try
        {
            Cancellation.emit(Net::cancellation_type::all);
        }
        catch (...)
        {
            TimeoutError = std::current_exception();
        }
        try
        {
            Gate->AbortWriteProbe();
        }
        catch (...)
        {
            if (!TimeoutError)
                TimeoutError = std::current_exception();
        }
        try
        {
            Returned.close();
        }
        catch (...)
        {
            if (!TimeoutError)
                TimeoutError = std::current_exception();
        }
        CloseServer();
        ClosePeer();
        LogReceipts(*this);
    }

    auto AbortState::StartDeadline()
        -> void
    {
        Deadline.expires_after(ScenarioDeadline);
        Deadline.async_wait(
            [Self = shared_from_this()](boost::system::error_code Error) { Self->Timeout(Error); });
    }

    auto AbortState::WriteReturned()
        -> void
    {
        UpperReturned = true;
        LogWitness(*this, "upper-handler-returned");
        try
        {
            WakeSent = Returned.try_send(boost::system::error_code{});
            if (!WakeSent)
                Returned.close();
        }
        catch (...)
        {
            CallbackError = std::current_exception();
            Returned.close();
        }
    }

    auto AbortState::WriteCompleted(const boost::system::error_code Error, const std::size_t Bytes)
        -> void
    {
        ++UpperCalls;
        UpperOnWorker = Worker.running_in_this_thread();
        WriteError = Error;
        UpperBytes = Bytes;
        ModeAtReturn = SSL_get_mode(Server->native_handle());
        PeerModeAtReturn = SSL_get_mode(Peer->native_handle());
        LogWitness(*this, "upper-handler-entered");
        try
        {
            Net::post(Worker, [Self = shared_from_this()] { Self->WriteReturned(); });
        }
        catch (...)
        {
            CallbackError = std::current_exception();
            Returned.close();
        }
    }

    auto AbortState::StartWrite()
        -> void
    {
        WriteAttempted = true;
        auto Handler = [Self = shared_from_this()](boost::system::error_code Error, const std::size_t Bytes)
        { Self->WriteCompleted(Error, Bytes); };
        Server->async_write_some(Net::buffer(Payload),
            Net::bind_cancellation_slot(Cancellation.slot(), Net::bind_executor(Worker, std::move(Handler))));
    }

    /**
     * @brief 检查可选控制回执是否存在且成功。
     * @param Result 调用期间借用的回执。
     * @return 回执存在且成功时为 true，否则为 false。
     */
    [[nodiscard]] auto Good(const std::optional<Prism::IoTransport::ControlResult>& Result) noexcept
        -> bool
    {
        return Result && Result->has_value();
    }

    auto AbortState::SafelyDrained() const noexcept
        -> bool
    {
        return Good(ServerClose) && Good(PeerClose) && Good(GateDispatch) && Good(ServerLeafDispatch) &&
            Good(PeerDispatch) && Good(ServerTlsDrain) && Good(PeerTlsDrain) && Good(GateDrain) &&
            Good(ServerLeafDrain) && Good(PeerDrain) && ServerTlsRetired && PeerTlsRetired && GateRetired &&
            ServerLeafRetired && PeerRetired && !ServerLeaf->IsOpen() && !PeerLeaf->IsOpen() &&
            !Gate->ProbeHasHeld() && (!WriteAttempted || UpperReturned);
    }

    /**
     * @brief 握手、核验 TLS 参数并按场景配置写入探针。
     * @param State 协程共享持有并更新的探针状态。
     * @param Kind 指定是否限制首批密文写入。
     * @return 等待结束表示握手、模式检查和探针准备完成；任一步失败时抛出异常。
     */
    auto HandshakeAndConfigure(const std::shared_ptr<AbortState> State, const ProbeCase Kind)
        -> Net::awaitable<void>
    {
        co_await (State->Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            State->Peer->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        co_await Net::post(State->Worker, Net::use_awaitable);
        auto* Server = State->Server->native_handle();
        auto* Peer = State->Peer->native_handle();
        State->HandshakeComplete = SSL_is_init_finished(Server) == 1 && SSL_is_init_finished(Peer) == 1;
        State->PeerVerified = SSL_get_verify_result(Peer) == X509_V_OK;
        State->ServerVersion = SSL_version(Server);
        State->PeerVersion = SSL_version(Peer);
        const auto* Cipher = SSL_get_current_cipher(Server);
        const auto* PeerCipher = SSL_get_current_cipher(Peer);
        State->Cipher = "<none>";
        if (Cipher)
        {
            State->Cipher = SSL_CIPHER_get_name(Cipher);
        }
        State->PeerCipher = "<none>";
        if (PeerCipher)
        {
            State->PeerCipher = SSL_CIPHER_get_name(PeerCipher);
        }
        if (!State->HandshakeComplete || !State->PeerVerified || !State->Server->IsIdle() ||
            !State->Peer->IsIdle() || State->ServerVersion != TLS1_3_VERSION ||
            State->PeerVersion != TLS1_3_VERSION || State->Cipher != Cost::ExpectedCipher ||
            State->PeerCipher != Cost::ExpectedCipher)
            throw std::runtime_error("TLS 1.3/AES-128-GCM, peer verification or idle barrier failed");
        if (SSL_set_max_send_fragment(Server, FirstRecordPlaintextBytes) != 1)
            throw std::runtime_error("could not set the 16 KiB TLS fragment size");
        State->ModeBefore = SSL_get_mode(Server);
        State->PeerMode = SSL_get_mode(Peer);
        if ((State->ModeBefore & SSL_MODE_ENABLE_PARTIAL_WRITE) == 0)
            throw std::runtime_error("Asio default partial-write mode was not present");
        if (State->Mode == WriteMode::Full)
            (void)SSL_clear_mode(Server, SSL_MODE_ENABLE_PARTIAL_WRITE);
        State->ModeAfter = SSL_get_mode(Server);
        decltype(SSL_MODE_ENABLE_PARTIAL_WRITE + 0U) ExpectedBit = 0U;
        if (State->Mode == WriteMode::Partial)
        {
            ExpectedBit = SSL_MODE_ENABLE_PARTIAL_WRITE;
        }
        if ((State->ModeAfter & SSL_MODE_ENABLE_PARTIAL_WRITE) != ExpectedBit ||
            (State->ModeBefore & ~SSL_MODE_ENABLE_PARTIAL_WRITE) !=
                (State->ModeAfter & ~SSL_MODE_ENABLE_PARTIAL_WRITE))
            throw std::runtime_error("requested mode or unrelated mode bits changed");
        LogWitness(*State, "handshake-mode");
        std::size_t GateBytes = 0U;
        if (Kind == ProbeCase::CancelAfterPrefix)
        {
            GateBytes = GateCiphertextBytes;
        }
        if (!State->Gate->BeginWriteProbe(GateBytes))
            throw std::runtime_error("could not arm fallback write observation");
    }

    /**
     * @brief 等待上层写入回调返回后的通知。
     * @param State 协程共享持有的探针状态和通知通道。
     * @return 等待结束表示收到返回通知；通道失败时抛出异常。
     */
    auto AwaitWriteReturn(const std::shared_ptr<AbortState> State)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await State->Returned.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            throw boost::system::system_error(Error);
    }

    /**
     * @brief 运行未取消的写入并核验对端收到的明文。
     * @param State 协程共享持有并更新的探针状态。
     * @return 等待结束表示上层写回调已返回且对端读取结果已记录；异步失败时抛出异常。
     */
    auto RunNormal(const std::shared_ptr<AbortState> State)
        -> Net::awaitable<void>
    {
        State->StartWrite();
        if (State->Mode == WriteMode::Partial)
        {
            co_await AwaitWriteReturn(State);
            if (State->WriteError || State->UpperBytes == 0 || State->UpperBytes > State->Payload.size())
                throw std::runtime_error("partial normal write did not return a valid prefix length");
            State->PeerBytes =
                co_await Net::async_read(*State->Peer, Net::buffer(State->Received.data(), State->UpperBytes),
                    Net::redirect_error(Net::use_awaitable, State->PeerError));
            State->PrefixMatched = State->PeerBytes == State->UpperBytes &&
                std::equal(State->Received.begin(), State->Received.begin() + State->PeerBytes,
                    State->Payload.begin());
            co_return;
        }
        State->PeerBytes = co_await Net::async_read(*State->Peer, Net::buffer(State->Received),
            Net::redirect_error(Net::use_awaitable, State->PeerError));
        State->PrefixMatched = State->PeerBytes == State->Payload.size() &&
            std::equal(State->Received.begin(), State->Received.end(), State->Payload.begin());
        co_await AwaitWriteReturn(State);
    }

    /**
     * @brief 在底层回执被拦截且对端收到前缀后取消写入。
     * @param State 协程共享持有并更新的探针状态。
     * @return 等待结束表示取消、回执释放和上层回调返回；条件不满足时抛出异常。
     */
    auto RunCancelAfterPrefix(const std::shared_ptr<AbortState> State)
        -> Net::awaitable<void>
    {
        State->StartWrite();
        co_await State->Gate->WaitReady();
        {
            const auto* Held = State->Gate->ProbeHeldResult();
            if (!Held || State->UpperCalls != 0 || State->TimedOut)
                throw std::runtime_error("socket completion was not held before upper completion");
            State->HeldResult = *Held;
            State->HeldBytes = Held->Bytes;
            State->HeldTotalBytes = State->Gate->ProbeWriteBytes();
            State->HeldSuccessful =
                Held->Failure.Succeeded() && Held->Bytes != 0 && State->HeldTotalBytes == GateCiphertextBytes;
        }
        LogWitness(*State, "socket-completion-held");
        State->PeerBytes = co_await State->Peer->async_read_some(Net::buffer(State->Received),
            Net::redirect_error(Net::use_awaitable, State->PeerError));
        State->PrefixMatched = State->PeerBytes != 0 && State->PeerBytes <= State->Payload.size() &&
            std::equal(State->Received.begin(), State->Received.begin() + State->PeerBytes,
                State->Payload.begin());
        State->PrefixWhileHeld = !State->PeerError && State->PrefixMatched && State->Gate->ProbeHasHeld() &&
            State->UpperCalls == 0 && !State->TimedOut;
        LogWitness(*State, "peer-prefix");
        State->CancellationSlotInstalled = State->Cancellation.slot().has_handler();
        std::size_t ExpectedRequest = FullInitialOutputBytes;
        if (State->Mode == WriteMode::Partial)
        {
            ExpectedRequest = GateCiphertextBytes;
        }
        if (!State->PrefixWhileHeld || !State->CancellationSlotInstalled || !State->HeldSuccessful ||
            State->Gate->ProbeFirstRequestBytes() != ExpectedRequest)
            throw std::runtime_error("peer prefix or cancellation precondition was not witnessed");
        State->Cancellation.emit(Net::cancellation_type::all);
        State->CancellationEmitted = true;
        State->ReleasedOriginal = State->Gate->ReleaseProbeHeld();
        if (!State->ReleasedOriginal)
            throw std::runtime_error("original socket completion was not released");
        LogWitness(*State, "cancel-and-release");
        co_await AwaitWriteReturn(State);
    }

    /**
     * @brief 在写入启动前提交并发出取消。
     * @param State 共享持有并更新的探针状态；异常记录到业务错误并关闭通知通道。
     */
    auto SubmitPreCanceled(const std::shared_ptr<AbortState> State)
        -> void
    {
        try
        {
            // 先锁住 strand 队列；单线程 run 下 TLS launch 不可在本回调中越过此 fence。
            State->PreSubmitOutsideWorker = !State->Worker.running_in_this_thread();
            Net::post(State->Worker, [State] { State->PreLaunchFencePassed = true; });
            State->StartWrite();
            State->CancellationSlotInstalled = State->Cancellation.slot().has_handler();
            State->PreCancelBeforeLaunch = State->PreSubmitOutsideWorker &&
                State->CancellationSlotInstalled && !State->PreLaunchFencePassed && State->PreSocketIdle &&
                State->UpperCalls == 0;
            State->Cancellation.emit(Net::cancellation_type::all);
            State->CancellationEmitted = true;
            Net::post(State->Worker, [State] { LogWitness(*State, "pre-cancel"); });
        }
        catch (...)
        {
            State->BusinessError = std::current_exception();
            State->Returned.close();
        }
    }

    /**
     * @brief 运行启动前取消场景并观察对端读取。
     * @param State 协程共享持有并更新的探针状态。
     * @return 等待结束表示上层回调返回和对端读取结果已记录；异步失败时抛出异常。
     */
    auto RunPreCanceled(const std::shared_ptr<AbortState> State)
        -> Net::awaitable<void>
    {
        State->PreSocketIdle = State->Gate->ProbeWriteStarts() == 0 && State->UpperCalls == 0;
        Net::post(State->Io, [State] { SubmitPreCanceled(State); });
        co_await AwaitWriteReturn(State);
        State->CloseServer();
        State->PeerBytes = co_await State->Peer->async_read_some(Net::buffer(State->Received),
            Net::redirect_error(Net::use_awaitable, State->PeerError));
    }

    /**
     * @brief 等待载体关闭派发和各层活动排空，并记录回执与退休状态。
     * @param State 共享持有的探针状态。
     * @return 等待结束表示已按条件收集各层派发、排空结果和退休状态。
     * @note 仅在对应关闭请求成功时等待载体的关闭派发回执。
     */
    auto DrainEndpoints(const std::shared_ptr<AbortState> State)
        -> Net::awaitable<void>
    {
        if (Good(State->ServerClose))
        {
            State->GateDispatch = co_await State->Gate->AwaitCloseDispatch();
            State->ServerLeafDispatch = co_await State->ServerLeaf->AwaitCloseDispatch();
        }
        if (Good(State->PeerClose))
            State->PeerDispatch = co_await State->PeerLeaf->AwaitCloseDispatch();
        State->ServerTlsDrain = co_await State->Server->Activity()->Drain();
        State->PeerTlsDrain = co_await State->Peer->Activity()->Drain();
        State->GateDrain = co_await State->Gate->Activity()->Drain();
        State->ServerLeafDrain = co_await State->ServerLeaf->Activity()->Drain();
        State->PeerDrain = co_await State->PeerLeaf->Activity()->Drain();
        State->ServerTlsRetired = State->Server->Activity()->IsRetired();
        State->PeerTlsRetired = State->Peer->Activity()->IsRetired();
        State->GateRetired = State->Gate->Activity()->IsRetired();
        State->ServerLeafRetired = State->ServerLeaf->Activity()->IsRetired();
        State->PeerRetired = State->PeerLeaf->Activity()->IsRetired();
        LogWitness(*State, "drain-returned");
        LogReceipts(*State);
    }

    /**
     * @brief 取消未返回的写入，关闭两端并收集排空回执。
     * @param State 协程共享持有并更新的探针状态。
     * @return 等待结束表示已按需等待通知、收集回执并切换执行域；异步失败时抛出异常。
     */
    auto Cleanup(const std::shared_ptr<AbortState> State)
        -> Net::awaitable<void>
    {
        if (State->WriteAttempted && !State->UpperReturned)
            State->Cancellation.emit(Net::cancellation_type::all);
        State->Gate->AbortWriteProbe();
        State->CloseServer();
        State->ClosePeer();
        if (State->WriteAttempted && !State->UpperReturned)
        {
            boost::system::error_code Error;
            co_await State->Returned.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        }
        co_await DrainEndpoints(State);
        co_await Net::post(State->Worker, Net::use_awaitable);
    }

    /**
     * @brief 执行指定写入场景，并在结束或失败后尝试清理。
     * @param State 协程共享持有并更新的探针状态。
     * @param Kind 指定正常、前缀后取消或启动前取消场景。
     * @return 等待结束表示业务及清理均已尝试；捕获的异常记录在状态中。
     */
    auto RunScenario(const std::shared_ptr<AbortState> State, const ProbeCase Kind)
        -> Net::awaitable<void>
    {
        try
        {
            co_await HandshakeAndConfigure(State, Kind);
            if (Kind == ProbeCase::Normal)
                co_await RunNormal(State);
            else if (Kind == ProbeCase::CancelAfterPrefix)
                co_await RunCancelAfterPrefix(State);
            else
                co_await RunPreCanceled(State);
        }
        catch (...)
        {
            if (!State->BusinessError)
                State->BusinessError = std::current_exception();
        }
        try
        {
            co_await Cleanup(State);
        }
        catch (...)
        {
            if (!State->CleanupError)
                State->CleanupError = std::current_exception();
        }
    }

    /**
     * @brief 在确认各层安全排空后释放 work guard；否则记录失败并保留 guard。
     * @param State 借用的探针状态句柄。
     * @param Error 场景任务交付的异常。
     * @param Guard 借用的执行上下文工作守卫。
     */
    auto ScenarioFinished(const std::shared_ptr<AbortState>& State, std::exception_ptr Error,
        WorkGuard& Guard)
        -> void
    {
        State->ScenarioError = std::move(Error);
        LogReceipts(*State);
        if (State->ScenarioError || !State->SafelyDrained())
        {
            ADD_FAILURE() << "fallback probe could not prove handler return and complete drain; "
                             "external guard required";
            return;
        }
        State->Finished = true;
        try
        {
            (void)State->Deadline.cancel();
        }
        catch (...)
        {
            State->DeadlineCancelError = std::current_exception();
        }
        Guard.reset();
    }

    /**
     * @brief 输出观察结果并检查指定场景的断言。
     * @param State 调用期间借用的探针状态。
     * @param Kind 指定需要检查的场景分支。
     */
    auto CheckScenario(const AbortState& State, const ProbeCase Kind)
        -> void
    {
        const char* ModeText = "partial";
        if (State.Mode == WriteMode::Full)
        {
            ModeText = "full";
        }
        std::cout << "[TlsFullWriteCancellation] case=" << static_cast<unsigned>(Kind)
                  << " requestedMode=" << ModeText << " modeBefore=" << State.ModeBefore
                  << " modeAfter=" << State.ModeAfter << " modeAtReturn=" << State.ModeAtReturn
                  << " peerMode=" << State.PeerMode << " peerModeAtReturn=" << State.PeerModeAtReturn
                  << " cipher=" << State.Cipher << " peerCipher=" << State.PeerCipher
                  << " serverVersion=" << State.ServerVersion << " peerVersion=" << State.PeerVersion
                  << " socketStarts=" << State.Gate->ProbeWriteStarts()
                  << " firstGateRequest=" << State.Gate->ProbeFirstRequestBytes()
                  << " socketCompletions=" << State.Gate->ProbeWriteCompletions()
                  << " socketBytes=" << State.Gate->ProbeWriteBytes() << " heldBytes=" << State.HeldBytes
                  << " peerBytes=" << State.PeerBytes << " upperBytes=" << State.UpperBytes
                  << " upperError=" << State.WriteError.category().name() << ':' << State.WriteError.value()
                  << " handlerReturned=" << State.UpperReturned << " drained=" << State.SafelyDrained()
                  << '\n';
        EXPECT_TRUE(State.Finished);
        EXPECT_FALSE(State.BusinessError);
        EXPECT_FALSE(State.CleanupError);
        EXPECT_FALSE(State.CallbackError);
        EXPECT_FALSE(State.TimeoutError);
        EXPECT_FALSE(State.ScenarioError);
        EXPECT_FALSE(State.DriverError);
        EXPECT_FALSE(State.DeadlineCancelError);
        EXPECT_FALSE(State.TimedOut);
        EXPECT_TRUE(State.HandshakeComplete);
        EXPECT_TRUE(State.PeerVerified);
        EXPECT_EQ(State.ServerVersion, TLS1_3_VERSION);
        EXPECT_EQ(State.PeerVersion, TLS1_3_VERSION);
        EXPECT_EQ(State.Cipher, Cost::ExpectedCipher);
        EXPECT_EQ(State.PeerCipher, Cost::ExpectedCipher);
        EXPECT_NE(State.ModeBefore & SSL_MODE_ENABLE_PARTIAL_WRITE, 0U);
        decltype(SSL_MODE_ENABLE_PARTIAL_WRITE + 0U) ExpectedModeBit = 0U;
        if (State.Mode == WriteMode::Partial)
        {
            ExpectedModeBit = SSL_MODE_ENABLE_PARTIAL_WRITE;
        }
        EXPECT_EQ(State.ModeAfter & SSL_MODE_ENABLE_PARTIAL_WRITE, ExpectedModeBit);
        EXPECT_EQ(State.ModeBefore & ~SSL_MODE_ENABLE_PARTIAL_WRITE,
            State.ModeAfter & ~SSL_MODE_ENABLE_PARTIAL_WRITE);
        EXPECT_EQ(State.ModeAfter, State.ModeAtReturn);
        EXPECT_EQ(State.PeerMode, State.PeerModeAtReturn);
        EXPECT_TRUE(State.SafelyDrained());
        EXPECT_EQ(State.UpperCalls, 1U);
        EXPECT_TRUE(State.UpperOnWorker);
        EXPECT_TRUE(State.UpperReturned);
        EXPECT_TRUE(State.WakeSent);
        EXPECT_FALSE(State.Gate->ProbeNotifyFailed());
        if (Kind == ProbeCase::Normal)
        {
            EXPECT_FALSE(State.WriteError);
            EXPECT_FALSE(State.PeerError);
            if (State.Mode == WriteMode::Full)
                EXPECT_EQ(State.UpperBytes, PayloadBytes);
            else
            {
                EXPECT_GT(State.UpperBytes, 0U);
                EXPECT_LE(State.UpperBytes, PayloadBytes);
            }
            EXPECT_EQ(State.PeerBytes, State.UpperBytes);
            EXPECT_TRUE(State.PrefixMatched);
            EXPECT_GT(State.Gate->ProbeWriteCompletions(), 0U);
        }
        else if (Kind == ProbeCase::CancelAfterPrefix)
        {
            EXPECT_TRUE(State.HeldSuccessful);
            EXPECT_GT(State.HeldBytes, 0U);
            EXPECT_EQ(State.HeldTotalBytes, GateCiphertextBytes);
            std::size_t ExpectedRequest = FullInitialOutputBytes;
            if (State.Mode == WriteMode::Partial)
            {
                ExpectedRequest = GateCiphertextBytes;
            }
            EXPECT_EQ(State.Gate->ProbeFirstRequestBytes(), ExpectedRequest);
            EXPECT_GT(State.Gate->ProbeWriteCompletions(), 0U);
            EXPECT_EQ(State.Gate->ProbeWriteBytes(), GateCiphertextBytes);
            EXPECT_TRUE(State.PrefixWhileHeld);
            EXPECT_TRUE(State.CancellationSlotInstalled);
            EXPECT_TRUE(State.CancellationEmitted);
            EXPECT_TRUE(State.ReleasedOriginal);
            if (State.Mode == WriteMode::Full)
            {
                EXPECT_EQ(State.WriteError, Net::error::operation_aborted);
                EXPECT_EQ(State.UpperBytes, 0U);
            }
            else
            {
                // 一个 16 KiB record 已被 SSL 接受；组合写在完整回执后先判空再检查取消。
                EXPECT_FALSE(State.WriteError);
                EXPECT_EQ(State.UpperBytes, FirstRecordPlaintextBytes);
            }
        }
        else
        {
            EXPECT_TRUE(State.PreCancelBeforeLaunch);
            EXPECT_TRUE(State.PreSubmitOutsideWorker);
            EXPECT_TRUE(State.PreSocketIdle);
            EXPECT_TRUE(State.PreLaunchFencePassed);
            EXPECT_TRUE(State.CancellationEmitted);
            EXPECT_EQ(State.Gate->ProbeWriteStarts(), 0U);
            EXPECT_EQ(State.Gate->ProbeWriteCompletions(), 0U);
            EXPECT_EQ(State.Gate->ProbeWriteBytes(), 0U);
            EXPECT_EQ(State.WriteError, Net::error::operation_aborted);
            EXPECT_EQ(State.UpperBytes, 0U);
            EXPECT_EQ(State.PeerBytes, 0U);
            EXPECT_TRUE(State.PeerError);
        }
    }

    /**
     * @brief 运行一次写取消探针并检查结果。
     * @param Kind 指定正常或取消场景。
     * @param Mode 指定完整写或部分写模式。
     * @return 事件循环退出后记录的服务端及对端模式位。
     * @note 无法证明排空时工作守卫保留，可能需要外部期限终止。
     */
    auto RunProbe(const ProbeCase Kind, const WriteMode Mode)
        -> ModeObservation
    {
        const auto State = std::make_shared<AbortState>(Mode);
        auto Guard = Net::make_work_guard(State->Io);
        try
        {
            State->StartDeadline();
            Net::co_spawn(State->Worker, RunScenario(State, Kind), [State, &Guard](std::exception_ptr Error)
                { ScenarioFinished(State, std::move(Error), Guard); });
        }
        catch (...)
        {
            State->DriverError = std::current_exception();
            try
            {
                Net::post(State->Worker, [State] { State->Timeout({}); });
            }
            catch (...)
            {
                State->TimeoutError = std::current_exception();
            }
        }
        // 仅在 handler 抛出后重新驱动；未知退栈时 work guard 等待外部进程上限。
        for (;;)
        {
            try
            {
                State->Io.run();
                break;
            }
            catch (...)
            {
                if (!State->DriverError)
                    State->DriverError = std::current_exception();
                try
                {
                    Net::post(State->Worker, [State] { State->Timeout({}); });
                }
                catch (...)
                {
                    if (!State->TimeoutError)
                        State->TimeoutError = std::current_exception();
                }
            }
        }
        CheckScenario(*State, Kind);
        return {State->ModeBefore, State->ModeAfter, State->PeerMode};
    }

    /**
     * @brief 分别运行完整写和部分写，比较两端模式位。
     * @param Kind 两种模式共同执行的测试场景。
     */
    auto RunComparison(const ProbeCase Kind)
        -> void
    {
        // 两次调用分别构造并完整关闭独立连接；其它 SSL mode 位必须完全一致。
        const auto Full = RunProbe(Kind, WriteMode::Full);
        const auto Partial = RunProbe(Kind, WriteMode::Partial);
        EXPECT_EQ(Full.Before, Partial.Before);
        EXPECT_EQ(Full.After ^ Partial.After, SSL_MODE_ENABLE_PARTIAL_WRITE);
        EXPECT_EQ(Full.Peer, Partial.Peer);
    }
} // namespace

/** @brief 对照完整写和部分写的正常单次写入。 */
TEST(TlsFullWriteCancellation, NormalSingleWrite)
{
    RunComparison(ProbeCase::Normal);
}

/** @brief 对照对端收到前缀后的两种写入取消结果。 */
TEST(TlsFullWriteCancellation, CancelAfterPeerPrefix)
{
    RunComparison(ProbeCase::CancelAfterPrefix);
}

/** @brief 对照写入启动前取消时的两种模式。 */
TEST(TlsFullWriteCancellation, CancelBeforeLaunch)
{
    RunComparison(ProbeCase::CancelBeforeLaunch);
}
