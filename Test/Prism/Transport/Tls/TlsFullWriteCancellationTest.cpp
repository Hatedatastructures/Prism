/** @file TlsFullWriteCancellationTest.cpp @brief 真实 TLS fallback 写入取消的受控探针。 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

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

#include "../Core/CancellationSocketFixture.hpp"
#include "TlsFixture.hpp"

namespace
{
    namespace Cost = Prism::Test::TlsFixture;
    using Net::experimental::awaitable_operators::operator&&;
    using Strand = Net::strand<Net::any_io_executor>;
    using WorkGuard = Net::executor_work_guard<Net::io_context::executor_type>;

    constexpr std::size_t PayloadBytes = 64U * 1024U;
    // 足以容纳一个常见 TLS 1.3 最大明文 record；实际前缀仍由对端解密核验。
    constexpr std::size_t GateCiphertextBytes = 16U * 1024U + 22U;
    constexpr std::size_t FirstRecordPlaintextBytes = 16U * 1024U;
    constexpr std::size_t FullInitialOutputBytes = 17U * 1024U;
    constexpr auto ScenarioDeadline = std::chrono::seconds(15);

    enum class ProbeCase
    {
        Normal,
        CancelAfterPrefix,
        CancelBeforeLaunch
    };

    enum class WriteMode
    {
        Full,
        Partial
    };

    struct ModeObservation final
    {
        std::uint32_t Before{0};
        std::uint32_t After{0};
        std::uint32_t Peer{0};
    };

    [[nodiscard]] auto MakePayload() -> std::array<std::byte, PayloadBytes>
    {
        std::array<std::byte, PayloadBytes> Value{};
        for (std::size_t Index = 0; Index < Value.size(); ++Index)
            Value[Index] = static_cast<std::byte>((Index * 131U + Index / 257U + 37U) & 0xffU);
        return Value;
    }

    struct ProbeState final : std::enable_shared_from_this<ProbeState>
    {
        explicit ProbeState(WriteMode ModeValue);
        auto StartDeadline() -> void;
        auto Timeout(boost::system::error_code Error) -> void;
        auto StartWrite() -> void;
        auto WriteCompleted(boost::system::error_code Error, std::size_t Bytes) -> void;
        auto WriteReturned() -> void;
        auto CloseServer() noexcept -> void;
        auto ClosePeer() noexcept -> void;
        [[nodiscard]] auto SafelyDrained() const noexcept -> bool;

        Net::io_context Io;
        Strand Worker;
        Cost::TlsContexts Contexts;
        std::shared_ptr<Prism::Transport::Reliable> ServerLeaf;
        std::shared_ptr<GatedSocket> Gate;
        std::shared_ptr<Prism::Transport::Reliable> PeerLeaf;
        std::shared_ptr<Prism::Transport::TlsStream> Server;
        std::shared_ptr<Prism::Transport::TlsStream> Peer;
        Net::experimental::channel<void(boost::system::error_code)> Returned;
        Net::steady_timer Deadline;
        Net::cancellation_signal Cancellation;
        const WriteMode Mode;
        const std::array<std::byte, PayloadBytes> Payload = MakePayload();
        std::array<std::byte, PayloadBytes> Received{};
        std::optional<Prism::Transmission::ControlResult> ServerClose;
        std::optional<Prism::Transmission::ControlResult> PeerClose;
        std::optional<Prism::Transmission::ControlResult> GateDispatch;
        std::optional<Prism::Transmission::ControlResult> ServerLeafDispatch;
        std::optional<Prism::Transmission::ControlResult> PeerDispatch;
        std::optional<Prism::Transmission::ControlResult> ServerTlsDrain;
        std::optional<Prism::Transmission::ControlResult> PeerTlsDrain;
        std::optional<Prism::Transmission::ControlResult> GateDrain;
        std::optional<Prism::Transmission::ControlResult> ServerLeafDrain;
        std::optional<Prism::Transmission::ControlResult> PeerDrain;
        std::exception_ptr BusinessError;
        std::exception_ptr CleanupError;
        std::exception_ptr CallbackError;
        std::exception_ptr TimeoutError;
        std::exception_ptr ScenarioError;
        std::exception_ptr DriverError;
        std::exception_ptr DeadlineCancelError;
        boost::system::error_code WriteError;
        boost::system::error_code PeerError;
        Prism::IoResult HeldResult{};
        std::string Cipher;
        std::string PeerCipher;
        std::uint32_t ModeBefore{0};
        std::uint32_t ModeAfter{0};
        std::uint32_t ModeAtReturn{0};
        std::uint32_t PeerMode{0};
        std::uint32_t PeerModeAtReturn{0};
        int ServerVersion{0};
        int PeerVersion{0};
        std::size_t UpperCalls{0};
        std::size_t UpperBytes{0};
        std::size_t PeerBytes{0};
        std::size_t HeldBytes{0};
        std::size_t HeldTotalBytes{0};
        bool HandshakeComplete{false};
        bool PeerVerified{false};
        bool WriteAttempted{false};
        bool UpperOnWorker{false};
        bool UpperReturned{false};
        bool WakeSent{false};
        bool HeldSuccessful{false};
        bool PrefixMatched{false};
        bool PrefixWhileHeld{false};
        bool CancellationSlotInstalled{false};
        bool CancellationEmitted{false};
        bool ReleasedOriginal{false};
        bool PreLaunchFencePassed{false};
        bool PreSubmitOutsideWorker{false};
        bool PreSocketIdle{false};
        bool PreCancelBeforeLaunch{false};
        bool ServerCloseAttempted{false};
        bool PeerCloseAttempted{false};
        bool ServerTlsRetired{false};
        bool PeerTlsRetired{false};
        bool GateRetired{false};
        bool ServerLeafRetired{false};
        bool PeerRetired{false};
        bool TimedOut{false};
        bool Finished{false};
    };

    /** @brief 逐阶段输出真实见证，外部超时终止时也保留已经发生的事件。 */
    auto LogWitness(const ProbeState& State, const char* Stage) -> void
    {
        std::cout << "[TlsFullWriteCancellation] stage=" << Stage
                  << " requestedMode=" << (State.Mode == WriteMode::Full ? "full" : "partial")
                  << " modeBefore=" << State.ModeBefore << " modeAfter=" << State.ModeAfter
                  << " peerMode=" << State.PeerMode << " cipher=" << State.Cipher
                  << " peerCipher=" << State.PeerCipher << " serverVersion=" << State.ServerVersion
                  << " peerVersion=" << State.PeerVersion << " handshake=" << State.HandshakeComplete
                  << " peerVerified=" << State.PeerVerified
                  << " socketStarts=" << State.Gate->ProbeWriteStarts()
                  << " firstGateRequest=" << State.Gate->ProbeFirstRequestBytes()
                  << " socketCompletions=" << State.Gate->ProbeWriteCompletions()
                  << " socketBytes=" << State.Gate->ProbeWriteBytes()
                  << " held=" << State.Gate->ProbeHasHeld() << " heldBytes=" << State.HeldBytes
                  << " heldTotalBytes=" << State.HeldTotalBytes
                  << " heldFailure=" << static_cast<unsigned>(State.HeldResult.Failure.Code) << ':'
                  << State.HeldResult.Failure.Native.category().name() << ':'
                  << State.HeldResult.Failure.Native.value() << " peerBytes=" << State.PeerBytes
                  << " peerError=" << State.PeerError.category().name() << ':' << State.PeerError.value()
                  << " prefixMatched=" << State.PrefixMatched << " upperCalls=" << State.UpperCalls
                  << " upperBytes=" << State.UpperBytes
                  << " upperError=" << State.WriteError.category().name() << ':' << State.WriteError.value()
                  << " handlerReturned=" << State.UpperReturned
                  << " prefixWhileHeld=" << State.PrefixWhileHeld
                  << " slotInstalled=" << State.CancellationSlotInstalled
                  << " cancelEmitted=" << State.CancellationEmitted
                  << " originalReleased=" << State.ReleasedOriginal
                  << " preCancelBeforeLaunch=" << State.PreCancelBeforeLaunch
                  << " timedOut=" << State.TimedOut << '\n'
                  << std::flush;
    }

    auto LogReceipt(const char* Name, const std::optional<Prism::Transmission::ControlResult>& Result) -> void
    {
        std::cout << ' ' << Name << '=';
        if (!Result)
            std::cout << "unobserved";
        else if (Result->has_value())
            std::cout << "ok";
        else
            std::cout << static_cast<unsigned>(Result->error().Code) << ':'
                      << Result->error().Native.category().name() << ':' << Result->error().Native.value();
    }

    auto LogReceipts(const ProbeState& State) -> void
    {
        std::cout << "[TlsFullWriteCancellation] receipts";
        LogReceipt("serverClose", State.ServerClose);
        LogReceipt("peerClose", State.PeerClose);
        LogReceipt("gateDispatch", State.GateDispatch);
        LogReceipt("serverLeafDispatch", State.ServerLeafDispatch);
        LogReceipt("peerDispatch", State.PeerDispatch);
        LogReceipt("serverTlsDrain", State.ServerTlsDrain);
        LogReceipt("peerTlsDrain", State.PeerTlsDrain);
        LogReceipt("gateDrain", State.GateDrain);
        LogReceipt("serverLeafDrain", State.ServerLeafDrain);
        LogReceipt("peerDrain", State.PeerDrain);
        std::cout << " safelyDrained=" << State.SafelyDrained() << '\n' << std::flush;
    }

    ProbeState::ProbeState(const WriteMode ModeValue)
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

    auto ProbeState::CloseServer() noexcept -> void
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

    auto ProbeState::ClosePeer() noexcept -> void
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

    auto ProbeState::Timeout(const boost::system::error_code Error) -> void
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

    auto ProbeState::StartDeadline() -> void
    {
        Deadline.expires_after(ScenarioDeadline);
        Deadline.async_wait(
            [Self = shared_from_this()](boost::system::error_code Error) { Self->Timeout(Error); });
    }

    auto ProbeState::WriteReturned() -> void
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

    auto ProbeState::WriteCompleted(const boost::system::error_code Error, const std::size_t Bytes) -> void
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

    auto ProbeState::StartWrite() -> void
    {
        WriteAttempted = true;
        auto Handler = [Self = shared_from_this()](boost::system::error_code Error, const std::size_t Bytes)
        { Self->WriteCompleted(Error, Bytes); };
        Server->async_write_some(Net::buffer(Payload),
            Net::bind_cancellation_slot(Cancellation.slot(), Net::bind_executor(Worker, std::move(Handler))));
    }

    [[nodiscard]] auto Good(const std::optional<Prism::Transmission::ControlResult>& Result) noexcept -> bool
    {
        return Result && Result->has_value();
    }

    auto ProbeState::SafelyDrained() const noexcept -> bool
    {
        return Good(ServerClose) && Good(PeerClose) && Good(GateDispatch) && Good(ServerLeafDispatch) &&
            Good(PeerDispatch) && Good(ServerTlsDrain) && Good(PeerTlsDrain) && Good(GateDrain) &&
            Good(ServerLeafDrain) && Good(PeerDrain) && ServerTlsRetired && PeerTlsRetired && GateRetired &&
            ServerLeafRetired && PeerRetired && !ServerLeaf->IsOpen() && !PeerLeaf->IsOpen() &&
            !Gate->ProbeHasHeld() && (!WriteAttempted || UpperReturned);
    }

    auto HandshakeAndConfigure(const std::shared_ptr<ProbeState> State, const ProbeCase Kind)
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
        State->Cipher = Cipher ? SSL_CIPHER_get_name(Cipher) : "<none>";
        State->PeerCipher = PeerCipher ? SSL_CIPHER_get_name(PeerCipher) : "<none>";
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
        const auto ExpectedBit = State->Mode == WriteMode::Partial ? SSL_MODE_ENABLE_PARTIAL_WRITE : 0U;
        if ((State->ModeAfter & SSL_MODE_ENABLE_PARTIAL_WRITE) != ExpectedBit ||
            (State->ModeBefore & ~SSL_MODE_ENABLE_PARTIAL_WRITE) !=
                (State->ModeAfter & ~SSL_MODE_ENABLE_PARTIAL_WRITE))
            throw std::runtime_error("requested mode or unrelated mode bits changed");
        LogWitness(*State, "handshake-mode");
        const auto GateBytes = Kind == ProbeCase::CancelAfterPrefix ? GateCiphertextBytes : 0U;
        if (!State->Gate->BeginWriteProbe(GateBytes))
            throw std::runtime_error("could not arm fallback write observation");
    }

    auto AwaitWriteReturn(const std::shared_ptr<ProbeState> State) -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await State->Returned.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
            throw boost::system::system_error(Error);
    }

    auto RunNormal(const std::shared_ptr<ProbeState> State) -> Net::awaitable<void>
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

    auto RunCancelAfterPrefix(const std::shared_ptr<ProbeState> State) -> Net::awaitable<void>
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
        const auto ExpectedRequest =
            State->Mode == WriteMode::Partial ? GateCiphertextBytes : FullInitialOutputBytes;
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

    auto SubmitPreCanceled(const std::shared_ptr<ProbeState> State) -> void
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

    auto RunPreCanceled(const std::shared_ptr<ProbeState> State) -> Net::awaitable<void>
    {
        State->PreSocketIdle = State->Gate->ProbeWriteStarts() == 0 && State->UpperCalls == 0;
        Net::post(State->Io, [State] { SubmitPreCanceled(State); });
        co_await AwaitWriteReturn(State);
        State->CloseServer();
        State->PeerBytes = co_await State->Peer->async_read_some(Net::buffer(State->Received),
            Net::redirect_error(Net::use_awaitable, State->PeerError));
    }

    auto DrainEndpoints(const std::shared_ptr<ProbeState> State) -> Net::awaitable<void>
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

    auto Cleanup(const std::shared_ptr<ProbeState> State) -> Net::awaitable<void>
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

    auto RunScenario(const std::shared_ptr<ProbeState> State, const ProbeCase Kind) -> Net::awaitable<void>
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

    auto ScenarioFinished(const std::shared_ptr<ProbeState>& State, std::exception_ptr Error,
        WorkGuard& Guard) -> void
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

    auto CheckScenario(const ProbeState& State, const ProbeCase Kind) -> void
    {
        std::cout << "[TlsFullWriteCancellation] case=" << static_cast<unsigned>(Kind)
                  << " requestedMode=" << (State.Mode == WriteMode::Full ? "full" : "partial")
                  << " modeBefore=" << State.ModeBefore << " modeAfter=" << State.ModeAfter
                  << " modeAtReturn=" << State.ModeAtReturn << " peerMode=" << State.PeerMode
                  << " peerModeAtReturn=" << State.PeerModeAtReturn << " cipher=" << State.Cipher
                  << " peerCipher=" << State.PeerCipher << " serverVersion=" << State.ServerVersion
                  << " peerVersion=" << State.PeerVersion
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
        EXPECT_EQ(State.ModeAfter & SSL_MODE_ENABLE_PARTIAL_WRITE,
            State.Mode == WriteMode::Partial ? SSL_MODE_ENABLE_PARTIAL_WRITE : 0U);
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
            EXPECT_EQ(State.Gate->ProbeFirstRequestBytes(),
                State.Mode == WriteMode::Partial ? GateCiphertextBytes : FullInitialOutputBytes);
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

    auto RunProbe(const ProbeCase Kind, const WriteMode Mode) -> ModeObservation
    {
        const auto State = std::make_shared<ProbeState>(Mode);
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

    auto RunComparison(const ProbeCase Kind) -> void
    {
        // 两次调用分别构造并完整关闭独立连接；其它 SSL mode 位必须完全一致。
        const auto Full = RunProbe(Kind, WriteMode::Full);
        const auto Partial = RunProbe(Kind, WriteMode::Partial);
        EXPECT_EQ(Full.Before, Partial.Before);
        EXPECT_EQ(Full.After ^ Partial.After, SSL_MODE_ENABLE_PARTIAL_WRITE);
        EXPECT_EQ(Full.Peer, Partial.Peer);
    }
} // namespace

TEST(TlsFullWriteCancellation, NormalSingleWrite)
{
    RunComparison(ProbeCase::Normal);
}
TEST(TlsFullWriteCancellation, CancelAfterPeerPrefix)
{
    RunComparison(ProbeCase::CancelAfterPrefix);
}
TEST(TlsFullWriteCancellation, CancelBeforeLaunch)
{
    RunComparison(ProbeCase::CancelBeforeLaunch);
}
