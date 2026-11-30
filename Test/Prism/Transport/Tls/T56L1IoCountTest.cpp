/** @file T56L1IoCountTest.cpp @brief T56-L1 parent：隔离 child 的 process write 窗口与 raw 校准。 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include "T56L1Common.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#ifndef T56L1_CHILD_EXE
#define T56L1_CHILD_EXE "T56L1Child.exe"
#endif
#ifndef T56L1_PARENT_EXE
#define T56L1_PARENT_EXE "T56L1IoCountTest.exe"
#endif

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator||;
    using Prism::Test::T56L1::Arm;
    using Prism::Test::T56L1::ArmName;
    using Prism::Test::T56L1::ChildResult;
    using Prism::Test::T56L1::ChildTimeoutMs;
    using Prism::Test::T56L1::EventNames;
    using Prism::Test::T56L1::IoDelta;
    using Prism::Test::T56L1::IsTlsArm;
    using Prism::Test::T56L1::LengthsJson;
    using Prism::Test::T56L1::MakeEventNames;
    using Prism::Test::T56L1::MakePayload;
    using Prism::Test::T56L1::ParseChildResult;
    using Prism::Test::T56L1::ParseLengthsJson;
    using Prism::Test::T56L1::PayloadBytes;
    using Prism::Test::T56L1::ProcessIoCounters;
    using Prism::Test::T56L1::Sha256File;

    constexpr std::byte PayloadValue{0x5A};

    struct ParentState final
    {
        explicit ParentState(Net::any_io_executor Value) : Executor(std::move(Value))
        {
        }

        Net::any_io_executor Executor;
        std::shared_ptr<Net::ip::tcp::socket> RawSocket;
        std::shared_ptr<Prism::Transport::Reliable> Reliable;
        std::shared_ptr<Prism::Transport::TlsStream> Tls;
        std::promise<void> HandshakeDone;
        std::promise<void> ReadStarted;
        std::promise<bool> ReadDone;
        std::exception_ptr Failure;
        bool PeerOk{false};
    };

#ifdef _WIN32
    [[nodiscard]] auto Wide(const std::string_view Text) -> std::wstring
    {
        return std::wstring{Text.begin(), Text.end()};
    }

    struct EventSet final
    {
        HANDLE Ready{nullptr};
        HANDLE BaseAcked{nullptr};
        HANDLE Start{nullptr};
        HANDLE Done{nullptr};
        HANDLE LogGo{nullptr};
        HANDLE ResultReady{nullptr};
        HANDLE Stop{nullptr};
        HANDLE Fail{nullptr};

        ~EventSet()
        {
            Close(Ready);
            Close(BaseAcked);
            Close(Start);
            Close(Done);
            Close(LogGo);
            Close(ResultReady);
            Close(Stop);
            Close(Fail);
        }

        static auto Close(HANDLE& Handle) noexcept -> void
        {
            if (Handle)
            {
                ::CloseHandle(Handle);
                Handle = nullptr;
            }
        }

        auto Create(const EventNames& Names) -> bool
        {
            const auto CreateOne = [](const std::string& Name) -> HANDLE
            { return ::CreateEventW(nullptr, TRUE, FALSE, Wide(Name).c_str()); };
            Ready = CreateOne(Names.Ready);
            BaseAcked = CreateOne(Names.BaseAcked);
            Start = CreateOne(Names.Start);
            Done = CreateOne(Names.Done);
            LogGo = CreateOne(Names.LogGo);
            ResultReady = CreateOne(Names.ResultReady);
            Stop = CreateOne(Names.Stop);
            Fail = CreateOne(Names.Fail);
            return Ready && BaseAcked && Start && Done && LogGo && ResultReady && Stop && Fail;
        }

        static auto Set(const HANDLE Event) -> void
        {
            if (!Event || !::SetEvent(Event))
                throw std::runtime_error("SetEvent failed");
        }
    };

    struct ChildProcess final
    {
        PROCESS_INFORMATION Info{};
        HANDLE Job{nullptr};

        ~ChildProcess()
        {
            Terminate();
            if (Info.hThread)
                ::CloseHandle(Info.hThread);
            if (Info.hProcess)
                ::CloseHandle(Info.hProcess);
            if (Job)
                ::CloseHandle(Job);
        }

        auto Start(const std::string& RunId, const Arm SelectedArm, const std::uint16_t Port,
            const std::filesystem::path& ResultPath) -> bool
        {
            SECURITY_ATTRIBUTES Attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
            const auto Null =
                ::CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &Attributes, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (Null == INVALID_HANDLE_VALUE)
                return false;

            const auto Child = std::filesystem::path{T56L1_CHILD_EXE};
            auto Command = L"\"" + Child.wstring() + L"\" --port=" + std::to_wstring(Port) + L" --arm=" +
                Wide(std::string{ArmName(SelectedArm)}) + L" --result=\"" + ResultPath.wstring() +
                L"\" --run-id=" + Wide(RunId);
            STARTUPINFOW Startup{};
            Startup.cb = sizeof(Startup);
            Startup.dwFlags = STARTF_USESTDHANDLES;
            Startup.hStdInput = Null;
            Startup.hStdOutput = Null;
            Startup.hStdError = Null;
            const auto Created = ::CreateProcessW(Child.c_str(), Command.data(), nullptr, nullptr, TRUE,
                CREATE_NO_WINDOW, nullptr, nullptr, &Startup, &Info);
            ::CloseHandle(Null);
            if (!Created)
                return false;

            Job = ::CreateJobObjectW(nullptr, nullptr);
            if (Job)
            {
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION Limits{};
                Limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                (void)::SetInformationJobObject(Job, JobObjectExtendedLimitInformation, &Limits,
                    sizeof(Limits));
                (void)::AssignProcessToJobObject(Job, Info.hProcess);
            }
            return true;
        }

        auto WaitExit(const DWORD Timeout, DWORD& ExitCode) -> bool
        {
            if (!Info.hProcess || ::WaitForSingleObject(Info.hProcess, Timeout) != WAIT_OBJECT_0)
                return false;
            return ::GetExitCodeProcess(Info.hProcess, &ExitCode) != FALSE;
        }

        auto Terminate() noexcept -> void
        {
            if (Info.hProcess && ::WaitForSingleObject(Info.hProcess, 0) == WAIT_TIMEOUT)
                (void)::TerminateProcess(Info.hProcess, 1);
        }
    };

    [[nodiscard]] auto ReadCounters(const HANDLE Process) -> ProcessIoCounters
    {
        IO_COUNTERS Counters{};
        if (!::GetProcessIoCounters(Process, &Counters))
            throw std::runtime_error("GetProcessIoCounters failed");
        return {Counters.ReadOperationCount, Counters.WriteOperationCount, Counters.OtherOperationCount,
            Counters.ReadTransferCount, Counters.WriteTransferCount, Counters.OtherTransferCount};
    }

    [[nodiscard]] auto WaitChildEvent(const HANDLE Desired, const HANDLE Failed) -> bool
    {
        const HANDLE Handles[] = {Desired, Failed};
        const auto Result = ::WaitForMultipleObjects(2, Handles, FALSE, ChildTimeoutMs);
        return Result == WAIT_OBJECT_0;
    }
    [[nodiscard]] auto ConfigureClientContext(Net::ssl::context& Context) -> bool
    {
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        Context.load_verify_file((Repository / "cert.pem").string());
        Context.set_verify_mode(Net::ssl::verify_peer);
        return SSL_CTX_set_min_proto_version(Context.native_handle(), TLS1_3_VERSION) == 1 &&
            SSL_CTX_set_max_proto_version(Context.native_handle(), TLS1_3_VERSION) == 1;
    }

    [[nodiscard]] auto VerifyTls(const SSL* const Handle) -> bool
    {
        const auto* Cipher = SSL_get_current_cipher(Handle);
        return SSL_version(Handle) == TLS1_3_VERSION && Cipher != nullptr &&
            std::string_view{SSL_CIPHER_get_name(Cipher)} == "TLS_AES_128_GCM_SHA256";
    }

    auto ParentHandshake(const std::shared_ptr<ParentState>& State, Net::ip::tcp::acceptor& Listener,
        Net::ssl::context& ClientContext, const Arm SelectedArm) -> Net::awaitable<void>
    {
        try
        {
            auto Socket = std::make_shared<Net::ip::tcp::socket>(State->Executor);
            Net::steady_timer Timer(State->Executor);
            Timer.expires_after(std::chrono::seconds(10));
            const auto Outcome = co_await (
                Listener.async_accept(*Socket, Net::use_awaitable) || Timer.async_wait(Net::use_awaitable));
            if (Outcome.index() != 0)
                throw std::runtime_error("parent accept timed out");
            Socket->set_option(Net::ip::tcp::no_delay(true));
            if (!IsTlsArm(SelectedArm))
            {
                State->RawSocket = Socket;
                State->HandshakeDone.set_value();
                co_return;
            }
            auto Reliable = std::make_shared<Prism::Transport::Reliable>(std::move(*Socket));
            auto Stream = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(Reliable),
                ClientContext);
            if (SSL_set1_host(Stream->native_handle(), "localhost") != 1)
                throw std::runtime_error("client hostname configuration failed");
            co_await Stream->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable);
            if (!VerifyTls(Stream->native_handle()))
                throw std::runtime_error("client TLS negotiation mismatch");
            State->Reliable = std::move(Reliable);
            State->Tls = std::move(Stream);
            State->HandshakeDone.set_value();
        }
        catch (...)
        {
            State->Failure = std::current_exception();
            try
            {
                State->HandshakeDone.set_value();
            }
            catch (...)
            {
            }
        }
    }

    auto ParentRead(const std::shared_ptr<ParentState>& State) -> Net::awaitable<void>
    {
        try
        {
            State->ReadStarted.set_value();
            std::vector<std::byte> Received(PayloadBytes);
            if (State->RawSocket)
                (void)co_await Net::async_read(*State->RawSocket, Net::buffer(Received), Net::use_awaitable);
            else
                (void)co_await Net::async_read(*State->Tls, Net::buffer(Received), Net::use_awaitable);
            State->PeerOk = Received == MakePayload(PayloadValue);
            State->ReadDone.set_value(State->PeerOk);
        }
        catch (...)
        {
            State->Failure = std::current_exception();
            try
            {
                State->ReadDone.set_value(false);
            }
            catch (...)
            {
            }
        }
    }

    struct RunResult final
    {
        std::string RunId;
        Arm SelectedArm{Arm::Fallback};
        int Repeat{0};
        bool Valid{false};
        bool TimedOut{false};
        bool CounterSensitive{false};
        std::string Classification{"H0"};
        std::string Failure;
        ChildResult Child;
        ProcessIoCounters Before{};
        ProcessIoCounters After{};
        ProcessIoCounters Delta{};
        std::uint32_t ChildPid{0};
        DWORD ChildExitCode{0};
        bool PeerOk{false};
        bool HandshakeBeforeBaseline{false};
        bool StdioInWindow{false};
        bool PeerReadInParent{false};
        bool CloseAfterSnapshot{false};
        std::uint64_t Raw1WriteOps{0};
        std::uint64_t Raw1WriteBytes{0};
        std::uint64_t Raw4WriteOps{0};
        std::uint64_t Raw4WriteBytes{0};
    };

    [[nodiscard]] auto NextRunId(const Arm SelectedArm, const int Repeat) -> std::string
    {
        const auto Tick = std::chrono::steady_clock::now().time_since_epoch().count();
        return std::to_string(static_cast<unsigned long long>(::GetCurrentProcessId())) + "-" +
            std::string{ArmName(SelectedArm)} + "-" + std::to_string(Repeat) + "-" + std::to_string(Tick);
    }

    [[nodiscard]] auto RunArm(const Arm SelectedArm, const int Repeat,
        const std::filesystem::path& OutputRoot) -> RunResult
    {
        RunResult Record;
        Record.RunId = NextRunId(SelectedArm, Repeat);
        Record.SelectedArm = SelectedArm;
        Record.Repeat = Repeat;
        try
        {
            std::filesystem::create_directories(OutputRoot);
            const auto ChildResultPath = OutputRoot / (Record.RunId + "-child.jsonl");
            const auto Names = MakeEventNames(Record.RunId);
            EventSet Events;
            if (!Events.Create(Names))
                throw std::runtime_error("event creation failed");
            Net::io_context Context;
            auto Executor = Net::make_strand(Context);
            auto Work = Net::make_work_guard(Context);
            Net::ip::tcp::acceptor Listener(Context, {Net::ip::address_v4::loopback(), 0});
            ChildProcess Child;
            if (!Child.Start(Record.RunId, SelectedArm, Listener.local_endpoint().port(), ChildResultPath))
                throw std::runtime_error("child process creation failed");
            Record.ChildPid = Child.Info.dwProcessId;
            auto State = std::make_shared<ParentState>(Executor);
            auto HandshakeFuture = State->HandshakeDone.get_future();
            auto ReadStartedFuture = State->ReadStarted.get_future();
            auto ReadDoneFuture = State->ReadDone.get_future();
            Net::ssl::context ClientContext{Net::ssl::context::tls_client};
            if (!ConfigureClientContext(ClientContext))
                throw std::runtime_error("client context configuration failed");
            Net::co_spawn(Executor, ParentHandshake(State, Listener, ClientContext, SelectedArm),
                [](std::exception_ptr) {});
            std::thread ContextThread([&] { Context.run(); });
            const auto Finish = [&]()
            {
                Work.reset();
                Context.stop();
                if (ContextThread.joinable())
                    ContextThread.join();
                State->RawSocket.reset();
                State->Reliable.reset();
                State->Tls.reset();
            };
            try
            {
                if (!WaitChildEvent(Events.Ready, Events.Fail))
                    throw std::runtime_error("child READY/Fail timeout");
                if (HandshakeFuture.wait_for(std::chrono::milliseconds(ChildTimeoutMs)) !=
                    std::future_status::ready)
                    throw std::runtime_error("parent handshake timeout");
                if (State->Failure)
                    std::rethrow_exception(State->Failure);
                Record.HandshakeBeforeBaseline = true;
                Record.StdioInWindow = false;
                Record.Before = ReadCounters(Child.Info.hProcess);
                EventSet::Set(Events.BaseAcked);
                Net::co_spawn(Executor, ParentRead(State), [](std::exception_ptr) {});
                if (ReadStartedFuture.wait_for(std::chrono::milliseconds(ChildTimeoutMs)) !=
                    std::future_status::ready)
                    throw std::runtime_error("parent peer read did not start");
                Record.PeerReadInParent = true;
                EventSet::Set(Events.Start);
                if (!WaitChildEvent(Events.Done, Events.Fail))
                    throw std::runtime_error("child DONE/Fail timeout");
                Record.After = ReadCounters(Child.Info.hProcess);
                Record.Delta = IoDelta(Record.Before, Record.After);
                Record.CloseAfterSnapshot = true;
                if (ReadDoneFuture.wait_for(std::chrono::milliseconds(ChildTimeoutMs)) !=
                    std::future_status::ready)
                    throw std::runtime_error("peer read timeout");
                Record.PeerOk = ReadDoneFuture.get();
                EventSet::Set(Events.LogGo);
                if (!WaitChildEvent(Events.ResultReady, Events.Fail))
                    throw std::runtime_error("child result timeout");
                EventSet::Set(Events.Stop);
                if (!Child.WaitExit(ChildTimeoutMs, Record.ChildExitCode))
                    throw std::runtime_error("child exit timeout");
                Finish();
                State.reset();
                std::ifstream Input(ChildResultPath);
                std::ostringstream Buffer;
                Buffer << Input.rdbuf();
                if (!ParseChildResult(Buffer.str(), Record.Child))
                    throw std::runtime_error("child result parse failed");
                Record.Valid = Record.Child.Completed && !Record.Child.TimedOut &&
                    Record.Child.Failure == 0 && Record.ChildExitCode == 0 && Record.PeerOk &&
                    Record.Delta.ReadOperationCount == 0 && Record.Delta.ReadTransferCount == 0 &&
                    !Record.TimedOut && !Record.StdioInWindow && Record.HandshakeBeforeBaseline &&
                    Record.PeerReadInParent && Record.CloseAfterSnapshot && !Record.Child.StdioInWindow &&
                    Record.Child.HandshakeBeforeBaseline && Record.Child.PeerReadInParent &&
                    Record.Child.CloseAfterSnapshot && Record.Child.UpperBytes == PayloadBytes;
            }
            catch (...)
            {
                Finish();
                throw;
            }
        }
        catch (const std::exception& Error)
        {
            Record.Failure = Error.what();
            Record.TimedOut = std::string_view{Error.what()}.find("timeout") != std::string_view::npos;
            Record.Valid = false;
        }
        return Record;
    }

    [[nodiscard]] auto ParseRecordLengths(const ChildResult& Child) -> std::vector<std::uint64_t>
    {
        return ParseLengthsJson(Child.RecordLengths);
    }

    [[nodiscard]] auto ValidateRecordClosure(const ChildResult& Child) -> bool
    {
        if (Child.RecordCount == 0 || Child.UnparsedTail != 0 || Child.EmptyRecordCount != 0 ||
            Child.RecordWireBytes != Child.CiphertextBytes || Child.RecordContentBytes != Child.UpperBytes)
            return false;
        const auto Lengths = ParseRecordLengths(Child);
        if (Lengths.size() != Child.RecordCount)
            return false;
        std::uint64_t Wire = 0;
        std::uint64_t Content = 0;
        for (const auto Length : Lengths)
        {
            if (Length < Prism::Test::T56L1::TlsRecordContentOverhead)
                return false;
            Wire += Length + Prism::Test::T56L1::TlsRecordHeaderBytes;
            Content += Length - Prism::Test::T56L1::TlsRecordContentOverhead;
        }
        return Wire == Child.CiphertextBytes && Content == Child.UpperBytes;
    }

    [[nodiscard]] auto ValidCalibration(const RunResult& Raw1, const RunResult& Raw4) -> bool
    {
        return Raw1.Valid && Raw4.Valid && Raw1.Delta.ReadOperationCount == 0 &&
            Raw4.Delta.ReadOperationCount == 0 && Raw1.Delta.ReadTransferCount == 0 &&
            Raw4.Delta.ReadTransferCount == 0 && Raw1.Delta.WriteOperationCount == 1 &&
            Raw4.Delta.WriteOperationCount == 4 && Raw1.Delta.WriteTransferCount == PayloadBytes &&
            Raw4.Delta.WriteTransferCount == PayloadBytes && Raw1.Child.UpperBytes == PayloadBytes &&
            Raw4.Child.UpperBytes == PayloadBytes && Raw1.Child.UpperCalls == 1 &&
            Raw4.Child.UpperCalls == 4 && Raw1.Child.RecordCount == 0 && Raw4.Child.RecordCount == 0;
    }

    [[nodiscard]] auto ClassifyFallback(const RunResult& Run, const bool CounterSensitive) -> std::string
    {
        if (!Run.Valid || !CounterSensitive || Run.Child.WrapperStartWrites == 0 ||
            !ValidateRecordClosure(Run.Child) || Run.Child.DirectSelected ||
            Run.Child.DirectStatus != "not_run" || Run.Child.DirectLeaseProbe != "not_run")
            return "H0";
        if (Run.Delta.WriteTransferCount != Run.Child.CiphertextBytes)
            return "H0";
        if (Run.Delta.WriteOperationCount == Run.Child.RecordCount)
            return "H1";
        if (Run.Delta.WriteOperationCount > 0 && Run.Delta.WriteOperationCount < Run.Child.RecordCount)
            return "H2";
        return "H3";
    }

    [[nodiscard]] auto JsonIo(const ProcessIoCounters& Value) -> std::string
    {
        std::ostringstream Output;
        Output << "{\"ReadOperationCount\":" << Value.ReadOperationCount
               << ",\"WriteOperationCount\":" << Value.WriteOperationCount
               << ",\"OtherOperationCount\":" << Value.OtherOperationCount
               << ",\"ReadTransferCount\":" << Value.ReadTransferCount
               << ",\"WriteTransferCount\":" << Value.WriteTransferCount
               << ",\"OtherTransferCount\":" << Value.OtherTransferCount << '}';
        return Output.str();
    }

    void WriteJson(const RunResult& Run, const std::string& Classification, const bool CounterSensitive,
        const RunResult& Raw1, const RunResult& Raw4, const std::filesystem::path& Path,
        const std::string& ParentSourceHash, const std::string& ChildSourceHash,
        const std::string& ParentExeHash, const std::string& ChildExeHash)
    {
        std::ofstream Output(Path, std::ios::app);
        const auto& Child = Run.Child;
        Output << "{\"schema\":\"t56-l1-io/1\",\"runId\":\"" << Run.RunId << "\",\"arm\":\""
               << ArmName(Run.SelectedArm) << "\",\"repeat\":" << Run.Repeat
               << ",\"parentPid\":" << ::GetCurrentProcessId() << ",\"childPid\":" << Run.ChildPid
               << ",\"parentSourceHash\":\"" << ParentSourceHash << "\",\"childSourceHash\":\""
               << ChildSourceHash << "\",\"parentExeHash\":\"" << ParentExeHash << "\",\"childExeHash\":\""
               << ChildExeHash << "\",\"upperCalls\":" << Child.UpperCalls
               << ",\"upperBytes\":" << Child.UpperBytes << ",\"recordCount\":" << Child.RecordCount
               << ",\"recordLengths\":" << Child.RecordLengths
               << ",\"ciphertextBytes\":" << Child.CiphertextBytes
               << ",\"recordContentBytes\":" << Child.RecordContentBytes
               << ",\"recordWireBytes\":" << Child.RecordWireBytes
               << ",\"emptyRecordCount\":" << Child.EmptyRecordCount
               << ",\"unparsedTail\":" << Child.UnparsedTail
               << ",\"peerPlaintextOk\":" << (Run.PeerOk ? "true" : "false")
               << ",\"completed\":" << (Child.Completed ? "true" : "false")
               << ",\"timedOut\":" << ((Run.TimedOut || Child.TimedOut) ? "true" : "false")
               << ",\"failure\":" << (Run.Valid && Classification != "H0" ? 0 : 1) << ",\"directStatus\":\""
               << Child.DirectStatus << "\",\"directSelected\":" << (Child.DirectSelected ? "true" : "false")
               << ",\"directLeaseProbe\":\"" << Child.DirectLeaseProbe
               << "\",\"wrapperStartWrites\":" << Child.WrapperStartWrites
               << ",\"wrapperBytes\":" << Child.WrapperBytes << ",\"partialMode\":\"" << Child.PartialMode
               << "\",\"processWriteOps\":" << Run.Delta.WriteOperationCount
               << ",\"processWriteBytes\":" << Run.Delta.WriteTransferCount
               << ",\"before\":" << JsonIo(Run.Before) << ",\"after\":" << JsonIo(Run.After)
               << ",\"delta\":" << JsonIo(Run.Delta) << ",\"raw1WriteOps\":" << Raw1.Delta.WriteOperationCount
               << ",\"raw1WriteBytes\":" << Raw1.Delta.WriteTransferCount
               << ",\"raw4WriteOps\":" << Raw4.Delta.WriteOperationCount
               << ",\"raw4WriteBytes\":" << Raw4.Delta.WriteTransferCount
               << ",\"counterSensitive\":" << (CounterSensitive ? "true" : "false")
               << ",\"classification\":\"" << Classification << "\",\"directClassification\":\"INCONCLUSIVE\""
               << ",\"handshakeBeforeBaseline\":" << (Run.HandshakeBeforeBaseline ? "true" : "false")
               << ",\"stdioInWindow\":" << (Run.StdioInWindow ? "true" : "false")
               << ",\"peerReadInParent\":" << (Run.PeerReadInParent ? "true" : "false")
               << ",\"closeAfterSnapshot\":" << (Run.CloseAfterSnapshot ? "true" : "false")
               << ",\"otherAccounting\":\"recorded_not_used_for_write_classification\""
               << ",\"childExitCode\":" << Run.ChildExitCode << ",\"tcpInfoStatus\":\"not_run\""
               << ",\"etwStatus\":\"not_attempted\"}\n";
    }
#endif
} // namespace

TEST(T56L1IoCountTest, ProcessWriteBoundary)
{
#ifdef _WIN32
    const auto ParentSource =
        std::filesystem::path{PRISM_TEST_REPO_ROOT} / "Test/Prism/Transport/Tls/T56L1IoCountTest.cpp";
    const auto ChildSource =
        std::filesystem::path{PRISM_TEST_REPO_ROOT} / "Test/Prism/Transport/Tls/T56L1Child.cpp";
    const auto ParentExe = std::filesystem::path{T56L1_PARENT_EXE};
    const auto ChildExe = std::filesystem::path{T56L1_CHILD_EXE};
    const auto ParentSourceHash = Sha256File(ParentSource);
    const auto ChildSourceHash = Sha256File(ChildSource);
    const auto ParentExeHash = Sha256File(ParentExe);
    const auto ChildExeHash = Sha256File(ChildExe);
    const auto Tick = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto OutputRoot = std::filesystem::path{PRISM_TEST_REPO_ROOT} / "build" /
        ("T56L1Evidence-" + std::to_string(static_cast<unsigned long long>(::GetCurrentProcessId())) + "-" +
            std::to_string(Tick));
    const auto JsonPath = OutputRoot / "t56-l1-io.jsonl";
    std::filesystem::create_directories(OutputRoot);

    const auto Raw1A = RunArm(Arm::Raw1, 1, OutputRoot);
    const auto Raw1B = RunArm(Arm::Raw1, 2, OutputRoot);
    const auto Raw4A = RunArm(Arm::Raw4, 1, OutputRoot);
    const auto Raw4B = RunArm(Arm::Raw4, 2, OutputRoot);
    const auto CounterSensitive = ValidCalibration(Raw1A, Raw4A) && ValidCalibration(Raw1B, Raw4B) &&
        Raw1A.Delta.WriteOperationCount == Raw1B.Delta.WriteOperationCount &&
        Raw4A.Delta.WriteOperationCount == Raw4B.Delta.WriteOperationCount &&
        Raw1A.Delta.WriteTransferCount == Raw1B.Delta.WriteTransferCount &&
        Raw4A.Delta.WriteTransferCount == Raw4B.Delta.WriteTransferCount;

    const auto RawClassification = CounterSensitive ? "calibration" : "H0";
    WriteJson(Raw1A, RawClassification, CounterSensitive, Raw1A, Raw4A, JsonPath, ParentSourceHash,
        ChildSourceHash, ParentExeHash, ChildExeHash);
    WriteJson(Raw1B, RawClassification, CounterSensitive, Raw1A, Raw4A, JsonPath, ParentSourceHash,
        ChildSourceHash, ParentExeHash, ChildExeHash);
    WriteJson(Raw4A, RawClassification, CounterSensitive, Raw1A, Raw4A, JsonPath, ParentSourceHash,
        ChildSourceHash, ParentExeHash, ChildExeHash);
    WriteJson(Raw4B, RawClassification, CounterSensitive, Raw1A, Raw4A, JsonPath, ParentSourceHash,
        ChildSourceHash, ParentExeHash, ChildExeHash);

    const auto RawValid = Raw1A.Valid && Raw1B.Valid && Raw4A.Valid && Raw4B.Valid;
    if (!CounterSensitive && RawValid)
        GTEST_SKIP() << "T56-L1 H0: process counters insensitive for child loopback writes";
    ASSERT_TRUE(CounterSensitive) << "raw1/raw4 calibration or raw execution failed; TLS arms not run";
    const auto FallbackA = RunArm(Arm::Fallback, 1, OutputRoot);
    const auto FallbackB = RunArm(Arm::Fallback, 2, OutputRoot);
    const auto ClassificationA = ClassifyFallback(FallbackA, CounterSensitive);
    const auto ClassificationB = ClassifyFallback(FallbackB, CounterSensitive);
    WriteJson(FallbackA, ClassificationA, CounterSensitive, Raw1A, Raw4A, JsonPath, ParentSourceHash,
        ChildSourceHash, ParentExeHash, ChildExeHash);
    WriteJson(FallbackB, ClassificationB, CounterSensitive, Raw1A, Raw4A, JsonPath, ParentSourceHash,
        ChildSourceHash, ParentExeHash, ChildExeHash);

    EXPECT_TRUE(FallbackA.Valid);
    EXPECT_TRUE(FallbackB.Valid);
    EXPECT_EQ(ClassificationA, ClassificationB);
    if (ClassificationA == "H0" || ClassificationB == "H0")
        ADD_FAILURE() << "fallback process-write measurement was H0/INCONCLUSIVE";
    if (ClassificationA == "H3" || ClassificationB == "H3")
        std::cout << "T56L1 INCONCLUSIVE: process counters did not decide H1/H2\n";
#else
    GTEST_SKIP() << "T56-L1 uses Windows process/event APIs";
#endif
}
