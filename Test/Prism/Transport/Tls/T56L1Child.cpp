/** @file T56L1Child.cpp @brief T56-L1 隔离 child：TLS server / raw write 与 post-window 结果。 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "T56L1Common.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace
{
    namespace Net = boost::asio;
    using Prism::Test::T56L1::Arm;
    using Prism::Test::T56L1::ArmName;
    using Prism::Test::T56L1::ChildResult;
    using Prism::Test::T56L1::EventNames;
    using Prism::Test::T56L1::IsTlsArm;
    using Prism::Test::T56L1::LengthsJson;
    using Prism::Test::T56L1::MakeEventNames;
    using Prism::Test::T56L1::MakePayload;
    using Prism::Test::T56L1::ParseArm;
    using Prism::Test::T56L1::ParseRecords;
    using Prism::Test::T56L1::PayloadBytes;
    using Prism::Test::T56L1::SerializeChildResult;

    constexpr std::byte PayloadValue{0x5A};

    struct Options final
    {
        std::uint16_t Port{0};
        Arm SelectedArm{Arm::Fallback};
        std::filesystem::path ResultPath;
        std::string RunId;
    };

    [[nodiscard]] auto ParseOptions(const int Count, char** Arguments, Options& Result) -> bool
    {
        for (int Index = 1; Index < Count; ++Index)
        {
            const std::string_view Argument{Arguments[Index]};
            if (Argument.starts_with("--port="))
            {
                const auto Value = Argument.substr(7);
                std::uint64_t Parsed = 0;
                const auto Outcome = std::from_chars(Value.data(), Value.data() + Value.size(), Parsed);
                if (Outcome.ec != std::errc{} || Parsed == 0 || Parsed > 65535)
                    return false;
                Result.Port = static_cast<std::uint16_t>(Parsed);
            }
            else if (Argument.starts_with("--arm="))
            {
                if (!ParseArm(Argument.substr(6), Result.SelectedArm))
                    return false;
            }
            else if (Argument.starts_with("--result="))
                Result.ResultPath = std::string{Argument.substr(9)};
            else if (Argument.starts_with("--run-id="))
                Result.RunId = std::string{Argument.substr(9)};
            else
                return false;
        }
        return Result.Port != 0 && !Result.ResultPath.empty() && !Result.RunId.empty();
    }

#ifdef _WIN32
    [[nodiscard]] auto Wide(const std::string_view Text) -> std::wstring
    {
        return std::wstring{Text.begin(), Text.end()};
    }

    struct EventHandles final
    {
        HANDLE Ready{nullptr};
        HANDLE BaseAcked{nullptr};
        HANDLE Start{nullptr};
        HANDLE Done{nullptr};
        HANDLE LogGo{nullptr};
        HANDLE ResultReady{nullptr};
        HANDLE Stop{nullptr};
        HANDLE Fail{nullptr};

        ~EventHandles()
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

        auto Open(const EventNames& Names) -> bool
        {
            const auto OpenOne = [](const std::string& Name) -> HANDLE
            { return ::OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, Wide(Name).c_str()); };
            Ready = OpenOne(Names.Ready);
            BaseAcked = OpenOne(Names.BaseAcked);
            Start = OpenOne(Names.Start);
            Done = OpenOne(Names.Done);
            LogGo = OpenOne(Names.LogGo);
            ResultReady = OpenOne(Names.ResultReady);
            Stop = OpenOne(Names.Stop);
            Fail = OpenOne(Names.Fail);
            return Ready && BaseAcked && Start && Done && LogGo && ResultReady && Stop && Fail;
        }

        [[nodiscard]] static auto Signal(const HANDLE Event) noexcept -> bool
        {
            return Event != nullptr && ::SetEvent(Event) != FALSE;
        }

        [[nodiscard]] static auto Wait(const HANDLE Event) noexcept -> bool
        {
            return Event != nullptr &&
                ::WaitForSingleObject(Event, Prism::Test::T56L1::ChildTimeoutMs) == WAIT_OBJECT_0;
        }
    };
#else
    struct EventHandles final
    {
        auto Open(const EventNames&) -> bool
        {
            return false;
        }
        static auto Signal(const int) noexcept -> bool
        {
            return false;
        }
        static auto Wait(const int) noexcept -> bool
        {
            return false;
        }
    };
#endif

    class RecordingTransmission final : public Prism::Transmission
    {
    public:
        using Completion = Prism::Transmission::Completion;

        struct SnapshotData final
        {
            std::size_t StartWrites{0};
            std::size_t OuterRequestBytes{0};
            std::size_t CompletedBytes{0};
            std::vector<std::byte> Ciphertext;
        };

        explicit RecordingTransmission(Prism::SharedTransmission Inner)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto AcquireRelayStream() -> std::unique_ptr<Prism::Transport::IByteStream> override
        {
            return {};
        }

        auto BeginCapture() noexcept -> void
        {
            Capturing_ = true;
            StartWrites_ = 0;
            OuterRequestBytes_ = 0;
            CompletedBytes_ = 0;
            Ciphertext_.clear();
        }

        [[nodiscard]] auto Snapshot() const -> SnapshotData
        {
            return {StartWrites_, OuterRequestBytes_, CompletedBytes_, Ciphertext_};
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            if (!Capturing_)
            {
                Inner_->WriteSome(Buffer, std::move(Handler));
                return;
            }
            ++StartWrites_;
            OuterRequestBytes_ += Buffer.size();
            auto Requested = std::vector<std::byte>(Buffer.begin(), Buffer.end());
            Inner_->WriteSome(Buffer, WriteCompletion(*this, std::move(Requested), std::move(Handler)));
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        class WriteCompletion final : public Prism::Transport::Detail::AssociatedCompletion<Completion>
        {
        public:
            WriteCompletion(RecordingTransmission& Owner, std::vector<std::byte> Requested,
                Completion Handler)
                : AssociatedCompletion(std::move(Handler)), Owner_(&Owner), Requested_(std::move(Requested))
            {
            }

            auto operator()(Prism::IoResult Result) -> void
            {
                Owner_->CompleteWrite(Requested_, Result);
                std::move(this->Handler_)(std::move(Result));
            }

        private:
            RecordingTransmission* Owner_;
            std::vector<std::byte> Requested_;
        };

        auto CompleteWrite(const std::vector<std::byte>& Requested, const Prism::IoResult& Result) -> void
        {
            const auto Count = (std::min)(Result.Bytes, Requested.size());
            Ciphertext_.insert(Ciphertext_.end(), Requested.begin(), Requested.begin() + Count);
            CompletedBytes_ += Count;
        }

        Prism::SharedTransmission Inner_;
        bool Capturing_{false};
        std::size_t StartWrites_{0};
        std::size_t OuterRequestBytes_{0};
        std::size_t CompletedBytes_{0};
        std::vector<std::byte> Ciphertext_;
    };

    [[nodiscard]] auto ConfigureServerContext(Net::ssl::context& Context) -> bool
    {
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        Context.use_certificate_chain_file((Repository / "cert.pem").string());
        Context.use_private_key_file((Repository / "key.pem").string(), Net::ssl::context::pem);
        return SSL_CTX_set_min_proto_version(Context.native_handle(), TLS1_3_VERSION) == 1 &&
            SSL_CTX_set_max_proto_version(Context.native_handle(), TLS1_3_VERSION) == 1 &&
            SSL_CTX_set_num_tickets(Context.native_handle(), 0) == 1;
    }

    [[nodiscard]] auto VerifyTls(const SSL* const Handle) -> bool
    {
        const auto* Cipher = SSL_get_current_cipher(Handle);
        return SSL_version(Handle) == TLS1_3_VERSION && Cipher != nullptr &&
            std::string_view{SSL_CIPHER_get_name(Cipher)} == "TLS_AES_128_GCM_SHA256";
    }

    auto ThrowIfFailed(const Prism::IoResult& Result, const char* const What) -> void
    {
        if (Result.Failure.Failed())
            throw std::runtime_error(std::string{What} + " failed");
    }

    [[nodiscard]] auto WriteTls(const std::shared_ptr<Prism::Transport::TlsStream>& Stream,
        const std::vector<std::byte>& Payload, std::size_t& Calls, std::size_t& Bytes) -> Net::awaitable<void>
    {
        std::size_t Offset = 0;
        while (Offset < Payload.size())
        {
            const auto Result =
                co_await Stream->WriteRelay(std::span<const std::byte>(Payload).subspan(Offset));
            ThrowIfFailed(Result, "TLS WriteRelay");
            if (Result.Bytes == 0 || Result.Bytes > Payload.size() - Offset)
                throw std::runtime_error("TLS WriteRelay returned an invalid byte count");
            ++Calls;
            Bytes += Result.Bytes;
            Offset += Result.Bytes;
        }
        const auto Drained = co_await Stream->Activity()->Drain();
        if (!Drained.has_value())
            throw std::runtime_error("TLS Activity drain failed");
    }

    [[nodiscard]] auto WriteRaw(Net::ip::tcp::socket& Socket, const Arm SelectedArm,
        const std::vector<std::byte>& Payload, std::size_t& Calls, std::size_t& Bytes) -> Net::awaitable<void>
    {
        if (SelectedArm == Arm::Raw1)
        {
            (void)co_await Net::async_write(Socket, Net::buffer(Payload.data(), Payload.size()),
                Net::use_awaitable);
            Calls = 1;
            Bytes = Payload.size();
            co_return;
        }
        constexpr std::size_t Chunk = PayloadBytes / 4U;
        std::size_t Offset = 0;
        for (std::size_t Index = 0; Index < 4; ++Index)
        {
            const auto Amount = Index == 3 ? PayloadBytes - Offset : Chunk;
            (void)co_await Net::async_write(Socket, Net::buffer(Payload.data() + Offset, Amount),
                Net::use_awaitable);
            ++Calls;
            Bytes += Amount;
            Offset += Amount;
        }
    }

    [[nodiscard]] auto RunChild(const Options& OptionsValue) -> int
    {
#ifdef _WIN32
        const auto Names = MakeEventNames(OptionsValue.RunId);
        EventHandles Events;
        if (!Events.Open(Names))
            return 2;

        WSADATA WinsockData{};
        if (::WSAStartup(MAKEWORD(2, 2), &WinsockData) != 0)
            return 3;
        const auto Fail = [&](const int Code) -> int
        {
            (void)EventHandles::Signal(Events.Fail);
            ::WSACleanup();
            return Code;
        };
        if (OptionsValue.SelectedArm == Arm::Direct)
            return Fail(2);

        try
        {
            Net::io_context Context;
            auto Executor = Net::make_strand(Context);
            Net::ip::tcp::socket Socket(Executor);
            Socket.connect({Net::ip::address_v4::loopback(), OptionsValue.Port});
            Socket.set_option(Net::ip::tcp::no_delay(true));
            const auto Payload = MakePayload(PayloadValue);

            Net::ssl::context ServerContext{Net::ssl::context::tls_server};
            if (IsTlsArm(OptionsValue.SelectedArm) && !ConfigureServerContext(ServerContext))
                return Fail(4);

            std::shared_ptr<Prism::Transport::Reliable> Reliable;
            std::shared_ptr<RecordingTransmission> Recording;
            std::shared_ptr<Prism::Transport::TlsStream> Stream;
            if (IsTlsArm(OptionsValue.SelectedArm))
            {
                Reliable = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
                Prism::SharedTransmission Root = Reliable;
                if (OptionsValue.SelectedArm == Arm::Fallback)
                {
                    Recording = std::make_shared<RecordingTransmission>(Reliable);
                    Root = Recording;
                }
                Stream = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(Root),
                    ServerContext);
            }

            if (IsTlsArm(OptionsValue.SelectedArm))
            {
                std::exception_ptr HandshakeError;
                bool HandshakeDone = false;
                Net::co_spawn(
                    Executor,
                    [&]() -> Net::awaitable<void>
                    {
                        co_await Stream->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable);
                        if (!VerifyTls(Stream->native_handle()))
                            throw std::runtime_error("server TLS negotiation mismatch");
                        if (Recording)
                            Recording->BeginCapture();
                    },
                    [&](std::exception_ptr Error)
                    {
                        HandshakeError = Error;
                        HandshakeDone = true;
                    });
                Context.run();
                if (HandshakeError || !HandshakeDone)
                    return Fail(5);
            }

            if (!EventHandles::Signal(Events.Ready))
                return Fail(6);
            if (!EventHandles::Wait(Events.BaseAcked) || !EventHandles::Wait(Events.Start))
                return Fail(7);

            std::size_t Calls = 0;
            std::size_t Bytes = 0;
            std::exception_ptr WriteError;
            bool WriteDone = false;
            if (IsTlsArm(OptionsValue.SelectedArm))
            {
                Net::co_spawn(Executor, WriteTls(Stream, Payload, Calls, Bytes),
                    [&](std::exception_ptr Error)
                    {
                        WriteError = Error;
                        WriteDone = true;
                    });
            }
            else
            {
                Net::co_spawn(Executor, WriteRaw(Socket, OptionsValue.SelectedArm, Payload, Calls, Bytes),
                    [&](std::exception_ptr Error)
                    {
                        WriteError = Error;
                        WriteDone = true;
                    });
            }
            Context.restart();
            Context.run();
            if (WriteError || !WriteDone || Bytes != PayloadBytes)
                return Fail(8);

            ChildResult Result;
            Result.Arm = std::string{ArmName(OptionsValue.SelectedArm)};
            Result.UpperCalls = Calls;
            Result.UpperBytes = Bytes;
            Result.Completed = true;
            Result.DirectStatus = "not_run";
            Result.DirectLeaseProbe = "not_run";
            Result.HandshakeBeforeBaseline = true;
            Result.StdioInWindow = false;
            Result.PeerReadInParent = true;
            Result.CloseAfterSnapshot = true;
            Result.TcpInfoStatus = "not_run";
            Result.EtwStatus = "not_attempted";
            if (Recording)
            {
                const auto Snapshot = Recording->Snapshot();
                const auto Parsed = ParseRecords(Snapshot.Ciphertext);
                Result.RecordCount = Parsed.Lengths.size();
                Result.RecordLengths = LengthsJson(Parsed.Lengths);
                Result.CiphertextBytes = Snapshot.Ciphertext.size();
                Result.RecordContentBytes = Parsed.ContentBytes;
                Result.RecordWireBytes = Parsed.WireBytes;
                Result.EmptyRecordCount = Parsed.EmptyRecordCount;
                Result.UnparsedTail = Parsed.UnparsedTail;
                Result.WrapperStartWrites = Snapshot.StartWrites;
                Result.WrapperBytes = Snapshot.OuterRequestBytes;
                if (!Parsed.Valid || Snapshot.CompletedBytes != Snapshot.Ciphertext.size() ||
                    Parsed.UnparsedTail != 0 || Parsed.WireBytes != Snapshot.Ciphertext.size() ||
                    Parsed.ContentBytes != Result.UpperBytes)
                {
                    Result.Failure = 1;
                    Result.FailureReason = "record_or_ciphertext_closure";
                }
            }

            if (!EventHandles::Signal(Events.Done))
                return Fail(9);
            if (!EventHandles::Wait(Events.LogGo))
                return Fail(10);
            std::ofstream Output(OptionsValue.ResultPath, std::ios::binary | std::ios::trunc);
            if (!Output)
                return Fail(11);
            Output << SerializeChildResult(Result);
            Output.close();
            if (!EventHandles::Signal(Events.ResultReady))
                return Fail(12);
            if (!EventHandles::Wait(Events.Stop))
                return Fail(13);
            ::WSACleanup();
            return Result.Failure == 0 ? 0 : 14;
        }
        catch (...)
        {
            return Fail(15);
        }
#else
        (void)OptionsValue;
        return 0;
#endif
    }
} // namespace

auto main(const int Count, char** Arguments) -> int
{
#ifdef _WIN32
    Options OptionsValue;
    if (!ParseOptions(Count, Arguments, OptionsValue))
        return 1;
    return RunChild(OptionsValue);
#else
    (void)Count;
    (void)Arguments;
    return 0;
#endif
}
