/** @file TlsPathCostTest.cpp @brief T69 同进程 TLS 路径成本阶梯；仅用于机制归因，不是 G1 screen。 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <gtest/gtest.h>
#include <openssl/bio.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../Core/Resources.hpp"
#include "TlsPathCostSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;
    namespace Cost = Prism::Test::TlsPathCost;
    using Cost::ArmResult;
    using Cost::Sample;
    using Net::experimental::awaitable_operators::operator&&;

    constexpr auto ArmDeadline = std::chrono::minutes(5);
    constexpr std::size_t FullCheckEveryChunks = 256;
    constexpr std::string_view VerificationText =
        "offset-header-each-16KiB; full-body-every-256-chunks-in-timed-windows; "
        "full-64MiB-unmeasured-correctness-pass";

    struct TransferCounters final
    {
        std::size_t Bytes{0};
        std::size_t WriteCalls{0};
        std::size_t ReadCalls{0};
    };

    struct TransferObservation final
    {
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
    };

    struct SampleIdentity final
    {
        std::string Arm;
        std::string Phase;
        std::size_t Repeat{0};
    };

    struct TransferOptions final
    {
        std::size_t Bytes{0};
        std::uint64_t Seed{0};
        bool FullVerify{false};
        bool Timed{true};
    };

    [[nodiscard]] auto ExceptionText(const std::exception_ptr& Failure) -> std::string
    {
        if (!Failure)
            return {};
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::exception& Error)
        {
            return Error.what();
        }
        catch (...)
        {
            return "unknown exception";
        }
    }

    template <class Writer, class Reader>
    auto MeasureConcurrent(Writer& Write, Reader& Read, const bool Timed)
        -> Net::awaitable<TransferObservation>
    {
        if (!Timed)
        {
            co_await (Write() && Read());
            co_return TransferObservation{};
        }
        const auto CpuStart = Cost::ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        co_await (Write() && Read());
        const auto WallEnd = std::chrono::steady_clock::now();
        const auto CpuEnd = Cost::ProcessCpuNanoseconds();
        const auto CpuDelta = CpuEnd >= CpuStart ? CpuEnd - CpuStart : 0;
        co_return TransferObservation{
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
            CpuDelta};
    }

    [[nodiscard]] auto MakeSample(const SampleIdentity& Identity, const TransferCounters& Counters,
        const TransferObservation& Observation) -> Sample
    {
        return {Identity.Arm, Identity.Phase, Identity.Repeat, Observation.WallNs, Observation.CpuNs,
            Counters.Bytes, Counters.WriteCalls, Counters.ReadCalls, true, {}};
    }

    /** @brief BoringSSL 双 SSL 通过 BIO pair 互联；无 Asio、socket 或内核 I/O。 */
    class MemoryTlsPair final
    {
    public:
        explicit MemoryTlsPair(Cost::TlsContexts& Contexts)
            : Client_(SSL_new(Contexts.Client.native_handle()), &SSL_free),
              Server_(SSL_new(Contexts.Server.native_handle()), &SSL_free)
        {
            if (!Client_ || !Server_)
                throw std::runtime_error("could not allocate BoringSSL objects");
            BIO* ClientBio = nullptr;
            BIO* ServerBio = nullptr;
            if (BIO_new_bio_pair(&ClientBio, 256U * 1024U, &ServerBio, 256U * 1024U) != 1)
            {
                BIO_free(ClientBio);
                BIO_free(ServerBio);
                throw std::runtime_error("could not create BoringSSL BIO pair");
            }
            SSL_set_bio(Client_.get(), ClientBio, ClientBio);
            SSL_set_bio(Server_.get(), ServerBio, ServerBio);
            SSL_set_connect_state(Client_.get());
            SSL_set_accept_state(Server_.get());
            if (SSL_set_tlsext_host_name(Client_.get(), "localhost") != 1 ||
                SSL_set1_host(Client_.get(), "localhost") != 1)
                throw std::runtime_error("could not configure BoringSSL client hostname");
            Handshake();
        }

        [[nodiscard]] auto Metadata() const -> Cost::TlsMetadata
        {
            return Cost::InspectTls(Client_.get());
        }

        auto Transfer(TransferOptions Options, TransferCounters& Counters) -> TransferObservation
        {
            auto Sent = Cost::MakeChunkTemplate(Options.Seed);
            auto Expected = Sent;
            std::vector<std::byte> Received(Cost::WriteBytes);
            const auto CpuStart = Options.Timed ? Cost::ProcessCpuNanoseconds() : 0;
            const auto WallStart =
                Options.Timed ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
            for (std::size_t Offset = 0; Offset < Options.Bytes; Offset += Cost::WriteBytes)
            {
                Cost::SetChunkOffset(Sent, Offset);
                if (SSL_write(Client_.get(), Sent.data(), static_cast<int>(Sent.size())) !=
                    static_cast<int>(Sent.size()))
                    throw std::runtime_error("BoringSSL memory SSL_write did not accept one chunk");
                ++Counters.WriteCalls;
                std::size_t Read = 0;
                while (Read != Received.size())
                {
                    const auto Count = SSL_read(Server_.get(), Received.data() + Read,
                        static_cast<int>(Received.size() - Read));
                    if (Count <= 0)
                        throw std::runtime_error("BoringSSL memory SSL_read did not return a full chunk");
                    Read += static_cast<std::size_t>(Count);
                }
                if (Options.FullVerify || (Offset / Cost::WriteBytes) % FullCheckEveryChunks == 0)
                {
                    Cost::SetChunkOffset(Expected, Offset);
                    if (!Cost::MatchesChunk(Expected, Received))
                        throw std::runtime_error("BoringSSL memory peer plaintext mismatch");
                }
                else if (!Cost::MatchesChunkHeader(Received, Offset))
                {
                    throw std::runtime_error("BoringSSL memory peer offset mismatch");
                }
                ++Counters.ReadCalls;
                Counters.Bytes += Cost::WriteBytes;
            }
            if (!Options.Timed)
                return {};
            const auto WallEnd = std::chrono::steady_clock::now();
            const auto CpuEnd = Cost::ProcessCpuNanoseconds();
            const auto CpuDelta = CpuEnd >= CpuStart ? CpuEnd - CpuStart : 0;
            return {static_cast<std::uint64_t>(
                        std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
                CpuDelta};
        }

        auto Shutdown() -> void
        {
            const auto ClientResult = SSL_shutdown(Client_.get());
            const auto ServerResult = SSL_shutdown(Server_.get());
            if (ClientResult < 0 || ServerResult < 0)
                throw std::runtime_error("BoringSSL memory shutdown failed");
        }

    private:
        auto Handshake() -> void
        {
            bool ClientDone = false;
            bool ServerDone = false;
            for (std::size_t Attempt = 0; Attempt < 1024 && (!ClientDone || !ServerDone); ++Attempt)
            {
                if (!ClientDone)
                    ClientDone = Progress(Client_.get(), "client");
                if (!ServerDone)
                    ServerDone = Progress(Server_.get(), "server");
            }
            if (!ClientDone || !ServerDone)
                throw std::runtime_error("BoringSSL memory handshake did not complete");
            const auto Metadata = Cost::InspectTls(Client_.get());
            if (!Metadata.PeerVerified)
                throw std::runtime_error("BoringSSL memory client did not verify its peer");
        }

        [[nodiscard]] static auto Progress(SSL* Connection, const char* Side) -> bool
        {
            const auto Result = SSL_do_handshake(Connection);
            if (Result == 1)
                return true;
            const auto Error = SSL_get_error(Connection, Result);
            if (Error == SSL_ERROR_WANT_READ || Error == SSL_ERROR_WANT_WRITE)
                return false;
            throw std::runtime_error(std::string("BoringSSL ") + Side + " handshake failed");
        }

        std::unique_ptr<SSL, decltype(&SSL_free)> Client_;
        std::unique_ptr<SSL, decltype(&SSL_free)> Server_;
    };

    class AsioArmState final
    {
    public:
        using Stream = Net::ssl::stream<Net::ip::tcp::socket>;

        std::shared_ptr<Stream> Server;
        std::shared_ptr<Stream> Peer;
        std::vector<Sample> Samples;
        bool TimedOut{false};
        bool Finished{false};
        bool Completed{false};
        bool CorrectnessPassed{false};
        std::exception_ptr Failure;
    };

    auto RunAsioSession(const std::shared_ptr<AsioArmState> State, Cost::TlsContexts& Contexts)
        -> Net::awaitable<void>
    {
        try
        {
            co_await (State->Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                State->Peer->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
            const auto Metadata = Cost::InspectTls(State->Peer->native_handle());
            if (!Metadata.PeerVerified)
                throw std::runtime_error("Asio SSL client did not verify its peer");

            auto Chunk = Cost::MakeChunkTemplate(0xA51AULL);
            auto Expected = Chunk;
            std::vector<std::byte> Received(Cost::WriteBytes);
            auto RunTransfer = [&](TransferOptions Options,
                                   TransferCounters& Counters) -> Net::awaitable<TransferObservation>
            {
                auto Write = [&]() -> Net::awaitable<void>
                {
                    for (std::size_t Offset = 0; Offset < Options.Bytes; Offset += Cost::WriteBytes)
                    {
                        Cost::SetChunkOffset(Chunk, Offset);
                        const auto Written =
                            co_await Net::async_write(*State->Server, Net::buffer(Chunk), Net::use_awaitable);
                        if (Written != Chunk.size())
                            throw std::runtime_error("Asio SSL write returned a short chunk");
                        ++Counters.WriteCalls;
                    }
                };
                auto Read = [&]() -> Net::awaitable<void>
                {
                    for (std::size_t Offset = 0; Offset < Options.Bytes; Offset += Cost::WriteBytes)
                    {
                        co_await Net::async_read(*State->Peer, Net::buffer(Received), Net::use_awaitable);
                        if (Options.FullVerify || (Offset / Cost::WriteBytes) % FullCheckEveryChunks == 0)
                        {
                            Cost::SetChunkOffset(Expected, Offset);
                            if (!Cost::MatchesChunk(Expected, Received))
                                throw std::runtime_error("Asio SSL peer plaintext mismatch");
                        }
                        else if (!Cost::MatchesChunkHeader(Received, Offset))
                        {
                            throw std::runtime_error("Asio SSL peer offset mismatch");
                        }
                        ++Counters.ReadCalls;
                        Counters.Bytes += Cost::WriteBytes;
                    }
                };
                co_return co_await MeasureConcurrent(Write, Read, Options.Timed);
            };

            TransferCounters WarmupCounters;
            auto Warmup = co_await RunTransfer({Cost::WarmupBytes, 0, false, true}, WarmupCounters);
            State->Samples.push_back(MakeSample({"AsioSslLoopback", "warmup", 0}, WarmupCounters, Warmup));

            for (std::size_t Repeat = 0; Repeat < Cost::Repeats; ++Repeat)
            {
                TransferCounters Counters;
                auto Observation = co_await RunTransfer({Cost::PayloadBytes, 0, false, true}, Counters);
                State->Samples.push_back(
                    MakeSample({"AsioSslLoopback", "measured", Repeat}, Counters, Observation));
            }
            TransferCounters CorrectnessCounters;
            (void)co_await RunTransfer({Cost::WarmupBytes, 0, true, false}, CorrectnessCounters);
            State->CorrectnessPassed = true;

            co_await (State->Server->async_shutdown(Net::use_awaitable) &&
                State->Peer->async_shutdown(Net::use_awaitable));
            State->Completed = true;
        }
        catch (...)
        {
            State->Failure = std::current_exception();
        }
        boost::system::error_code Ignored;
        State->Server->next_layer().close(Ignored);
        State->Peer->next_layer().close(Ignored);
    }

    auto RunAsioSslArm(Cost::TlsContexts& Contexts) -> ArmResult
    {
        ArmResult Result;
        Result.Arm = "AsioSslLoopback";
        Result.Path = "boost::asio::ssl::stream<tcp::socket>; real loopback TCP; "
                      "production TLS leaf options TCP_NODELAY, OS-default buffers";
        Result.Verification = std::string{VerificationText};
        Net::io_context Context;
        const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
        try
        {
            auto Pair = Cost::ConnectLoopback(Strand);
            const auto ServerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Server);
            const auto PeerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Peer);
            auto State = std::make_shared<AsioArmState>();
            Result.SocketOptions = Cost::DescribeSocketOptions(ServerOptions, PeerOptions);
            State->Server = std::make_shared<AsioArmState::Stream>(std::move(Pair.Server), Contexts.Server);
            State->Peer = std::make_shared<AsioArmState::Stream>(std::move(Pair.Peer), Contexts.Client);
            if (SSL_set1_host(State->Peer->native_handle(), "localhost") != 1)
                throw std::runtime_error("could not configure Asio SSL hostname");
            auto Deadline = std::make_shared<Net::steady_timer>(Strand);
            Deadline->expires_after(ArmDeadline);
            Deadline->async_wait(
                [State, &Context](const boost::system::error_code Error)
                {
                    if (Error)
                        return;
                    State->TimedOut = true;
                    boost::system::error_code Ignored;
                    if (State->Server)
                        State->Server->next_layer().close(Ignored);
                    if (State->Peer)
                        State->Peer->next_layer().close(Ignored);
                    Context.stop();
                });
            Net::co_spawn(Strand, RunAsioSession(State, Contexts),
                [State, Deadline](std::exception_ptr Failure)
                {
                    if (Failure && !State->Failure)
                        State->Failure = std::move(Failure);
                    State->Finished = true;
                    (void)Deadline->cancel();
                });
            Context.run();
            Result.Samples = State->Samples;
            Result.Failure = State->Failure;
            Result.FailureText = ExceptionText(State->Failure);
            Result.TimedOut = State->TimedOut;
            Result.Completed = State->Completed && State->Finished && !State->Failure && !State->TimedOut;
            Result.CorrectnessPassed = State->CorrectnessPassed;
            if (State->TimedOut)
                Result.FailureText = "Asio SSL arm timed out";
            else if (!State->Finished && Result.FailureText.empty())
                Result.FailureText = "Asio SSL arm did not complete";
            if (State->Peer)
            {
                Result.TlsVersion = SSL_get_version(State->Peer->native_handle());
                if (const auto* Cipher = SSL_get_current_cipher(State->Peer->native_handle()))
                    Result.Cipher = SSL_CIPHER_get_name(Cipher);
                Result.PeerVerified = SSL_get_verify_result(State->Peer->native_handle()) == X509_V_OK;
            }
        }
        catch (...)
        {
            Result.Failure = std::current_exception();
            Result.FailureText = ExceptionText(Result.Failure);
        }
        return Result;
    }

    class PrismArmState final
    {
    public:
        std::shared_ptr<Transport::Reliable> ServerCarrier;
        std::shared_ptr<Transport::Reliable> PeerCarrier;
        std::shared_ptr<Transport::TlsStream> Server;
        std::shared_ptr<Transport::TlsStream> Peer;
        Cost::TlsMetadata Metadata;
        std::string SocketOptions;
        std::vector<Sample> Samples;
        bool TimedOut{false};
        bool Finished{false};
        bool Completed{false};
        bool CorrectnessPassed{false};
        std::exception_ptr Failure;
    };

    auto FinishPrismArm(const std::shared_ptr<PrismArmState> State) -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        const auto Record = [&Failure](std::exception_ptr Error)
        {
            if (!Failure && Error)
                Failure = std::move(Error);
        };
        if (State->Server)
        {
            try
            {
                const auto Shutdown = co_await State->Server->WriteShutdownRelay();
                if (!Shutdown)
                    throw std::runtime_error("Prism server TLS write shutdown failed");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        if (State->Peer)
        {
            try
            {
                const auto Shutdown = co_await State->Peer->WriteShutdownRelay();
                if (!Shutdown)
                    throw std::runtime_error("Prism peer TLS write shutdown failed");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        if (State->Server)
        {
            try
            {
                const auto Drained = co_await State->Server->Activity()->Drain();
                if (!Drained)
                    throw std::runtime_error("Prism server TLS activity did not drain");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        if (State->Peer)
        {
            try
            {
                const auto Drained = co_await State->Peer->Activity()->Drain();
                if (!Drained)
                    throw std::runtime_error("Prism peer TLS activity did not drain");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        State->Server.reset();
        State->Peer.reset();
        for (const auto& Carrier : {State->ServerCarrier, State->PeerCarrier})
        {
            if (!Carrier)
                continue;
            try
            {
                const auto Receipt = co_await Prism::Testing::CloseFixture(Carrier);
                if (!Receipt.Succeeded())
                    throw std::runtime_error("Prism Reliable close or drain failed");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto RunPrismSession(const std::shared_ptr<PrismArmState> State, Cost::TlsContexts& Contexts,
        const Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        try
        {
            auto Pair = Cost::ConnectLoopback(Executor);
            const auto ServerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Server);
            const auto PeerOptions = Cost::ConfigureProductionTlsSocketOptions(Pair.Peer);
            State->SocketOptions = Cost::DescribeSocketOptions(ServerOptions, PeerOptions);
            State->ServerCarrier = std::make_shared<Transport::Reliable>(std::move(Pair.Server));
            State->PeerCarrier = std::make_shared<Transport::Reliable>(std::move(Pair.Peer));
            State->Peer = std::make_shared<Transport::TlsStream>(Transport::Connector(State->PeerCarrier),
                Contexts.Client);
            State->Server = std::make_shared<Transport::TlsStream>(Transport::Connector(State->ServerCarrier),
                Contexts.Server);
            if (SSL_set1_host(State->Peer->native_handle(), "localhost") != 1)
                throw std::runtime_error("could not configure Prism TLS hostname");
            co_await (State->Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                State->Peer->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
            const auto Metadata = Cost::InspectTls(State->Peer->native_handle());
            if (!Metadata.PeerVerified)
                throw std::runtime_error("Prism TLS client did not verify its peer");
            State->Metadata = Metadata;

            auto Chunk = Cost::MakeChunkTemplate(0xB63BULL);
            auto Expected = Chunk;
            std::vector<std::byte> Received(Cost::WriteBytes);
            auto RunTransfer = [&](TransferOptions Options,
                                   TransferCounters& Counters) -> Net::awaitable<TransferObservation>
            {
                auto Write = [&]() -> Net::awaitable<void>
                {
                    for (std::size_t Offset = 0; Offset < Options.Bytes; Offset += Cost::WriteBytes)
                    {
                        Cost::SetChunkOffset(Chunk, Offset);
                        const auto Written = co_await State->Server->WriteRelay(
                            std::span<const std::byte>(Chunk.data(), Chunk.size()));
                        if (Written.Failure.Failed() || Written.Bytes != Chunk.size())
                            throw std::runtime_error("Prism TLS WriteRelay returned a short chunk");
                        ++Counters.WriteCalls;
                    }
                };
                auto Read = [&]() -> Net::awaitable<void>
                {
                    for (std::size_t Offset = 0; Offset < Options.Bytes; Offset += Cost::WriteBytes)
                    {
                        std::size_t ReadBytes = 0;
                        while (ReadBytes != Received.size())
                        {
                            const auto Part = co_await State->Peer->ReadRelay(std::span<std::byte>(
                                Received.data() + ReadBytes, Received.size() - ReadBytes));
                            if (Part.Failure.Failed() || Part.Bytes == 0)
                                throw std::runtime_error("Prism TLS ReadRelay did not return data");
                            ReadBytes += Part.Bytes;
                        }
                        if (Options.FullVerify || (Offset / Cost::WriteBytes) % FullCheckEveryChunks == 0)
                        {
                            Cost::SetChunkOffset(Expected, Offset);
                            if (!Cost::MatchesChunk(Expected, Received))
                                throw std::runtime_error("Prism TLS peer plaintext mismatch");
                        }
                        else if (!Cost::MatchesChunkHeader(Received, Offset))
                        {
                            throw std::runtime_error("Prism TLS peer offset mismatch");
                        }
                        ++Counters.ReadCalls;
                        Counters.Bytes += Cost::WriteBytes;
                    }
                };
                co_return co_await MeasureConcurrent(Write, Read, Options.Timed);
            };

            TransferCounters WarmupCounters;
            auto Warmup = co_await RunTransfer({Cost::WarmupBytes, 0, false, true}, WarmupCounters);
            State->Samples.push_back(
                MakeSample({"PrismTlsRelayLoopback", "warmup", 0}, WarmupCounters, Warmup));

            for (std::size_t Repeat = 0; Repeat < Cost::Repeats; ++Repeat)
            {
                TransferCounters Counters;
                auto Observation = co_await RunTransfer({Cost::PayloadBytes, 0, false, true}, Counters);
                State->Samples.push_back(
                    MakeSample({"PrismTlsRelayLoopback", "measured", Repeat}, Counters, Observation));
            }
            TransferCounters CorrectnessCounters;
            (void)co_await RunTransfer({Cost::WarmupBytes, 0, true, false}, CorrectnessCounters);
            State->CorrectnessPassed = true;
        }
        catch (...)
        {
            State->Failure = std::current_exception();
        }
        try
        {
            co_await FinishPrismArm(State);
        }
        catch (...)
        {
            if (!State->Failure)
                State->Failure = std::current_exception();
        }
        if (!State->Failure && !State->TimedOut)
            State->Completed = true;
    }

    auto RunPrismArm(Cost::TlsContexts& Contexts) -> ArmResult
    {
        ArmResult Result;
        Result.Arm = "PrismTlsRelayLoopback";
        Result.Path = "Reliable+TlsStream::WriteRelay/ReadRelay; isolated relay API, "
                      "RelayLane/ConnectionLifetime not used; direct/fallback not runtime-asserted; "
                      "production TLS leaf options TCP_NODELAY, OS-default buffers";
        Result.Verification = std::string{VerificationText};
        Net::io_context Context;
        const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
        try
        {
            auto State = std::make_shared<PrismArmState>();
            auto Deadline = std::make_shared<Net::steady_timer>(Strand);
            Deadline->expires_after(ArmDeadline);
            Deadline->async_wait(
                [State, &Context](const boost::system::error_code Error)
                {
                    if (Error)
                        return;
                    State->TimedOut = true;
                    if (State->ServerCarrier)
                        (void)State->ServerCarrier->Cancel();
                    if (State->PeerCarrier)
                        (void)State->PeerCarrier->Cancel();
                    if (State->ServerCarrier)
                        (void)State->ServerCarrier->Close();
                    if (State->PeerCarrier)
                        (void)State->PeerCarrier->Close();
                    Context.stop();
                });
            Net::co_spawn(Strand, RunPrismSession(State, Contexts, Strand),
                [State, Deadline](std::exception_ptr Failure)
                {
                    if (Failure && !State->Failure)
                        State->Failure = std::move(Failure);
                    State->Finished = true;
                    (void)Deadline->cancel();
                });
            Context.run();
            Result.Samples = State->Samples;
            Result.SocketOptions = State->SocketOptions;
            Result.Failure = State->Failure;
            Result.FailureText = ExceptionText(State->Failure);
            Result.TimedOut = State->TimedOut;
            Result.Completed = State->Completed && State->Finished && !State->Failure && !State->TimedOut;
            Result.CorrectnessPassed = State->CorrectnessPassed;
            if (State->TimedOut)
                Result.FailureText = "Prism TLS arm timed out";
            else if (!State->Finished && Result.FailureText.empty())
                Result.FailureText = "Prism TLS arm did not complete";
            Result.TlsVersion = State->Metadata.Version;
            Result.Cipher = State->Metadata.Cipher;
            Result.PeerVerified = State->Metadata.PeerVerified;
        }
        catch (...)
        {
            Result.Failure = std::current_exception();
            Result.FailureText = ExceptionText(Result.Failure);
        }
        return Result;
    }

    auto RunBoringSslMemoryArm(Cost::TlsContexts& Contexts) -> ArmResult
    {
        ArmResult Result;
        Result.Arm = "BoringSslMemory";
        Result.Path = "raw BoringSSL SSL_write/SSL_read over BIO pair; no socket or kernel I/O";
        Result.SocketOptions = "none; BIO pair only (no socket)";
        Result.Verification = std::string{VerificationText};
        try
        {
            MemoryTlsPair Pair(Contexts);
            const auto Metadata = Pair.Metadata();
            Result.TlsVersion = Metadata.Version;
            Result.Cipher = Metadata.Cipher;
            Result.PeerVerified = Metadata.PeerVerified;
            TransferCounters WarmupCounters;
            auto Warmup = Pair.Transfer({Cost::WarmupBytes, 0xC74CULL, false, true}, WarmupCounters);
            Result.Samples.push_back(MakeSample({"BoringSslMemory", "warmup", 0}, WarmupCounters, Warmup));
            for (std::size_t Repeat = 0; Repeat < Cost::Repeats; ++Repeat)
            {
                TransferCounters Counters;
                auto Observation =
                    Pair.Transfer({Cost::PayloadBytes, 0xD85DULL + Repeat, false, true}, Counters);
                Result.Samples.push_back(
                    MakeSample({"BoringSslMemory", "measured", Repeat}, Counters, Observation));
            }
            TransferCounters CorrectnessCounters;
            (void)Pair.Transfer({Cost::WarmupBytes, 0xE96EULL, true, false}, CorrectnessCounters);
            Pair.Shutdown();
            Result.Completed = true;
            Result.CorrectnessPassed = true;
        }
        catch (...)
        {
            Result.Failure = std::current_exception();
            Result.FailureText = ExceptionText(Result.Failure);
        }
        return Result;
    }

    auto CheckArm(const ArmResult& Result, const std::size_t ExpectedCalls) -> void
    {
        EXPECT_TRUE(Result.Completed) << Result.Arm << ": " << Result.FailureText;
        EXPECT_FALSE(!Result.FailureText.empty() && Result.Completed)
            << Result.Arm << " claims success with a failure text";
        EXPECT_EQ(std::string_view{Result.TlsVersion}, Cost::ExpectedVersion) << Result.Arm;
        EXPECT_EQ(std::string_view{Result.Cipher}, Cost::ExpectedCipher) << Result.Arm;
        EXPECT_TRUE(Result.PeerVerified) << Result.Arm;
        EXPECT_TRUE(Result.CorrectnessPassed) << Result.Arm;
        EXPECT_EQ(Result.Verification, std::string{VerificationText}) << Result.Arm;
        if (Result.Arm == "BoringSslMemory")
            EXPECT_EQ(Result.SocketOptions, "none; BIO pair only (no socket)") << Result.Arm;
        else
        {
            EXPECT_NE(Result.SocketOptions.find("production-tls-leaf"), std::string::npos) << Result.Arm;
            EXPECT_NE(Result.SocketOptions.find("TCP_NODELAY=1/1"), std::string::npos) << Result.Arm;
            EXPECT_NE(Result.SocketOptions.find("buffers=OS-default"), std::string::npos) << Result.Arm;
        }
        std::size_t Measurements = 0;
        for (const auto& Item : Result.Samples)
        {
            if (Item.Phase != "measured")
                continue;
            ++Measurements;
            EXPECT_TRUE(Item.Completed) << Result.Arm;
            EXPECT_TRUE(Item.Failure.empty()) << Result.Arm << ": " << Item.Failure;
            EXPECT_EQ(Item.Bytes, Cost::PayloadBytes) << Result.Arm;
            EXPECT_EQ(Item.WriteCalls, ExpectedCalls) << Result.Arm;
            EXPECT_EQ(Item.ReadCalls, ExpectedCalls) << Result.Arm;
            EXPECT_GT(Item.WallNs, 0U) << Result.Arm;
            EXPECT_GT(Item.CpuNs, 0U) << Result.Arm;
        }
        EXPECT_EQ(Measurements, Cost::Repeats) << Result.Arm;
    }
} // namespace

TEST(TlsPathCostPerf, SameProcessBoringSslAsioAndPrism)
{
    ASSERT_TRUE(Cost::ClearMeasurementEnvironment());
    const auto Output = Cost::OutputDirectory();
    Cost::TlsContexts Contexts;
    std::vector<ArmResult> Results;
    const auto* OrderValue = std::getenv("PRISM_TLS_PATH_COST_ORDER");
    const std::string_view Order = OrderValue && *OrderValue ? OrderValue : "BAP";
    if (Order == "APB")
    {
        Results.push_back(RunAsioSslArm(Contexts));
        Results.push_back(RunPrismArm(Contexts));
        Results.push_back(RunBoringSslMemoryArm(Contexts));
    }
    else if (Order == "PBA")
    {
        Results.push_back(RunPrismArm(Contexts));
        Results.push_back(RunBoringSslMemoryArm(Contexts));
        Results.push_back(RunAsioSslArm(Contexts));
    }
    else
    {
        Results.push_back(RunBoringSslMemoryArm(Contexts));
        Results.push_back(RunAsioSslArm(Contexts));
        Results.push_back(RunPrismArm(Contexts));
    }

    Cost::JsonlOutput Jsonl(Output);
    for (const auto& Result : Results)
    {
        Jsonl.WriteResult(Result);
        Jsonl.PrintResult(Result);
    }
    std::cout << "[TlsPathCost] summary=" << Jsonl.Path().generic_string() << '\n';

    const auto ExpectedCalls = Cost::PayloadBytes / Cost::WriteBytes;
    for (const auto& Result : Results)
        CheckArm(Result, ExpectedCalls);
}
