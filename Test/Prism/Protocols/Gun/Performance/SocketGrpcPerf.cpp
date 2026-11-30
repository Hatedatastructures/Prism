/**
 * @file SocketGrpcPerf.cpp
 * @brief Gun unary gRPC real-loopback TCP/TLS performance benchmark.
 */

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Gun/Detail/GrpcSession.hpp>
#include <Prism/Transport/ActivityGroupFactory.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/ssl/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <psapi.h>
#include <windows.h>
#endif

namespace
{
    namespace Net = boost::asio;
    namespace SSL = Net::ssl;
    namespace Grpc = Prism::Gun::Grpc;

    using Net::experimental::awaitable_operators::operator&&;
    using Net::experimental::awaitable_operators::operator||;
    using SharedTransmission = Prism::SharedTransmission;
    using SharedSslContext = std::shared_ptr<SSL::context>;

    constexpr std::size_t SocketWarmupBytes = 8U * 1024U * 1024U;
    constexpr std::size_t SocketMeasuredBytes = 64U * 1024U * 1024U;
    constexpr std::size_t SocketMeasuredSamples = 41U;

    struct TcpPair final
    {
        SharedTransmission Client;
        SharedTransmission Server;
        std::uint16_t LocalPort{0};
    };

    struct GrpcTransportCleanup final
    {
        Prism::Fault::Failure CloseFailure{};
        Prism::Fault::Failure DrainFailure{};
        std::exception_ptr Exception;
    };

    struct GrpcClientState final
    {
        std::optional<Grpc::ClientOutcome> Result;
        std::exception_ptr Exception;
        GrpcTransportCleanup Cleanup;
    };

    struct GrpcServerState final
    {
        std::optional<Prism::Fault::Failure> Result;
        std::exception_ptr Exception;
        GrpcTransportCleanup Cleanup;
    };

    struct IoCounters final
    {
        std::uint64_t ReadCalls{0};
        std::uint64_t WriteCalls{0};
        std::uint64_t ShutdownCalls{0};
    };

    struct SocketUploadState final
    {
        SharedTransmission ClientTransport;
        SharedTransmission ServerTransport;
        SharedSslContext ClientContext;
        SharedSslContext ServerContext;
        std::shared_ptr<Grpc::Detail::ClientSession> Client;
        std::shared_ptr<Grpc::Detail::ServerSession> Server;
        std::shared_ptr<GrpcClientState> ClientState;
        std::shared_ptr<GrpcServerState> ServerState;
        std::shared_ptr<IoCounters> ClientCounters;
        std::shared_ptr<IoCounters> ServerCounters;
        std::string Payload;
        std::string TlsVersion;
        std::string TlsCipher;
        std::string Exception;
        std::uint16_t LocalPort{0};
        std::shared_ptr<bool> TimedOut{std::make_shared<bool>(false)};
    };

    struct SocketPerfResult final
    {
        std::size_t RequestBytes{0};
        std::size_t RoundTripBytes{0};
        std::size_t MeasuredSamples{0};
        std::uint64_t TotalRoundTripBytes{0};
        double WallSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSeconds{0.0};
        double CpuSecondsPerGiB{0.0};
        double P95WallSeconds{0.0};
        double P99WallSeconds{0.0};
        std::uint64_t PeakPrivateBytes{0};
        std::uint64_t ClientReadCalls{0};
        std::uint64_t ClientWriteCalls{0};
        std::uint64_t ServerReadCalls{0};
        std::uint64_t ServerWriteCalls{0};
        bool ClientSucceeded{false};
        bool ServerSucceeded{false};
        bool ServerRunBenign{false};
        bool TimedOut{false};
        std::string TlsVersion;
        std::string TlsCipher;
        std::string ClientTerminalError;
        std::string ClientCloseError;
        std::string ClientDrainError;
        std::string ServerError;
        std::string ServerCloseError;
        std::string ServerDrainError;
        std::string Exception;
        std::vector<double> SampleWallSeconds;
        std::vector<std::uint16_t> SampleLocalPorts;
        std::uint16_t LocalPort{0};
        std::uint64_t AffinityMask{0};
        std::uint32_t ProcessId{0};
    };

    struct SocketSampleInput final
    {
        std::size_t RequestBytes{0};
        std::uint64_t AffinityMask{0};
        std::uint32_t ProcessId{0};
    };

    [[nodiscard]] auto ProcessCpuSeconds() -> double
    {
#ifdef _WIN32
        FILETIME Creation;
        FILETIME Exit;
        FILETIME Kernel;
        FILETIME User;
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
            throw std::runtime_error("GetProcessTimes failed");
        const auto ToTicks = [](const FILETIME& Value)
        {
            ULARGE_INTEGER Ticks;
            Ticks.LowPart = Value.dwLowDateTime;
            Ticks.HighPart = Value.dwHighDateTime;
            return Ticks.QuadPart;
        };
        return static_cast<double>(ToTicks(Kernel) + ToTicks(User)) / 10000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    [[nodiscard]] auto MakePayload(const std::size_t Size) -> std::string
    {
        std::string Payload(Size, '\0');
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<char>((Index * 131U + 23U) & 0xFFU);
        return Payload;
    }

    [[nodiscard]] auto ConfigureProcessAffinity() -> std::uint64_t
    {
#ifdef _WIN32
        const char* Text = std::getenv("PRISM_GUN_SOCKET_AFFINITY");
        if (Text == nullptr || *Text == '\0')
            return 0;
        char* End = nullptr;
        const auto Requested = std::strtoull(Text, &End, 0);
        if (End == Text || *End != '\0' || Requested == 0)
            throw std::runtime_error("invalid PRISM_GUN_SOCKET_AFFINITY");
        if (::SetProcessAffinityMask(::GetCurrentProcess(), static_cast<DWORD_PTR>(Requested)) == 0)
            throw std::runtime_error("SetProcessAffinityMask failed");
        (void)::SetPriorityClass(::GetCurrentProcess(), HIGH_PRIORITY_CLASS);
        (void)::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        DWORD_PTR ProcessMask = 0;
        DWORD_PTR SystemMask = 0;
        if (::GetProcessAffinityMask(::GetCurrentProcess(), &ProcessMask, &SystemMask) == 0)
            throw std::runtime_error("GetProcessAffinityMask failed");
        return static_cast<std::uint64_t>(ProcessMask);
#else
        return 0;
#endif
    }

    [[nodiscard]] auto CurrentProcessId() -> std::uint32_t
    {
#ifdef _WIN32
        return static_cast<std::uint32_t>(::GetCurrentProcessId());
#else
        return 0;
#endif
    }

    [[nodiscard]] auto ProcessPeakPrivateBytes() -> std::uint64_t
    {
#ifdef _WIN32
        PROCESS_MEMORY_COUNTERS_EX Counters{};
        Counters.cb = sizeof(Counters);
        if (::GetProcessMemoryInfo(::GetCurrentProcess(),
                reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&Counters), sizeof(Counters)) == 0)
            throw std::runtime_error("GetProcessMemoryInfo failed");
        return static_cast<std::uint64_t>(Counters.PeakPagefileUsage);
#else
        return 0;
#endif
    }

    [[nodiscard]] auto Quantile(std::vector<double> Values, const double Fraction) -> double
    {
        if (Values.empty())
            return 0.0;
        std::ranges::sort(Values);
        const auto Position = Fraction * static_cast<double>(Values.size() - 1U);
        const auto Lower = static_cast<std::size_t>(std::floor(Position));
        const auto Upper = static_cast<std::size_t>(std::ceil(Position));
        if (Lower == Upper)
            return Values[Lower];
        const auto Weight = Position - static_cast<double>(Lower);
        return Values[Lower] + (Values[Upper] - Values[Lower]) * Weight;
    }

    auto RequireSsl(const int Result, const char* Message) -> void
    {
        if (Result != 1)
            throw std::runtime_error(Message);
    }

    auto LoadSelfSigned(SSL::context& Context) -> void
    {
        auto* KeyContext = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        EVP_PKEY* PrivateKey = nullptr;
        if (KeyContext == nullptr || EVP_PKEY_keygen_init(KeyContext) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(KeyContext, 2048) <= 0 ||
            EVP_PKEY_keygen(KeyContext, &PrivateKey) <= 0)
        {
            EVP_PKEY_CTX_free(KeyContext);
            EVP_PKEY_free(PrivateKey);
            throw std::runtime_error("could not generate Gun benchmark TLS key");
        }
        EVP_PKEY_CTX_free(KeyContext);

        auto* Certificate = X509_new();
        if (Certificate == nullptr)
        {
            EVP_PKEY_free(PrivateKey);
            throw std::runtime_error("could not allocate Gun benchmark certificate");
        }
        X509_set_version(Certificate, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(Certificate), 1);
        X509_gmtime_adj(X509_get_notBefore(Certificate), 0);
        X509_gmtime_adj(X509_get_notAfter(Certificate), 3600 * 24);
        auto* Name = X509_NAME_new();
        X509_NAME_add_entry_by_txt(Name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("gun-benchmark"), -1, -1, 0);
        X509_set_subject_name(Certificate, Name);
        X509_set_issuer_name(Certificate, Name);
        X509_NAME_free(Name);
        X509_set_pubkey(Certificate, PrivateKey);
        X509_sign(Certificate, PrivateKey, EVP_sha256());
        RequireSsl(SSL_CTX_use_certificate(Context.native_handle(), Certificate),
            "could not install Gun benchmark certificate");
        RequireSsl(SSL_CTX_use_PrivateKey(Context.native_handle(), PrivateKey),
            "could not install Gun benchmark private key");
        X509_free(Certificate);
        EVP_PKEY_free(PrivateKey);
    }

    auto SelectH2(::SSL*, const unsigned char** Output, unsigned char* OutputLength,
        const unsigned char* Input, const unsigned int InputLength, void*) -> int
    {
        static constexpr unsigned char H2[] = {2, 'h', '2'};
        if (InputLength != sizeof(H2) || std::memcmp(Input, H2, sizeof(H2)) != 0)
            return SSL_TLSEXT_ERR_NOACK;
        *Output = Input + 1U;
        *OutputLength = H2[0];
        return SSL_TLSEXT_ERR_OK;
    }

    auto ConfigureTls(const SharedSslContext& Client, const SharedSslContext& Server) -> void
    {
        RequireSsl(SSL_CTX_set_min_proto_version(Client->native_handle(), TLS1_3_VERSION),
            "could not set client minimum TLS version");
        RequireSsl(SSL_CTX_set_max_proto_version(Client->native_handle(), TLS1_3_VERSION),
            "could not set client maximum TLS version");
        RequireSsl(SSL_CTX_set_min_proto_version(Server->native_handle(), TLS1_3_VERSION),
            "could not set server minimum TLS version");
        RequireSsl(SSL_CTX_set_max_proto_version(Server->native_handle(), TLS1_3_VERSION),
            "could not set server maximum TLS version");
        static constexpr unsigned char H2[] = {2, 'h', '2'};
        if (SSL_CTX_set_alpn_protos(Client->native_handle(), H2, sizeof(H2)) != 0)
            throw std::runtime_error("could not configure Gun benchmark ALPN");
        SSL_CTX_set_alpn_select_cb(Server->native_handle(), SelectH2, nullptr);
        Client->set_verify_mode(SSL::verify_none);
        LoadSelfSigned(*Server);
    }

    [[nodiscard]] auto MakeTcpPair(Net::any_io_executor Executor) -> Net::awaitable<TcpPair>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Server = co_await Acceptor.async_accept(Net::use_awaitable);
        Client.set_option(Net::ip::tcp::no_delay(true));
        Server.set_option(Net::ip::tcp::no_delay(true));
        const auto LocalPort = Client.local_endpoint().port();
        co_return TcpPair{Prism::Transport::MakeReliable(std::move(Client)),
            Prism::Transport::MakeReliable(std::move(Server)), LocalPort};
    }

    [[nodiscard]] auto FailureText(const Prism::Fault::Failure Failure) -> std::string
    {
        if (!Failure.Failed())
            return {};
        const auto Description = Prism::Fault::Describe(Failure.Code);
        const auto Native = Failure.Native ? Failure.Native : Prism::Fault::ToNative(Failure);
        return std::string(Description) + ":" + Native.category().name() + ":" +
            std::to_string(Native.value());
    }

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

    auto DrainGrpcTransport(SharedTransmission Transport, GrpcTransportCleanup& Cleanup)
        -> Net::awaitable<void>
    {
        const auto Activity = Transport->Activity();
        if (!Activity)
        {
            Cleanup.DrainFailure = Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
            co_return;
        }
        try
        {
            const auto Drained = co_await Activity->Drain();
            if (!Drained)
                Cleanup.DrainFailure = Drained.error();
        }
        catch (...)
        {
            if (!Cleanup.Exception)
                Cleanup.Exception = std::current_exception();
        }
    }

    auto CloseAndDrainGrpcTransport(SharedTransmission Transport, GrpcTransportCleanup& Cleanup)
        -> Net::awaitable<void>
    {
        try
        {
            const auto Closed = Transport->Close();
            if (!Closed)
                Cleanup.CloseFailure = Closed.error();
        }
        catch (...)
        {
            if (!Cleanup.Exception)
                Cleanup.Exception = std::current_exception();
        }
        return DrainGrpcTransport(std::move(Transport), Cleanup);
    }

    class CountingTransmission final : public Prism::Transmission
    {
    public:
        CountingTransmission(SharedTransmission Inner, std::shared_ptr<IoCounters> Counters)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner)),
              Counters_(std::move(Counters)),
              Activity_(
                  Prism::Transport::MakeActivityGroup(Prism::Transmission::Activity(), {Inner_->Activity()}))
        {
        }

        [[nodiscard]] auto Executor() const -> ExecutorType override
        {
            return Inner_ ? Inner_->Executor() : ExecutorType{};
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrierActivity> override
        {
            return Activity_;
        }

        [[nodiscard]] auto TransportType() const noexcept -> Type override
        {
            return Inner_->TransportType();
        }

        auto SetTimeout(const std::chrono::milliseconds Timeout) -> void override
        {
            Inner_->SetTimeout(Timeout);
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        {
            return Inner_.get();
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            auto Owner =
                std::static_pointer_cast<CountingTransmission>(Prism::Transmission::shared_from_this());
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{std::move(Owner), Buffer});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            auto Owner =
                std::static_pointer_cast<CountingTransmission>(Prism::Transmission::shared_from_this());
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{std::move(Owner), Buffer});
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            ++Counters_->ShutdownCalls;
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
        struct ReadInput final
        {
            std::shared_ptr<CountingTransmission> Owner;
            std::span<std::byte> Buffer;
        };

        struct WriteInput final
        {
            std::shared_ptr<CountingTransmission> Owner;
            std::span<const std::byte> Buffer;
        };

        struct ReadWork final
        {
            template <class State>
            auto operator()(State Operation, ReadInput Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                ++Input.Owner->Counters_->ReadCalls;
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Inner_->ReadSome(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        struct WriteWork final
        {
            template <class State>
            auto operator()(State Operation, WriteInput Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                ++Input.Owner->Counters_->WriteCalls;
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Inner_->WriteSome(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        SharedTransmission Inner_;
        std::shared_ptr<IoCounters> Counters_;
        std::shared_ptr<Prism::Contract::CarrierActivity> Activity_;
    };

    auto RunGrpcClient(const std::shared_ptr<SocketUploadState> State) -> Net::awaitable<void>
    {
        const auto Payload = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(State->Payload.data()), State->Payload.size());
        try
        {
            State->ClientState->Result = co_await State->Client->Run(Payload);
        }
        catch (...)
        {
            State->ClientState->Exception = std::current_exception();
        }
        if (State->ClientState->Exception)
        {
            co_await CloseAndDrainGrpcTransport(State->ClientTransport, State->ClientState->Cleanup);
        }
    }

    auto RunGrpcServer(const std::shared_ptr<SocketUploadState> State) -> Net::awaitable<void>
    {
        try
        {
            State->ServerState->Result.emplace(co_await State->Server->Run());
        }
        catch (...)
        {
            State->ServerState->Exception = std::current_exception();
        }
        co_await CloseAndDrainGrpcTransport(State->ServerTransport, State->ServerState->Cleanup);
    }

    auto RunRealScenario(const std::shared_ptr<SocketUploadState> State) -> Net::awaitable<void>
    {
        try
        {
            const auto Executor = co_await Net::this_coro::executor;
            auto Pair = co_await MakeTcpPair(Executor);
            State->LocalPort = Pair.LocalPort;
            auto Client = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(Pair.Client), *State->ClientContext);
            auto Server = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(Pair.Server), *State->ServerContext);
            if (SSL_set_tlsext_host_name(Client->native_handle(), "gun-benchmark") != 1)
                throw std::runtime_error("could not configure Gun benchmark SNI");
            co_await (Server->async_handshake(SSL::stream_base::server, Net::use_awaitable) &&
                Client->async_handshake(SSL::stream_base::client, Net::use_awaitable));
            State->TlsVersion = SSL_get_version(Client->native_handle());
            State->TlsCipher = SSL_get_cipher_name(Client->native_handle());
            State->ClientCounters = std::make_shared<IoCounters>();
            State->ServerCounters = std::make_shared<IoCounters>();
            State->ClientTransport =
                std::make_shared<CountingTransmission>(std::make_shared<Prism::Transport::Encrypted>(Client,
                                                           std::make_shared<Prism::Memory::BytePool>()),
                    State->ClientCounters);
            State->ServerTransport =
                std::make_shared<CountingTransmission>(std::make_shared<Prism::Transport::Encrypted>(Server,
                                                           std::make_shared<Prism::Memory::BytePool>()),
                    State->ServerCounters);
            const Grpc::Config Config{.MaxMessageBytes = 64U * 1024U * 1024U};
            State->Client = std::make_shared<Grpc::Detail::ClientSession>(State->ClientTransport, Config);
            State->Server = std::make_shared<Grpc::Detail::ServerSession>(State->ServerTransport, Config,
                [](std::span<const std::byte> Payload)
                { return std::vector<std::byte>(Payload.begin(), Payload.end()); });
            co_await (RunGrpcClient(State) && RunGrpcServer(State));
        }
        catch (...)
        {
            State->Exception = ExceptionText(std::current_exception());
        }
    }

    auto RunWatchdog(Net::any_io_executor Executor, const std::chrono::seconds Timeout,
        const std::shared_ptr<bool> TimedOut) -> Net::awaitable<void>
    {
        Net::steady_timer Timer(std::move(Executor), Timeout);
        boost::system::error_code Error;
        co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
            *TimedOut = true;
    }

    auto RunUploadScenario(const std::shared_ptr<SocketUploadState> State) -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Work = Net::co_spawn(Executor, RunRealScenario(State), Net::use_awaitable);
        auto Watchdog = Net::co_spawn(Executor,
            RunWatchdog(Executor, std::chrono::seconds(120), State->TimedOut), Net::use_awaitable);
        try
        {
            const auto Race = co_await (std::move(Work) || std::move(Watchdog));
            if (Race.index() != 0)
                State->Exception = "timeout";
        }
        catch (...)
        {
            State->Exception = ExceptionText(std::current_exception());
        }
    }

    template <typename Operation>
    auto RunCoroutine(Net::io_context& IoContext, Operation OperationValue) -> void
    {
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(OperationValue),
            [&Exception](std::exception_ptr Failure) { Exception = std::move(Failure); });
        IoContext.run();
        if (Exception)
            std::rethrow_exception(Exception);
    }

    auto PopulateClientResult(SocketPerfResult& Result, const std::shared_ptr<SocketUploadState> State)
        -> void
    {
        const auto& Client = State->ClientState;
        Result.ClientTerminalError =
            Client->Result ? FailureText(Client->Result->Terminal) : ExceptionText(Client->Exception);
        Result.ClientCloseError = Client->Result ? FailureText(Client->Result->CloseFailure)
                                                 : FailureText(Client->Cleanup.CloseFailure);
        Result.ClientDrainError = Client->Result ? FailureText(Client->Result->DrainFailure)
                                                 : FailureText(Client->Cleanup.DrainFailure);
        Result.ClientSucceeded = Client->Result && Client->Result->Response.has_value() &&
            Client->Result->Terminal.Succeeded() && !Client->Result->CloseFailure.Failed() &&
            !Client->Result->DrainFailure.Failed() && !Client->Exception;
        if (Result.ClientSucceeded)
        {
            const auto& Response = *Client->Result->Response;
            Result.ClientSucceeded = Response.GrpcStatus == 0U &&
                Response.Payload.size() == State->Payload.size() &&
                std::memcmp(Response.Payload.data(), State->Payload.data(), State->Payload.size()) == 0;
        }
    }

    auto PopulateServerResult(SocketPerfResult& Result, const std::shared_ptr<SocketUploadState> State)
        -> void
    {
        const auto& Server = State->ServerState;
        Result.ServerError = Server->Result ? FailureText(*Server->Result) : ExceptionText(Server->Exception);
        Result.ServerCloseError = FailureText(Server->Cleanup.CloseFailure);
        Result.ServerDrainError = FailureText(Server->Cleanup.DrainFailure);
        Result.ServerRunBenign = Result.ClientSucceeded && Server->Result &&
            Server->Result->Code == Prism::Fault::Code::IoError &&
            Server->Result->Native.category() == Net::ssl::error::get_stream_category() &&
            Server->Result->Native.value() == 1;
        Result.ServerSucceeded = Server->Result && (Server->Result->Succeeded() || Result.ServerRunBenign) &&
            !Server->Cleanup.CloseFailure.Failed() && !Server->Cleanup.DrainFailure.Failed() &&
            !Server->Exception && !Server->Cleanup.Exception;
    }

    auto RunSocketSample(SocketPerfResult& Result, const SocketSampleInput& Input) -> void
    {
        Net::io_context IoContext;
        auto State = std::make_shared<SocketUploadState>();
        State->ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13_client);
        State->ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13_server);
        ConfigureTls(State->ClientContext, State->ServerContext);
        State->ClientState = std::make_shared<GrpcClientState>();
        State->ServerState = std::make_shared<GrpcServerState>();
        State->Payload = MakePayload(Input.RequestBytes);
        const auto CpuStarted = ProcessCpuSeconds();
        const auto Started = std::chrono::steady_clock::now();
        RunCoroutine(IoContext, RunUploadScenario(State));
        const auto Finished = std::chrono::steady_clock::now();
        const auto CpuFinished = ProcessCpuSeconds();
        Result.RequestBytes = Input.RequestBytes;
        Result.RoundTripBytes = Input.RequestBytes * 2U;
        Result.TotalRoundTripBytes = Result.RoundTripBytes;
        Result.WallSeconds = std::chrono::duration<double>(Finished - Started).count();
        Result.CpuSeconds = (std::max)(0.0, CpuFinished - CpuStarted);
        Result.ThroughputMiBPerSecond =
            static_cast<double>(Result.RoundTripBytes) / (1024.0 * 1024.0) / Result.WallSeconds;
        const auto GiB = static_cast<double>(Result.RoundTripBytes) / (1024.0 * 1024.0 * 1024.0);
        Result.CpuSecondsPerGiB = GiB > 0.0 ? Result.CpuSeconds / GiB : 0.0;
        Result.TimedOut = *State->TimedOut;
        Result.TlsVersion = State->TlsVersion;
        Result.TlsCipher = State->TlsCipher;
        Result.Exception = State->Exception;
        Result.AffinityMask = Input.AffinityMask;
        Result.ProcessId = Input.ProcessId;
        Result.LocalPort = State->LocalPort;
        Result.ClientReadCalls = State->ClientCounters->ReadCalls;
        Result.ClientWriteCalls = State->ClientCounters->WriteCalls;
        Result.ServerReadCalls = State->ServerCounters->ReadCalls;
        Result.ServerWriteCalls = State->ServerCounters->WriteCalls;
        PopulateClientResult(Result, State);
        PopulateServerResult(Result, State);
    }

    [[nodiscard]] auto WriteResultFile(const SocketPerfResult& Result) -> bool
    {
        const char* Path = std::getenv("PRISM_GUN_SOCKET_PERF_OUTPUT");
        if (Path == nullptr || *Path == '\0')
            return true;
        std::ofstream Output(Path, std::ios::trunc);
        if (!Output)
            return false;
        Output << std::fixed << std::setprecision(9) << "{\n"
               << "  \"request_bytes\": " << Result.RequestBytes << ",\n"
               << "  \"round_trip_bytes\": " << Result.RoundTripBytes << ",\n"
               << "  \"measured_samples\": " << Result.MeasuredSamples << ",\n"
               << "  \"total_round_trip_bytes\": " << Result.TotalRoundTripBytes << ",\n"
               << "  \"pid\": " << Result.ProcessId << ",\n"
               << "  \"local_port\": " << Result.LocalPort << ",\n"
               << "  \"affinity_mask\": " << Result.AffinityMask << ",\n"
               << "  \"wall_seconds\": " << Result.WallSeconds << ",\n"
               << "  \"throughput_mib_s\": " << Result.ThroughputMiBPerSecond << ",\n"
               << "  \"cpu_seconds\": " << Result.CpuSeconds << ",\n"
               << "  \"cpu_seconds_per_gib\": " << Result.CpuSecondsPerGiB << ",\n"
               << "  \"p95_wall_seconds\": " << Result.P95WallSeconds << ",\n"
               << "  \"p99_wall_seconds\": " << Result.P99WallSeconds << ",\n"
               << "  \"peak_private_bytes\": " << Result.PeakPrivateBytes << ",\n"
               << "  \"client_read_calls\": " << Result.ClientReadCalls << ",\n"
               << "  \"client_write_calls\": " << Result.ClientWriteCalls << ",\n"
               << "  \"server_read_calls\": " << Result.ServerReadCalls << ",\n"
               << "  \"server_write_calls\": " << Result.ServerWriteCalls << ",\n"
               << "  \"sample_wall_seconds\": [";
        for (std::size_t Index = 0; Index < Result.SampleWallSeconds.size(); ++Index)
        {
            if (Index != 0)
                Output << ',';
            Output << Result.SampleWallSeconds[Index];
        }
        Output << "],\n"
               << "  \"sample_local_ports\": [";
        for (std::size_t Index = 0; Index < Result.SampleLocalPorts.size(); ++Index)
        {
            if (Index != 0)
                Output << ',';
            Output << Result.SampleLocalPorts[Index];
        }
        Output << "],\n"
               << "  \"tls_version\": " << std::quoted(Result.TlsVersion) << ",\n"
               << "  \"tls_cipher\": " << std::quoted(Result.TlsCipher) << ",\n"
               << "  \"client_succeeded\": " << (Result.ClientSucceeded ? "true" : "false") << ",\n"
               << "  \"server_succeeded\": " << (Result.ServerSucceeded ? "true" : "false") << ",\n"
               << "  \"server_run_benign\": " << (Result.ServerRunBenign ? "true" : "false") << ",\n"
               << "  \"timed_out\": " << (Result.TimedOut ? "true" : "false") << ",\n"
               << "  \"client_terminal_error\": " << std::quoted(Result.ClientTerminalError) << ",\n"
               << "  \"client_close_error\": " << std::quoted(Result.ClientCloseError) << ",\n"
               << "  \"client_drain_error\": " << std::quoted(Result.ClientDrainError) << ",\n"
               << "  \"server_error\": " << std::quoted(Result.ServerError) << ",\n"
               << "  \"server_close_error\": " << std::quoted(Result.ServerCloseError) << ",\n"
               << "  \"server_drain_error\": " << std::quoted(Result.ServerDrainError) << ",\n"
               << "  \"exception\": " << std::quoted(Result.Exception) << "\n"
               << "}\n";
        return static_cast<bool>(Output);
    }
} // namespace

TEST(GunSocketGrpcPerf, TlsTcpUnaryRoundTrip)
{
    const auto AffinityMask = ConfigureProcessAffinity();
    const auto ProcessId = CurrentProcessId();
    SocketPerfResult Warmup;
    RunSocketSample(Warmup, SocketSampleInput{SocketWarmupBytes, AffinityMask, ProcessId});
    std::cout << "GUN_SOCKET_GRPC_WARMUP"
              << " pid=" << Warmup.ProcessId << " affinity_mask=" << Warmup.AffinityMask
              << " round_trip_bytes=" << Warmup.RoundTripBytes << " wall_s=" << Warmup.WallSeconds
              << " client_succeeded=" << Warmup.ClientSucceeded
              << " server_succeeded=" << Warmup.ServerSucceeded << " timed_out=" << Warmup.TimedOut
              << " tls_version=" << Warmup.TlsVersion << " tls_cipher=" << Warmup.TlsCipher
              << " exception=" << Warmup.Exception << '\n';
    ASSERT_TRUE(Warmup.ClientSucceeded)
        << "client=" << Warmup.ClientTerminalError << " close=" << Warmup.ClientCloseError
        << " drain=" << Warmup.ClientDrainError << " exception=" << Warmup.Exception;
    ASSERT_TRUE(Warmup.ServerSucceeded)
        << "server=" << Warmup.ServerError << " close=" << Warmup.ServerCloseError
        << " drain=" << Warmup.ServerDrainError;
    ASSERT_FALSE(Warmup.TimedOut);
    ASSERT_EQ(Warmup.TlsVersion, "TLSv1.3");
    ASSERT_EQ(Warmup.TlsCipher, "TLS_AES_128_GCM_SHA256");

    SocketPerfResult Result;
    Result.RequestBytes = SocketMeasuredBytes;
    Result.RoundTripBytes = SocketMeasuredBytes * 2U;
    Result.MeasuredSamples = SocketMeasuredSamples;
    Result.ClientSucceeded = true;
    Result.ServerSucceeded = true;
    Result.ServerRunBenign = true;
    for (std::size_t SampleIndex = 0; SampleIndex < SocketMeasuredSamples; ++SampleIndex)
    {
        SocketPerfResult Sample;
        RunSocketSample(Sample, SocketSampleInput{SocketMeasuredBytes, AffinityMask, ProcessId});
        Result.TotalRoundTripBytes += Sample.RoundTripBytes;
        Result.WallSeconds += Sample.WallSeconds;
        Result.CpuSeconds += Sample.CpuSeconds;
        Result.ClientReadCalls += Sample.ClientReadCalls;
        Result.ClientWriteCalls += Sample.ClientWriteCalls;
        Result.ServerReadCalls += Sample.ServerReadCalls;
        Result.ServerWriteCalls += Sample.ServerWriteCalls;
        Result.SampleWallSeconds.push_back(Sample.WallSeconds);
        Result.SampleLocalPorts.push_back(Sample.LocalPort);
        Result.ClientSucceeded = Result.ClientSucceeded && Sample.ClientSucceeded;
        Result.ServerSucceeded = Result.ServerSucceeded && Sample.ServerSucceeded;
        Result.ServerRunBenign = Result.ServerRunBenign && Sample.ServerRunBenign;
        Result.TimedOut = Result.TimedOut || Sample.TimedOut;
        if (Result.TlsVersion.empty())
            Result.TlsVersion = Sample.TlsVersion;
        if (Result.TlsCipher.empty())
            Result.TlsCipher = Sample.TlsCipher;
        if (Result.ClientTerminalError.empty())
            Result.ClientTerminalError = Sample.ClientTerminalError;
        if (Result.ClientCloseError.empty())
            Result.ClientCloseError = Sample.ClientCloseError;
        if (Result.ClientDrainError.empty())
            Result.ClientDrainError = Sample.ClientDrainError;
        if (Result.ServerError.empty())
            Result.ServerError = Sample.ServerError;
        if (Result.ServerCloseError.empty())
            Result.ServerCloseError = Sample.ServerCloseError;
        if (Result.ServerDrainError.empty())
            Result.ServerDrainError = Sample.ServerDrainError;
        if (Result.Exception.empty())
            Result.Exception = Sample.Exception;
    }
    const auto SampleGiB = static_cast<double>(Result.TotalRoundTripBytes) / (1024.0 * 1024.0 * 1024.0);
    Result.ThroughputMiBPerSecond =
        static_cast<double>(Result.TotalRoundTripBytes) / (1024.0 * 1024.0) / Result.WallSeconds;
    Result.CpuSecondsPerGiB = SampleGiB > 0.0 ? Result.CpuSeconds / SampleGiB : 0.0;
    Result.P95WallSeconds = Quantile(Result.SampleWallSeconds, 0.95);
    Result.P99WallSeconds = Quantile(Result.SampleWallSeconds, 0.99);
    Result.PeakPrivateBytes = ProcessPeakPrivateBytes();
    Result.AffinityMask = AffinityMask;
    Result.ProcessId = ProcessId;
    Result.LocalPort = Result.SampleLocalPorts.empty() ? 0 : Result.SampleLocalPorts.front();
    std::cout << std::fixed << std::setprecision(9) << "GUN_SOCKET_GRPC_PERF"
              << " pid=" << Result.ProcessId << " affinity_mask=" << Result.AffinityMask
              << " request_bytes=" << Result.RequestBytes << " measured_samples=" << Result.MeasuredSamples
              << " total_round_trip_bytes=" << Result.TotalRoundTripBytes << " wall_s=" << Result.WallSeconds
              << " throughput_mib_s=" << Result.ThroughputMiBPerSecond << " cpu_s=" << Result.CpuSeconds
              << " cpu_s_per_gib=" << Result.CpuSecondsPerGiB << " p95_wall_s=" << Result.P95WallSeconds
              << " p99_wall_s=" << Result.P99WallSeconds << " peak_private_bytes=" << Result.PeakPrivateBytes
              << " client_read_calls=" << Result.ClientReadCalls
              << " client_write_calls=" << Result.ClientWriteCalls
              << " server_read_calls=" << Result.ServerReadCalls
              << " server_write_calls=" << Result.ServerWriteCalls
              << " client_succeeded=" << Result.ClientSucceeded
              << " server_succeeded=" << Result.ServerSucceeded << " timed_out=" << Result.TimedOut
              << " tls_version=" << Result.TlsVersion << " tls_cipher=" << Result.TlsCipher
              << " exception=" << Result.Exception << '\n';
    EXPECT_TRUE(Result.ClientSucceeded)
        << "client=" << Result.ClientTerminalError << " close=" << Result.ClientCloseError
        << " drain=" << Result.ClientDrainError << " exception=" << Result.Exception;
    EXPECT_TRUE(Result.ServerSucceeded)
        << "server=" << Result.ServerError << " close=" << Result.ServerCloseError
        << " drain=" << Result.ServerDrainError;
    EXPECT_FALSE(Result.TimedOut);
    EXPECT_EQ(Result.RequestBytes, SocketMeasuredBytes);
    EXPECT_EQ(Result.RoundTripBytes, SocketMeasuredBytes * 2U);
    EXPECT_EQ(Result.MeasuredSamples, SocketMeasuredSamples);
    EXPECT_EQ(Result.TotalRoundTripBytes, SocketMeasuredBytes * 2U * SocketMeasuredSamples);
    EXPECT_EQ(Result.SampleWallSeconds.size(), SocketMeasuredSamples);
    EXPECT_EQ(Result.SampleLocalPorts.size(), SocketMeasuredSamples);
    EXPECT_TRUE(
        std::ranges::all_of(Result.SampleLocalPorts, [](const std::uint16_t Port) { return Port != 0; }));
    EXPECT_EQ(Result.TlsVersion, "TLSv1.3");
    EXPECT_EQ(Result.TlsCipher, "TLS_AES_128_GCM_SHA256");
    EXPECT_GT(Result.ThroughputMiBPerSecond, 0.0);
    EXPECT_GT(Result.CpuSecondsPerGiB, 0.0);
    EXPECT_GT(Result.P95WallSeconds, 0.0);
    EXPECT_GE(Result.P99WallSeconds, Result.P95WallSeconds);
    EXPECT_GT(Result.PeakPrivateBytes, 0U);
    EXPECT_GT(Result.ClientReadCalls, 0U);
    EXPECT_GT(Result.ClientWriteCalls, 0U);
    EXPECT_GT(Result.ServerReadCalls, 0U);
    EXPECT_GT(Result.ServerWriteCalls, 0U);
    EXPECT_TRUE(WriteResultFile(Result));
}
