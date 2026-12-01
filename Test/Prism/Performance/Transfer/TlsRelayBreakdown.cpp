/** @file TlsRelayBreakdown.cpp @brief 真实回环中继的 TLS 与明文组件成本。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/NativeTls.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <openssl/ssl.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <future>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Transport = Prism::Transport;
    using Tcp = Net::ip::tcp;
    constexpr std::size_t BlockBytes = 64U * 1024U;
    constexpr std::size_t WarmBytes = 16U * 1024U * 1024U;

    struct Options final
    {
        bool Tls{false};
        bool Download{false};
        std::size_t Bytes{0};
        bool Observe{true};
    };

    struct Sizes final
    {
        std::uint64_t Calls{0};
        std::uint64_t Bytes{0};
        std::uint64_t Minimum{0};
        std::uint64_t Maximum{0};
        std::array<std::uint64_t, 5> Buckets{};

        auto Record(const std::size_t Value) noexcept -> void
        {
            if (Value == 0)
                return;
            ++Calls;
            Bytes += Value;
            Minimum = Minimum == 0 ? Value : (std::min)(Minimum, static_cast<std::uint64_t>(Value));
            Maximum = (std::max)(Maximum, static_cast<std::uint64_t>(Value));
            const auto Bucket = Value <= 4096U ? 0U : Value <= 16384U ? 1U : Value <= 32768U ? 2U :
                Value <= 65536U ? 3U : 4U;
            ++Buckets[Bucket];
        }
    };

    struct Statistics final
    {
        Sizes Read;
        Sizes Write;
    };

    struct Observation final
    {
        std::promise<void>& Warm;
        std::promise<void>& Measured;
        bool TrackWrite;
        std::size_t MeasuredBytes;
    };

    class ObservedStream final : public Transport::IByteStream
    {
    public:
        ObservedStream(std::unique_ptr<Transport::IByteStream> Inner, std::shared_ptr<Statistics> Stats,
            Observation Observe)
            : Inner_(std::move(Inner)), Stats_(std::move(Stats)), Observe_(Observe)
        {
        }

        auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            const auto Result = co_await Inner_->ReadSome(Buffer);
            Stats_->Read.Record(Result.Bytes);
            CheckBoundary(false);
            co_return Result;
        }

        auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            const auto Result = co_await Inner_->WriteSome(Buffer);
            Stats_->Write.Record(Result.Bytes);
            CheckBoundary(true);
            co_return Result;
        }

        auto ShutdownWrite() -> Net::awaitable<ControlResult> override
        {
            co_return co_await Inner_->ShutdownWrite();
        }

        auto Executor() const -> Net::any_io_executor override { return Inner_->Executor(); }

    private:
        auto CheckBoundary(const bool Write) -> void
        {
            if (Write != Observe_.TrackWrite) return;
            const auto Bytes = Write ? Stats_->Write.Bytes : Stats_->Read.Bytes;
            if (!WarmReported_ && Bytes >= WarmBytes)
            {
                WarmReported_ = true;
                Observe_.Warm.set_value();
            }
            else if (WarmReported_ && !MeasuredReported_ && Bytes >= Observe_.MeasuredBytes)
            {
                MeasuredReported_ = true;
                Observe_.Measured.set_value();
            }
        }

        std::unique_ptr<Transport::IByteStream> Inner_;
        std::shared_ptr<Statistics> Stats_;
        Observation Observe_;
        bool WarmReported_{false};
        bool MeasuredReported_{false};
    };

    struct Signals final
    {
        std::promise<void> Ready;
        std::promise<void> ClientReady;
        std::promise<void> WarmSent;
        std::promise<void> WarmReceived;
        std::promise<void> WarmObserved;
        std::promise<void> Sent;
        std::promise<void> Received;
        std::promise<void> MeasuredObserved;
        std::promise<HANDLE> ClientHandle;
        std::promise<HANDLE> TargetHandle;
        std::promise<void> WarmGate;
        std::promise<void> MeasureGate;
        std::promise<void> FinishGate;
        std::shared_future<void> Warm{WarmGate.get_future().share()};
        std::shared_future<void> Measure{MeasureGate.get_future().share()};
        std::shared_future<void> Finish{FinishGate.get_future().share()};
        std::atomic_bool ServerReady{false};
        std::exception_ptr ClientFailure;
        std::exception_ptr TargetFailure;
        std::string Cipher;
    };

    auto SetFailure(std::promise<void>& Signal, std::exception_ptr Error) noexcept -> void
    {
        try { Signal.set_exception(Error); } catch (...) {}
    }

    auto Send(std::promise<void>& Signal) -> void { Signal.set_value(); }

    [[nodiscard]] auto MakePayload() -> std::vector<std::byte>
    {
        std::vector<std::byte> Result(BlockBytes);
        for (std::size_t Index = 0; Index < Result.size(); ++Index)
            Result[Index] = static_cast<std::byte>(Index % 251U);
        return Result;
    }

    template<typename Stream>
    auto SendBytes(Stream& Output, const std::vector<std::byte>& Payload, const std::size_t Total) -> void
    {
        std::size_t Sent = 0;
        while (Sent < Total)
        {
            const auto Count = (std::min)(Payload.size(), Total - Sent);
            Sent += Net::write(Output, Net::buffer(Payload.data(), Count));
        }
    }

    auto VerifyBytes(std::span<const std::byte> Bytes, const std::vector<std::byte>& Pattern,
        std::size_t Offset) -> void
    {
        std::size_t Checked = 0;
        while (Checked < Bytes.size())
        {
            const auto Position = (Offset + Checked) % Pattern.size();
            const auto Count = (std::min)(Bytes.size() - Checked, Pattern.size() - Position);
            if (std::memcmp(Bytes.data() + Checked, Pattern.data() + Position, Count) != 0)
                throw std::runtime_error("relay payload mismatch");
            Checked += Count;
        }
    }

    template<typename Stream>
    auto ReceiveBytes(Stream& Input, const std::vector<std::byte>& Pattern, const std::size_t Total) -> void
    {
        std::array<std::byte, BlockBytes> Buffer{};
        std::size_t Received = 0;
        while (Received < Total)
        {
            const auto Limit = (std::min)(Buffer.size(), Total - Received);
            const auto Count = Input.read_some(Net::buffer(Buffer.data(), Limit));
            if (Count == 0)
                throw std::runtime_error("relay returned zero bytes");
            VerifyBytes(std::span<const std::byte>(Buffer.data(), Count), Pattern, Received);
            Received += Count;
        }
    }

    template<typename Stream>
    auto TransferPeer(Stream& StreamValue, const bool Sender, const Options& Config, Signals& Sync) -> void
    {
        const auto Pattern = MakePayload();
        Sync.Warm.wait();
        if (Sender) SendBytes(StreamValue, Pattern, WarmBytes);
        else ReceiveBytes(StreamValue, Pattern, WarmBytes);
        Send(Sender ? Sync.WarmSent : Sync.WarmReceived);
        Sync.Measure.wait();
        if (Sender) SendBytes(StreamValue, Pattern, Config.Bytes);
        else ReceiveBytes(StreamValue, Pattern, Config.Bytes);
        Send(Sender ? Sync.Sent : Sync.Received);
        Sync.Finish.wait();
    }

    auto DrainToEof(Tcp::socket& Socket) -> void
    {
        std::array<std::byte, 1024> Buffer{};
        boost::system::error_code Error;
        while (!Error)
            (void)Socket.read_some(Net::buffer(Buffer), Error);
        if (Error != Net::error::eof)
            throw boost::system::system_error(Error);
    }

    auto FinishTcp(Tcp::socket& Socket, const bool Sender) -> void
    {
        boost::system::error_code Error;
        if (Sender)
            Socket.shutdown(Tcp::socket::shutdown_send, Error);
        if (Error) throw boost::system::system_error(Error);
        DrainToEof(Socket);
        if (!Sender)
            Socket.shutdown(Tcp::socket::shutdown_send, Error);
        if (Error) throw boost::system::system_error(Error);
    }

    auto SetAffinity(const DWORD_PTR Mask) -> DWORD_PTR
    {
        const auto Previous = SetThreadAffinityMask(GetCurrentThread(), Mask);
        if (!Previous) throw std::runtime_error("thread affinity failed");
        return Previous;
    }

    [[nodiscard]] auto DuplicateCurrentThread() -> HANDLE
    {
        HANDLE Handle = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &Handle,
            0, FALSE, DUPLICATE_SAME_ACCESS))
            throw std::runtime_error("thread handle failed");
        return Handle;
    }

    class AffinityScope final
    {
    public:
        explicit AffinityScope(const DWORD_PTR Mask) : Previous_(SetAffinity(Mask)) {}
        ~AffinityScope() { (void)SetThreadAffinityMask(GetCurrentThread(), Previous_); }
    private:
        DWORD_PTR Previous_;
    };

    template<typename Function>
    auto PeerGuard(Signals& Sync, std::exception_ptr& Failure, Function Work) noexcept -> void
    {
        try { Work(); }
        catch (...)
        {
            const auto Error = std::current_exception();
            Failure = Error;
            try { Sync.ClientHandle.set_exception(Error); } catch (...) {}
            try { Sync.TargetHandle.set_exception(Error); } catch (...) {}
            SetFailure(Sync.ClientReady, Error);
            SetFailure(Sync.WarmSent, Error);
            SetFailure(Sync.WarmReceived, Error);
            SetFailure(Sync.WarmObserved, Error);
            SetFailure(Sync.Sent, Error);
            SetFailure(Sync.Received, Error);
            SetFailure(Sync.MeasuredObserved, Error);
        }
    }

    auto ClientPeer(Tcp::socket Socket, Net::ssl::context& Context, Options Config, Signals& Sync) -> void
    {
        PeerGuard(Sync, Sync.ClientFailure, [&] {
            AffinityScope Affinity(1ULL << 4U);
            Sync.ClientHandle.set_value(DuplicateCurrentThread());
            if (Config.Tls)
            {
                Net::ssl::stream<Tcp::socket> Tls(std::move(Socket), Context);
                Tls.handshake(Net::ssl::stream_base::client);
                Sync.Cipher = SSL_get_cipher_name(Tls.native_handle());
                Send(Sync.ClientReady);
                TransferPeer(Tls, !Config.Download, Config, Sync);
                boost::system::error_code Error;
                Tls.shutdown(Error);
                if (Error) throw boost::system::system_error(Error);
            }
            else
            {
                Send(Sync.ClientReady);
                TransferPeer(Socket, !Config.Download, Config, Sync);
                FinishTcp(Socket, !Config.Download);
            }
        });
    }

    auto TargetPeer(Tcp::socket Socket, Options Config, Signals& Sync) -> void
    {
        PeerGuard(Sync, Sync.TargetFailure, [&] {
            AffinityScope Affinity(1ULL << 6U);
            Sync.TargetHandle.set_value(DuplicateCurrentThread());
            TransferPeer(Socket, Config.Download, Config, Sync);
            FinishTcp(Socket, Config.Download);
        });
    }

    struct ServerInput final
    {
        Net::any_io_executor Executor;
        Tcp::socket Inbound;
        Tcp::socket Outbound;
        std::shared_ptr<Net::ssl::context> TlsContext;
        Options Config;
        Signals& Sync;
        std::shared_ptr<Statistics> Stats;
    };

    auto RunServer(ServerInput Input) -> Net::awaitable<void>
    {
        auto Bytes = std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Transport::BufferPool Pool(Bytes);
        auto Carrier = std::make_shared<Transport::Reliable>(std::move(Input.Inbound));
        Prism::SharedTransmission Root = Carrier;
        if (Input.Config.Tls)
        {
            auto Upgraded = co_await Transport::UpgradeNativeTls(
                Transport::NativeTlsRequest{Carrier, Input.TlsContext, std::chrono::seconds(30), Bytes});
            if (Upgraded.Failure.Failed() || !Upgraded.Transport || !Upgraded.Attempted)
                throw std::runtime_error("native TLS handshake failed");
            Root = std::move(Upgraded.Transport);
        }
        else
        {
            auto Preview = Transport::PreviewTransport::Create(Carrier, {{}, Bytes, {}});
            if (!Preview) throw std::runtime_error("plain preview creation failed");
            Root = std::move(*Preview);
        }
        auto Session = co_await Transport::RelaySession::Open(Root, Input.Executor);
        if (!Session) throw std::runtime_error("relay session open failed");
        if (Input.Config.Tls && !(co_await Session->ActivateTls()))
            throw std::runtime_error("TLS plane activation failed");
        auto Lifetime = std::make_shared<Transport::ConnectionLifetime>(Input.Executor);
        if (!Session->PrepareStream(Lifetime)) throw std::runtime_error("relay preparation failed");
        auto First = Session->CommitStream();
        if (!First) throw std::runtime_error("relay commit failed");
        auto Directions = Lifetime->AcquireDirections();
        if (!Directions) throw std::runtime_error("relay directions unavailable");
        auto FirstStream = std::move(*First);
        if (Input.Config.Observe)
            FirstStream = std::make_unique<ObservedStream>(std::move(FirstStream), Input.Stats,
                Observation{Input.Sync.WarmObserved, Input.Sync.MeasuredObserved,
                    Input.Config.Download, Input.Config.Bytes});
        Transport::RelayLaneInput Lane{
            .First = std::move(FirstStream),
            .Second = std::make_unique<Transport::TcpStream>(
                Transport::TcpStreamInput{.Socket = std::move(Input.Outbound)}),
            .Buffers = &Pool,
            .Lifetime = Lifetime,
            .Directions = std::move(Directions),
            .BufferSize = BlockBytes};
        Net::experimental::channel<void(boost::system::error_code, Transport::RelayLaneResult)> Done(Input.Executor, 1);
        std::exception_ptr Error;
        Net::co_spawn(Input.Executor, Transport::RelayLane::Run(std::move(Lane)),
            [&Done, &Error](std::exception_ptr Failure, Transport::RelayLaneResult Result) {
                Error = std::move(Failure);
                (void)Done.try_send(boost::system::error_code{}, std::move(Result));
            });
        co_await Net::post(Input.Executor, Net::use_awaitable);
        Input.Sync.ServerReady.store(true, std::memory_order_release);
        Send(Input.Sync.Ready);
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        if (Error) std::rethrow_exception(Error);
        if (Result.Failure.Failed()) throw std::runtime_error("relay lane failed");
        co_await Net::post(Input.Executor, Net::use_awaitable);
        if (!(co_await Session->FinishTransferred())) throw std::runtime_error("relay finish failed");
        if (!Root->Close()) throw std::runtime_error("root close failed");
        if (!(co_await Root->Activity()->Drain())) throw std::runtime_error("root drain failed");
    }

    [[nodiscard]] auto CpuSeconds(HANDLE Thread) -> double
    {
        FILETIME Creation{}, Exit{}, Kernel{}, User{};
        if (!GetThreadTimes(Thread, &Creation, &Exit, &Kernel, &User))
            throw std::runtime_error("GetThreadTimes failed");
        ULARGE_INTEGER K{}, U{};
        K.LowPart = Kernel.dwLowDateTime; K.HighPart = Kernel.dwHighDateTime;
        U.LowPart = User.dwLowDateTime; U.HighPart = User.dwHighDateTime;
        return static_cast<double>(K.QuadPart + U.QuadPart) / 1.0e7;
    }

    [[nodiscard]] auto ProcessCpuSeconds() -> double
    {
        FILETIME Creation{}, Exit{}, Kernel{}, User{};
        if (!GetProcessTimes(GetCurrentProcess(), &Creation, &Exit, &Kernel, &User))
            throw std::runtime_error("GetProcessTimes failed");
        ULARGE_INTEGER K{}, U{};
        K.LowPart = Kernel.dwLowDateTime; K.HighPart = Kernel.dwHighDateTime;
        U.LowPart = User.dwLowDateTime; U.HighPart = User.dwHighDateTime;
        return static_cast<double>(K.QuadPart + U.QuadPart) / 1.0e7;
    }

    auto PrintSizes(const char* Label, const Sizes& Value) -> void
    {
        std::cout << ' ' << Label << "_calls=" << Value.Calls << ' ' << Label << "_bytes=" << Value.Bytes
                  << ' ' << Label << "_min=" << Value.Minimum << ' ' << Label << "_max=" << Value.Maximum
                  << ' ' << Label << "_buckets=" << Value.Buckets[0] << ',' << Value.Buckets[1] << ','
                  << Value.Buckets[2] << ',' << Value.Buckets[3] << ',' << Value.Buckets[4];
    }

    auto Run(Options Config) -> void
    {
        Net::io_context ServerIo, ClientIo, TargetIo;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(ServerIo.get_executor()));
        Tcp::acceptor Ingress(Executor, {Net::ip::address_v4::loopback(), 0});
        Tcp::acceptor Target(TargetIo, {Net::ip::address_v4::loopback(), 0});
        Tcp::socket Client(ClientIo);
        Client.connect(Ingress.local_endpoint());
        auto Inbound = Ingress.accept();
        Tcp::socket Outbound(Executor);
        Outbound.connect(Target.local_endpoint());
        auto Peer = Target.accept();
        const auto ClientNative = Client.native_handle();
        const auto PeerNative = Peer.native_handle();
        auto ServerTls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
        Net::ssl::context ClientTls(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerTls->use_certificate_chain_file((Root / "cert.pem").string());
        ServerTls->use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientTls.set_verify_mode(Net::ssl::verify_none);
        for (auto* Context : {ServerTls.get(), &ClientTls})
        {
            if (!SSL_CTX_set_min_proto_version(Context->native_handle(), TLS1_3_VERSION) ||
                !SSL_CTX_set_max_proto_version(Context->native_handle(), TLS1_3_VERSION))
                throw std::runtime_error("TLS 1.3 setup failed");
        }
        Signals Sync;
        auto Ready = Sync.Ready.get_future();
        auto ClientReady = Sync.ClientReady.get_future();
        auto WarmSent = Sync.WarmSent.get_future();
        auto WarmReceived = Sync.WarmReceived.get_future();
        auto WarmObserved = Sync.WarmObserved.get_future();
        auto Sent = Sync.Sent.get_future();
        auto Received = Sync.Received.get_future();
        auto MeasuredObserved = Sync.MeasuredObserved.get_future();
        auto ClientHandleFuture = Sync.ClientHandle.get_future();
        auto TargetHandleFuture = Sync.TargetHandle.get_future();
        auto Stats = std::make_shared<Statistics>();
        std::promise<HANDLE> HandlePromise;
        auto HandleFuture = HandlePromise.get_future();
        std::promise<std::exception_ptr> ServerDonePromise;
        auto ServerDone = ServerDonePromise.get_future();
        auto Work = Net::make_work_guard(ServerIo);
        Net::co_spawn(Executor, RunServer({Executor, std::move(Inbound), std::move(Outbound), ServerTls,
            Config, Sync, Stats}), [&Sync, &ServerDonePromise](std::exception_ptr Error) {
                if (Error && !Sync.ServerReady.load(std::memory_order_acquire)) SetFailure(Sync.Ready, Error);
                ServerDonePromise.set_value(std::move(Error));
            });
        std::thread ServerThread([&] {
            try
            {
                AffinityScope Affinity(1ULL << 2U);
                HandlePromise.set_value(DuplicateCurrentThread());
                ServerIo.run();
            }
            catch (...)
            {
                const auto Error = std::current_exception();
                try { HandlePromise.set_exception(Error); } catch (...) {}
                SetFailure(Sync.Ready, Error);
                try { ServerDonePromise.set_value(Error); } catch (...) {}
            }
        });
        std::thread ClientThread(ClientPeer, std::move(Client), std::ref(ClientTls), Config, std::ref(Sync));
        std::thread TargetThread(TargetPeer, std::move(Peer), Config, std::ref(Sync));
        HANDLE Thread = nullptr, ClientThreadHandle = nullptr, TargetThreadHandle = nullptr;
        try
        {
            Thread = HandleFuture.get();
            ClientThreadHandle = ClientHandleFuture.get();
            TargetThreadHandle = TargetHandleFuture.get();
            Ready.get(); ClientReady.get();
            Sync.WarmGate.set_value();
            WarmSent.get(); WarmReceived.get();
            if (Config.Observe) WarmObserved.get();
            std::promise<void> Reset;
            auto ResetDone = Reset.get_future();
            Net::post(Executor, [Stats, &Reset] { *Stats = {}; Reset.set_value(); });
            ResetDone.get();
            const auto Start = std::chrono::steady_clock::now();
            const auto Cpu = CpuSeconds(Thread);
            const auto ClientCpu = CpuSeconds(ClientThreadHandle);
            const auto TargetCpu = CpuSeconds(TargetThreadHandle);
            const auto ProcessCpu = ProcessCpuSeconds();
            Sync.MeasureGate.set_value();
            Sent.get(); Received.get();
            if (Config.Observe) MeasuredObserved.get();
            std::promise<Statistics> Snapshot;
            auto SnapshotDone = Snapshot.get_future();
            Net::post(Executor, [Stats, &Snapshot] { Snapshot.set_value(*Stats); });
            const auto Result = SnapshotDone.get();
            if (Config.Observe)
            {
                const auto ObservedBytes = Config.Download ? Result.Write.Bytes : Result.Read.Bytes;
                if (ObservedBytes != Config.Bytes) throw std::runtime_error("observed byte count mismatch");
            }
            const auto CpuUsed = CpuSeconds(Thread) - Cpu;
            const auto ClientCpuUsed = CpuSeconds(ClientThreadHandle) - ClientCpu;
            const auto TargetCpuUsed = CpuSeconds(TargetThreadHandle) - TargetCpu;
            const auto ProcessCpuUsed = ProcessCpuSeconds() - ProcessCpu;
            const auto Wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count();
            const auto ServerThreadId = GetThreadId(Thread);
            const auto ClientThreadId = GetThreadId(ClientThreadHandle);
            const auto TargetThreadId = GetThreadId(TargetThreadHandle);
            if (!ServerThreadId || !ClientThreadId || !TargetThreadId)
                throw std::runtime_error("thread identity query failed");
            Sync.FinishGate.set_value();
            ClientThread.join(); TargetThread.join();
            if (Sync.ClientFailure) std::rethrow_exception(Sync.ClientFailure);
            if (Sync.TargetFailure) std::rethrow_exception(Sync.TargetFailure);
            const auto ServerError = ServerDone.get();
            if (ServerError) std::rethrow_exception(ServerError);
            Work.reset(); ServerThread.join();
            CloseHandle(Thread); Thread = nullptr;
            CloseHandle(ClientThreadHandle); ClientThreadHandle = nullptr;
            CloseHandle(TargetThreadHandle); TargetThreadHandle = nullptr;
            std::cout << "pid=" << GetCurrentProcessId() << " server_tid=" << ServerThreadId
                      << " client_tid=" << ClientThreadId << " target_tid=" << TargetThreadId
                      << " mode=" << (Config.Tls ? "tls" : "plain") << " direction="
                      << (Config.Download ? "down" : "up") << " bytes=" << Config.Bytes
                      << " observe=" << Config.Observe
                      << " server_cpu_s=" << CpuUsed << " client_cpu_s=" << ClientCpuUsed
                      << " target_cpu_s=" << TargetCpuUsed << " process_cpu_s=" << ProcessCpuUsed
                      << " wall_s=" << Wall << " cipher=" << (Config.Tls ? Sync.Cipher : "none");
            PrintSizes("read", Result.Read); PrintSizes("write", Result.Write);
            std::cout << "\n";
        }
        catch (...)
        {
            try { Sync.WarmGate.set_value(); } catch (...) {}
            try { Sync.MeasureGate.set_value(); } catch (...) {}
            try { Sync.FinishGate.set_value(); } catch (...) {}
            ::shutdown(ClientNative, SD_BOTH); ::shutdown(PeerNative, SD_BOTH);
            ServerIo.stop(); Work.reset();
            if (ClientThread.joinable()) ClientThread.join();
            if (TargetThread.joinable()) TargetThread.join();
            if (ServerThread.joinable()) ServerThread.join();
            if (Thread) CloseHandle(Thread);
            if (ClientThreadHandle) CloseHandle(ClientThreadHandle);
            if (TargetThreadHandle) CloseHandle(TargetThreadHandle);
            throw;
        }
    }
}

int main(int argc, char** argv)
{
    try
    {
        if (argc != 4 && argc != 5)
            throw std::invalid_argument("usage: tls|plain up|down MiB [observed|raw]");
        const std::string Mode = argv[1], Direction = argv[2];
        const auto MiB = std::stoull(argv[3]);
        const std::string Observation = argc == 5 ? argv[4] : "observed";
        if ((Mode != "tls" && Mode != "plain") || (Direction != "up" && Direction != "down") ||
            (Observation != "observed" && Observation != "raw") || MiB == 0 || MiB > 16384)
            throw std::invalid_argument("invalid benchmark arguments");
        Run(Options{Mode == "tls", Direction == "down", MiB * 1024U * 1024U, Observation == "observed"});
    }
    catch (const std::exception& Error)
    {
        std::cerr << Error.what() << '\n';
        return 1;
    }
}
