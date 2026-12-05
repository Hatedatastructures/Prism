/** @file TlsRelay.cpp @brief 真实回环中继的 TLS 与明文组件成本。 */
#include "RelayStats.hpp"

#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnLife.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/NativeTls.hpp>
#include <Prism/Transport/PreviewIo.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/RelaySess.hpp>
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
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "Affinity.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Relay = Prism::Testing::TlsRelay;
    namespace Transport = Prism::Transport;
    using Tcp = Net::ip::tcp;
    constexpr std::size_t BlockBytes = 64U * 1024U;
    constexpr std::size_t WarmBytes = 16U * 1024U * 1024U;
    /** @brief 配置中继基准的传输方向、载荷规模和观察选项。 */
    struct Options final
    {
        bool Tls{false};
        bool Download{false};
        std::size_t Bytes{0};
        bool Observe{true};
    };
    /** @brief 同步基准双端的就绪、预热和测量阶段。 */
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

        /** @brief 接收服务端线程的 Windows 句柄。 */
        std::promise<HANDLE> ServerHandle_;
        std::promise<HANDLE> ClientHandle;
        std::promise<HANDLE> TargetHandle;

        /** @brief 接收服务端协程退出时的异常，无异常时为空。 */
        std::promise<std::exception_ptr> ServerDone_;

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

    /**
     * @brief 向仍在等待结果的一端报告异常。
     * @tparam Value 通知原本交付的结果类型。
     * @param Signal 可能已有结果的通知。
     * @param Error 本次操作捕获的异常。
     */
    template <typename Value>
    auto SetFailure(std::promise<Value>& Signal, std::exception_ptr Error) noexcept
        -> void
    {
        try
        {
            Signal.set_exception(Error);
        }
        catch (...)
        {
        }
    }

    auto Send(std::promise<void>& Signal)
        -> void { Signal.set_value(); }

    [[nodiscard]] auto MakePayload()
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result(BlockBytes);
        for (std::size_t Index = 0; Index < Result.size(); ++Index)
            Result[Index] = static_cast<std::byte>(Index % 251U);
        return Result;
    }

    template<typename Stream>
    auto SendBytes(Stream& Output, const std::vector<std::byte>& Payload, const std::size_t Total)
        -> void
    {
        std::size_t Sent = 0;
        while (Sent < Total)
        {
            const auto Count = (std::min)(Payload.size(), Total - Sent);
            Sent += Net::write(Output, Net::buffer(Payload.data(), Count));
        }
    }

    auto VerifyBytes(std::span<const std::byte> Bytes, const std::vector<std::byte>& Pattern,
        std::size_t Offset)
        -> void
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
    auto ReceiveBytes(Stream& Input, const std::vector<std::byte>& Pattern, const std::size_t Total)
        -> void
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

    /** @brief 指定本端在转发测试中的收发角色。 */
    enum class PeerRole
    {
        /** @brief 发送测试数据。 */
        Send,

        /** @brief 接收并校验数据。 */
        Receive,
    };

    /** @brief 指定本端的收发任务。 */
    struct PeerTransfer final
    {
        /** @brief 本端的收发角色。 */
        PeerRole Role_;

        /** @brief 正式测量中的传输字节数。 */
        std::size_t Bytes_;
    };

    /**
     * @brief 按阶段发出或接收测试负载。
     * @tparam Stream 支持同步读写的 TCP 或 TLS 流。
     * @param StreamValue 本端持有的流。
     * @param Transfer 本端的角色与正式测量字节数。
     * @param[in,out] Sync 等待开始信号并报告各阶段完成。
     */
    template <typename Stream>
    auto TransferPeer(Stream& StreamValue, const PeerTransfer Transfer, Signals& Sync)
        -> void
    {
        const auto Pattern = MakePayload();
        Sync.Warm.wait();
        if (Transfer.Role_ == PeerRole::Send)
        {
            SendBytes(StreamValue, Pattern, WarmBytes);
            Send(Sync.WarmSent);
        }
        else
        {
            ReceiveBytes(StreamValue, Pattern, WarmBytes);
            Send(Sync.WarmReceived);
        }

        Sync.Measure.wait();
        if (Transfer.Role_ == PeerRole::Send)
        {
            SendBytes(StreamValue, Pattern, Transfer.Bytes_);
            Send(Sync.Sent);
        }
        else
        {
            ReceiveBytes(StreamValue, Pattern, Transfer.Bytes_);
            Send(Sync.Received);
        }
        Sync.Finish.wait();
    }

    auto DrainToEof(Tcp::socket& Socket)
        -> void
    {
        std::array<std::byte, 1024> Buffer{};
        boost::system::error_code Error;
        while (!Error)
            (void)Socket.read_some(Net::buffer(Buffer), Error);
        if (Error != Net::error::eof)
            throw boost::system::system_error(Error);
    }

    auto FinishTcp(Tcp::socket& Socket, const bool Sender)
        -> void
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

    [[nodiscard]] auto DuplicateCurrentThread()
        -> HANDLE
    {
        HANDLE Handle = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &Handle,
            0, FALSE, DUPLICATE_SAME_ACCESS))
            throw std::runtime_error("thread handle failed");
        return Handle;
    }

    template<typename Function>
    auto PeerGuard(Signals& Sync, std::exception_ptr& Failure, Function Work) noexcept
        -> void
    {
        try { Work(); }
        catch (...)
        {
            const auto Error = std::current_exception();
            Failure = Error;
            SetFailure(Sync.ClientHandle, Error);
            SetFailure(Sync.TargetHandle, Error);
            SetFailure(Sync.ClientReady, Error);
            SetFailure(Sync.WarmSent, Error);
            SetFailure(Sync.WarmReceived, Error);
            SetFailure(Sync.WarmObserved, Error);
            SetFailure(Sync.Sent, Error);
            SetFailure(Sync.Received, Error);
            SetFailure(Sync.MeasuredObserved, Error);
        }
    }

    /** @brief 持有客户端线程的连接并借用本轮共享资源。 */
    struct ClientInput final
    {
        /** @brief 已连到中继的客户端套接字。 */
        Tcp::socket Socket_;

        /** @brief 测量结束并回收线程前一直有效的 TLS 上下文。 */
        Net::ssl::context& Context_;

        /** @brief 本轮转发的模式、方向和字节数。 */
        Options Config_;

        /** @brief 协调测试阶段并报告结果。 */
        Signals& Sync_;
    };

    /**
     * @brief 运行客户端收发任务并结束连接。
     * @param Input 客户端套接字与本轮参数。
     */
    auto RunClient(ClientInput& Input)
        -> void
    {
        AffinityScope Affinity(1ULL << 4U);
        auto& Sync = Input.Sync_;
        Sync.ClientHandle.set_value(DuplicateCurrentThread());
        auto Role = PeerRole::Send;
        if (Input.Config_.Download)
        {
            Role = PeerRole::Receive;
        }
        const PeerTransfer Transfer{Role, Input.Config_.Bytes};

        if (Input.Config_.Tls)
        {
            Net::ssl::stream<Tcp::socket> Tls(std::move(Input.Socket_), Input.Context_);
            Tls.handshake(Net::ssl::stream_base::client);
            Sync.Cipher = SSL_get_cipher_name(Tls.native_handle());
            Send(Sync.ClientReady);
            TransferPeer(Tls, Transfer, Sync);
            boost::system::error_code Error;
            Tls.shutdown(Error);
            if (Error)
            {
                throw boost::system::system_error(Error);
            }
        }
        else
        {
            Send(Sync.ClientReady);
            TransferPeer(Input.Socket_, Transfer, Sync);
            FinishTcp(Input.Socket_, Role == PeerRole::Send);
        }
    }

    /**
     * @brief 在线程入口运行客户端并向主线程报告异常。
     * @param Input 线程接管的连接与借用的测试资源。
     */
    auto ClientPeer(ClientInput Input)
        -> void
    {
        PeerGuard(Input.Sync_, Input.Sync_.ClientFailure, [&Input]()
        {
            RunClient(Input);
        });
    }

    /**
     * @brief 运行目标端的收发并结束 TCP 连接。
     * @param Socket 已接通的目标端套接字。
     * @param Config 转发方向和正式测量字节数。
     * @param[in,out] Sync 报告线程句柄、收发进度和异常。
     */
    auto TargetPeer(Tcp::socket Socket, const Options Config, Signals& Sync)
        -> void
    {
        auto Role = PeerRole::Receive;
        if (Config.Download)
        {
            Role = PeerRole::Send;
        }
        const PeerTransfer Transfer{Role, Config.Bytes};
        PeerGuard(Sync, Sync.TargetFailure, [&]()
        {
            AffinityScope Affinity(1ULL << 6U);
            Sync.TargetHandle.set_value(DuplicateCurrentThread());
            TransferPeer(Socket, Transfer, Sync);
            FinishTcp(Socket, Transfer.Role_ == PeerRole::Send);
        });
    }
    /** @brief 保存中继服务端的 socket、配置、统计和阶段同步对象。 */
    struct ServerInput final
    {
        Net::any_io_executor Executor;
        Tcp::socket Inbound;
        Tcp::socket Outbound;
        std::shared_ptr<Net::ssl::context> TlsContext;
        Options Config;
        Signals& Sync;
        std::shared_ptr<Relay::Statistics> Stats;
    };

    auto RunServer(ServerInput Input)
        -> Net::awaitable<void>
    {
        auto Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Transport::BufferPool Pool(Bytes);
        auto Carrier = std::make_shared<Transport::Reliable>(std::move(Input.Inbound));
        Prism::SharedIoCarrier Root = Carrier;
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
            auto Preview = Transport::PreviewIo::Create(Carrier, {{}, Bytes, {}});
            if (!Preview) throw std::runtime_error("plain preview creation failed");
            Root = std::move(*Preview);
        }
        auto Session = co_await Transport::RelaySess::Open(Root, Input.Executor);
        if (!Session) throw std::runtime_error("relay session open failed");
        if (Input.Config.Tls && !(co_await Session->ActivateTls()))
            throw std::runtime_error("TLS plane activation failed");
        auto Lifetime = std::make_shared<Transport::ConnLife>(Input.Executor);
        if (!Session->PrepareStream(Lifetime)) throw std::runtime_error("relay preparation failed");
        auto First = Session->CommitStream();
        if (!First) throw std::runtime_error("relay commit failed");
        auto Directions = Lifetime->AcquireDirections();
        if (!Directions) throw std::runtime_error("relay directions unavailable");
        auto FirstStream = std::move(*First);
        if (Input.Config.Observe)
            FirstStream = std::make_unique<Relay::ObservedStream>(std::move(FirstStream), Input.Stats,
                Relay::Observation{Input.Sync.WarmObserved, Input.Sync.MeasuredObserved,
                    Input.Config.Download, WarmBytes, Input.Config.Bytes});
        Transport::RelayLaneInput Lane{
            .First = std::move(FirstStream), .Second = std::make_unique<Transport::TcpStream>(
                Transport::TcpStreamInput{.Socket = std::move(Input.Outbound)}),
            .Buffers = &Pool, .Lifetime = Lifetime,
            .Directions = std::move(Directions), .BufferSize = BlockBytes};
        Net::experimental::channel<void(boost::system::error_code, Transport::RelayLaneResult)> Done(
            Input.Executor, 1);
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

    [[nodiscard]] auto CpuSeconds(HANDLE Thread)
        -> double
    {
        FILETIME Creation{}, Exit{}, Kernel{}, User{};
        if (!GetThreadTimes(Thread, &Creation, &Exit, &Kernel, &User))
            throw std::runtime_error("GetThreadTimes failed");
        ULARGE_INTEGER K{}, U{};
        K.LowPart = Kernel.dwLowDateTime; K.HighPart = Kernel.dwHighDateTime;
        U.LowPart = User.dwLowDateTime; U.HighPart = User.dwHighDateTime;
        return static_cast<double>(K.QuadPart + U.QuadPart) / 1.0e7;
    }

    [[nodiscard]] auto ProcessCpuSeconds()
        -> double
    {
        FILETIME Creation{}, Exit{}, Kernel{}, User{};
        if (!GetProcessTimes(GetCurrentProcess(), &Creation, &Exit, &Kernel, &User))
            throw std::runtime_error("GetProcessTimes failed");
        ULARGE_INTEGER K{}, U{};
        K.LowPart = Kernel.dwLowDateTime; K.HighPart = Kernel.dwHighDateTime;
        U.LowPart = User.dwLowDateTime; U.HighPart = User.dwHighDateTime;
        return static_cast<double>(K.QuadPart + U.QuadPart) / 1.0e7;
    }

    /**
     * @brief 输出单个方向的读写量分布。
     * @param Label 输出字段的方向前缀。
     * @param Value 本轮统计。
     */
    auto PrintSizes(const char* Label, const Relay::Sizes& Value)
        -> void
    {
        std::cout << ' ' << Label << "_calls=" << Value.Calls_ << ' ' << Label << "_bytes=" << Value.Bytes_
                  << ' ' << Label << "_min=" << Value.Minimum_ << ' ' << Label << "_max=" << Value.Maximum_
                  << ' ' << Label << "_buckets=" << Value.Buckets_[0] << ',' << Value.Buckets_[1] << ','
                  << Value.Buckets_[2] << ',' << Value.Buckets_[3] << ',' << Value.Buckets_[4];
    }

    /**
     * @brief 加载回环服务端证书并固定两端使用 TLS 1.3。
     * @param Server 服务端上下文。
     * @param Client 客户端上下文。
     */
    auto ConfigureTls(Net::ssl::context& Server, Net::ssl::context& Client)
        -> void
    {
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        Server.use_certificate_chain_file((Root / "cert.pem").string());
        Server.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        Client.set_verify_mode(Net::ssl::verify_none);
        for (auto* Context : {&Server, &Client})
        {
            const auto Handle = Context->native_handle();
            const bool IsTls13Only = SSL_CTX_set_min_proto_version(Handle, TLS1_3_VERSION) &&
                SSL_CTX_set_max_proto_version(Handle, TLS1_3_VERSION);
            if (!IsTls13Only)
            {
                throw std::runtime_error("TLS 1.3 setup failed");
            }
        }
    }

    /**
     * @brief 在指定核心上驱动服务端事件循环。
     * @param IoContext 服务端事件循环。
     * @param[in,out] Sync 交付线程句柄并转发异常。
     */
    auto DriveServer(Net::io_context& IoContext, Signals& Sync)
        -> void
    {
        try
        {
            AffinityScope Affinity(1ULL << 2U);
            Sync.ServerHandle_.set_value(DuplicateCurrentThread());
            IoContext.run();
        }
        catch (...)
        {
            const auto Error = std::current_exception();
            SetFailure(Sync.ServerHandle_, Error);
            SetFailure(Sync.Ready, Error);
            try
            {
                Sync.ServerDone_.set_value(Error);
            }
            catch (...)
            {
            }
        }
    }

    /**
     * @brief 测量失败时唤醒两端、断开套接字并停止服务端。
     * @param IoContext 要停止的服务端事件循环。
     * @param Sockets 两端已启动的原生套接字。
     * @param Sync 对端可能还在等待的阶段信号。
     */
    auto AbortTransfer(Net::io_context& IoContext, const std::array<SOCKET, 2>& Sockets, Signals& Sync)
        -> void
    {
        for (auto* Gate : {&Sync.WarmGate, &Sync.MeasureGate, &Sync.FinishGate})
        {
            try
            {
                Gate->set_value();
            }
            catch (...)
            {
            }
        }
        for (const auto Socket : Sockets)
        {
            ::shutdown(Socket, SD_BOTH);
        }
        IoContext.stop();
    }

    /**
     * @brief 输出一轮中继测量的设置、计时和读写量。
     * @param Config 本轮的传输设置。
     * @param Report 本轮的计时和读写统计。
     * @param Cipher TLS 协商选中的套件，明文模式输出 none。
     */
    auto PrintReport(const Options& Config, const Relay::TransferReport& Report, std::string_view Cipher)
        -> void
    {
        std::string_view Mode = "tls";
        if (!Config.Tls)
        {
            Mode = "plain";
            Cipher = "none";
        }
        std::string_view Direction = "up";
        if (Config.Download)
        {
            Direction = "down";
        }
        std::cout << "pid=" << GetCurrentProcessId() << " server_tid=" << Report.ServerThreadId_
                  << " client_tid=" << Report.ClientThreadId_ << " target_tid=" << Report.TargetThreadId_
                  << " mode=" << Mode << " direction=" << Direction << " bytes=" << Config.Bytes
                  << " observe=" << Config.Observe << " server_cpu_s=" << Report.ServerCpuSeconds_
                  << " client_cpu_s=" << Report.ClientCpuSeconds_ << " target_cpu_s="
                  << Report.TargetCpuSeconds_ << " process_cpu_s=" << Report.ProcessCpuSeconds_ << " wall_s="
                  << Report.WallSeconds_ << " cipher=" << Cipher;
        PrintSizes("read", Report.Io_.Read_);
        PrintSizes("write", Report.Io_.Write_);
        std::cout << "\n";
    }

    /**
     * @brief 在中继执行器上读取统计并核对正式传输量。
     * @param Executor 串行访问统计的执行器。
     * @param Stats 流当前使用的读写统计。
     * @param Config 决定校验方向和预期字节数。
     * @return 正式传输的统计，启用观测但字节数不符时抛出异常。
     */
    [[nodiscard]] auto ReadMeasuredStatistics(const Net::any_io_executor& Executor,
        const std::shared_ptr<Relay::Statistics>& Stats, const Options& Config)
        -> Relay::Statistics
    {
        std::promise<Relay::Statistics> Snapshot;
        auto SnapshotDone = Snapshot.get_future();
        Net::post(Executor, [Stats, Snapshot = std::move(Snapshot)]() mutable
        {
            Snapshot.set_value(*Stats);
        });
        auto Result = SnapshotDone.get();
        if (Config.Observe)
        {
            std::uint64_t ObservedBytes = 0;
            if (Config.Download)
            {
                ObservedBytes = Result.Write_.Bytes_;
            }
            else
            {
                ObservedBytes = Result.Read_.Bytes_;
            }
            if (ObservedBytes != Config.Bytes)
            {
                throw std::runtime_error("observed byte count mismatch");
            }
        }
        return Result;
    }

    /**
     * @brief 关闭主线程已接收的线程句柄。
     * @param Handles 待关闭的句柄，关闭后清空。
     */
    auto CloseThreadHandles(const std::array<HANDLE*, 3>& Handles) noexcept
        -> void
    {
        for (auto* Handle : Handles)
        {
            if (*Handle)
            {
                CloseHandle(*Handle);
                *Handle = nullptr;
            }
        }
    }

    /**
     * @brief 预热中继后测量真实回环转发并回收三个线程。
     * @param Config 本轮传输的模式、方向、大小和观测开关。
     */
    auto Run(Options Config)
        -> void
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
        ConfigureTls(*ServerTls, ClientTls);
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
        auto Stats = std::make_shared<Relay::Statistics>();
        auto HandleFuture = Sync.ServerHandle_.get_future();
        auto ServerDone = Sync.ServerDone_.get_future();
        auto Work = Net::make_work_guard(ServerIo);
        Net::co_spawn(Executor, RunServer({Executor, std::move(Inbound), std::move(Outbound), ServerTls,
            Config, Sync, Stats}), [&Sync](std::exception_ptr Error)
            {
                if (Error && !Sync.ServerReady.load(std::memory_order_acquire))
                {
                    SetFailure(Sync.Ready, Error);
                }
                Sync.ServerDone_.set_value(std::move(Error));
            });
        std::thread ServerThread{DriveServer, std::ref(ServerIo), std::ref(Sync)};
        std::thread ClientThread{ClientPeer, ClientInput{std::move(Client), ClientTls, Config, Sync}};
        std::thread TargetThread{TargetPeer, std::move(Peer), Config, std::ref(Sync)};
        HANDLE Thread = nullptr, ClientThreadHandle = nullptr, TargetThreadHandle = nullptr;
        try
        {
            Thread = HandleFuture.get();
            ClientThreadHandle = ClientHandleFuture.get();
            TargetThreadHandle = TargetHandleFuture.get();
            Ready.get();
            ClientReady.get();
            Sync.WarmGate.set_value();
            WarmSent.get();
            WarmReceived.get();
            if (Config.Observe)
            {
                WarmObserved.get();
            }
            std::promise<void> Reset;
            auto ResetDone = Reset.get_future();
            Net::post(Executor, [Stats, &Reset]()
            {
                *Stats = {};
                Reset.set_value();
            });
            ResetDone.get();
            const auto Start = std::chrono::steady_clock::now();
            const auto Cpu = CpuSeconds(Thread);
            const auto ClientCpu = CpuSeconds(ClientThreadHandle);
            const auto TargetCpu = CpuSeconds(TargetThreadHandle);
            const auto ProcessCpu = ProcessCpuSeconds();
            Sync.MeasureGate.set_value();
            Sent.get();
            Received.get();
            if (Config.Observe)
            {
                MeasuredObserved.get();
            }
            const auto Result = ReadMeasuredStatistics(Executor, Stats, Config);
            const Relay::TransferReport Report{
                .ServerCpuSeconds_ = CpuSeconds(Thread) - Cpu,
                .ClientCpuSeconds_ = CpuSeconds(ClientThreadHandle) - ClientCpu,
                .TargetCpuSeconds_ = CpuSeconds(TargetThreadHandle) - TargetCpu,
                .ProcessCpuSeconds_ = ProcessCpuSeconds() - ProcessCpu,
                .WallSeconds_ =
                    std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count(),
                .ServerThreadId_ = GetThreadId(Thread),
                .ClientThreadId_ = GetThreadId(ClientThreadHandle),
                .TargetThreadId_ = GetThreadId(TargetThreadHandle),
                .Io_ = Result,
            };
            const bool HasThreadIds = Report.ServerThreadId_ && Report.ClientThreadId_ &&
                Report.TargetThreadId_;
            if (!HasThreadIds)
            {
                throw std::runtime_error("thread identity query failed");
            }
            Sync.FinishGate.set_value();
            ClientThread.join();
            TargetThread.join();
            if (Sync.ClientFailure) std::rethrow_exception(Sync.ClientFailure);
            if (Sync.TargetFailure) std::rethrow_exception(Sync.TargetFailure);
            const auto ServerError = ServerDone.get();
            if (ServerError) std::rethrow_exception(ServerError);
            Work.reset();
            ServerThread.join();
            CloseThreadHandles({&Thread, &ClientThreadHandle, &TargetThreadHandle});
            PrintReport(Config, Report, Sync.Cipher);
        }
        catch (...)
        {
            AbortTransfer(ServerIo, {ClientNative, PeerNative}, Sync);
            Work.reset();
            if (ClientThread.joinable()) ClientThread.join();
            if (TargetThread.joinable()) TargetThread.join();
            if (ServerThread.joinable()) ServerThread.join();
            CloseThreadHandles({&Thread, &ClientThreadHandle, &TargetThreadHandle});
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
        std::string Observation = "observed";
        if (argc == 5)
        {
            Observation = argv[4];
        }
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
