/** @file TlsPathCostSupport.hpp @brief T69 TLS 路径成本实验的共享测量、证书与输出夹具。 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <process.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace Prism::Test::TlsPathCost
{
    namespace Net = boost::asio;

    constexpr std::size_t PayloadBytes = 1024ULL * 1024ULL * 1024ULL;
    constexpr std::size_t WriteBytes = 16ULL * 1024ULL;
    constexpr std::size_t WarmupBytes = 64ULL * 1024ULL * 1024ULL;
    constexpr std::size_t Repeats = 3;
    constexpr std::size_t ChunkHeaderBytes = sizeof(std::uint64_t);
    constexpr std::string_view ExpectedCipher = "TLS_AES_128_GCM_SHA256";
    constexpr std::string_view ExpectedVersion = "TLSv1.3";

    /** @brief 一次 arm 运行中可落盘的观测量；不把字节数冒充 syscall 或 record 数。 */
    struct Sample final
    {
        std::string Arm;
        std::string Phase;
        std::size_t Repeat{0};
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
        std::size_t Bytes{0};
        std::size_t WriteCalls{0};
        std::size_t ReadCalls{0};
        bool Completed{false};
        std::string Failure;
    };

    /** @brief 单个 arm 的 TLS 身份、隔离方式、样本或首个失败。 */
    struct ArmResult final
    {
        std::string Arm;
        std::string Path;
        std::string SocketOptions;
        std::string Verification;
        std::string TlsVersion;
        std::string Cipher;
        bool PeerVerified{false};
        bool TimedOut{false};
        bool Completed{false};
        bool CorrectnessPassed{false};
        std::vector<Sample> Samples;
        std::exception_ptr Failure;
        std::string FailureText;
    };

    /** @brief 协商后的公开 TLS 身份；只来自真实 SSL 对象。 */
    struct TlsMetadata final
    {
        std::string Version;
        std::string Cipher;
        bool PeerVerified{false};
    };

    /** @brief 复用仓库真实证书的 TLS 1.3 服务端/客户端上下文。 */
    class TlsContexts final
    {
    public:
        TlsContexts();

        Net::ssl::context Server;
        Net::ssl::context Client;
    };

    struct SocketPair final
    {
        Net::ip::tcp::socket Server;
        Net::ip::tcp::socket Peer;
    };

    struct SocketOptionsObservation final
    {
        int ReceiveBuffer{0};
        int SendBuffer{0};
        bool NoDelay{false};
    };

    /** @brief 生产 TLS leaf 只设置 TCP_NODELAY；SO_RCVBUF/SO_SNDBUF 保持 OS 默认并读回记录。 */
    inline auto ConfigureProductionTlsSocketOptions(Net::ip::tcp::socket& Socket) -> SocketOptionsObservation
    {
        boost::system::error_code Error;
        Socket.set_option(Net::ip::tcp::no_delay(true), Error);
        if (Error)
            throw std::runtime_error("could not set TCP_NODELAY: " + Error.message());
        Net::socket_base::receive_buffer_size Receive;
        Socket.get_option(Receive, Error);
        if (Error)
            throw std::runtime_error("could not read receive buffer: " + Error.message());
        Net::socket_base::send_buffer_size Send;
        Socket.get_option(Send, Error);
        if (Error)
            throw std::runtime_error("could not read send buffer: " + Error.message());
        Net::ip::tcp::no_delay NoDelay;
        Socket.get_option(NoDelay, Error);
        if (Error)
            throw std::runtime_error("could not read TCP_NODELAY: " + Error.message());
        return {Receive.value(), Send.value(), NoDelay.value()};
    }

    /** @brief 记录两端实际读回的 socket 选项，避免把默认缓冲区误写成显式设置。 */
    inline auto DescribeSocketOptions(const SocketOptionsObservation& Server,
        const SocketOptionsObservation& Peer) -> std::string
    {
        std::ostringstream Text;
        Text << "production-tls-leaf; TCP_NODELAY=" << (Server.NoDelay ? '1' : '0') << '/'
             << (Peer.NoDelay ? '1' : '0') << "; buffers=OS-default (not set); "
             << "receiveBuffer=" << Server.ReceiveBuffer << '/' << Peer.ReceiveBuffer
             << "; sendBuffer=" << Server.SendBuffer << '/' << Peer.SendBuffer;
        return Text.str();
    }

    /** @brief Windows 读取当前进程 user+kernel 100ns 计数；其他平台使用进程 CPU 时钟。 */
    inline auto ProcessCpuNanoseconds() -> std::uint64_t
    {
#ifdef _WIN32
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
            return 0;
        ULARGE_INTEGER KernelTime{};
        ULARGE_INTEGER UserTime{};
        KernelTime.LowPart = Kernel.dwLowDateTime;
        KernelTime.HighPart = Kernel.dwHighDateTime;
        UserTime.LowPart = User.dwLowDateTime;
        UserTime.HighPart = User.dwHighDateTime;
        return (KernelTime.QuadPart + UserTime.QuadPart) * 100ULL;
#else
        timespec Value{};
        if (::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &Value) != 0)
            return 0;
        return static_cast<std::uint64_t>(Value.tv_sec) * 1000000000ULL +
            static_cast<std::uint64_t>(Value.tv_nsec);
#endif
    }

    /** @brief 在构造任何 TlsInput 前清除逐操作诊断环境，避免窗口内文件或格式化。 */
    inline auto ClearMeasurementEnvironment() -> bool
    {
        constexpr std::array Names{"PRISM_TLS_LEAF_DIAGNOSTICS", "PRISM_RELAY_DIAGNOSTICS",
            "PRISM_RELAY_IO_COUNT_FILE"};
#ifdef _WIN32
        for (const auto* Name : Names)
        {
            if (::_putenv_s(Name, "") != 0)
                return false;
        }
#else
        for (const auto* Name : Names)
        {
            if (::unsetenv(Name) != 0)
                return false;
        }
#endif
        for (const auto* Name : Names)
        {
            if (std::getenv(Name) != nullptr)
                return false;
        }
        return true;
    }

    inline auto ConnectLoopback(const Net::any_io_executor& Executor) -> SocketPair
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        return {Acceptor.accept(), std::move(Peer)};
    }

    /** @brief 生成 16 KiB 模板；前 8 字节由每个逻辑写覆盖为绝对 offset。 */
    inline auto MakeChunkTemplate(const std::uint64_t Seed) -> std::vector<std::byte>
    {
        std::vector<std::byte> Result(WriteBytes);
        std::uint64_t State = 0x9E3779B97F4A7C15ULL ^ Seed;
        for (std::size_t Index = ChunkHeaderBytes; Index < Result.size(); ++Index)
        {
            State ^= State << 13U;
            State ^= State >> 7U;
            State ^= State << 17U;
            Result[Index] = static_cast<std::byte>(State >> 24U);
        }
        return Result;
    }

    inline auto SetChunkOffset(std::vector<std::byte>& Chunk, const std::uint64_t Offset) -> void
    {
        if (Chunk.size() < ChunkHeaderBytes)
            throw std::logic_error("chunk smaller than its offset header");
        std::memcpy(Chunk.data(), &Offset, ChunkHeaderBytes);
    }

    /** @brief 计时区内只读取 8 字节顺序证据；整块明文另由低频采样和独立 pass 校验。 */
    inline auto MatchesChunkHeader(const std::vector<std::byte>& Actual, const std::uint64_t Offset) -> bool
    {
        if (Actual.size() < ChunkHeaderBytes)
            return false;
        std::uint64_t Header = 0;
        std::memcpy(&Header, Actual.data(), ChunkHeaderBytes);
        return Header == Offset;
    }

    /** @brief 校验 offset 头与整个明文 chunk，检测顺序错误、重复或截断。 */
    inline auto MatchesChunk(const std::vector<std::byte>& Expected, const std::vector<std::byte>& Actual)
        -> bool
    {
        return Actual.size() == Expected.size() &&
            std::memcmp(Expected.data(), Actual.data(), Expected.size()) == 0;
    }

    /** @brief 只读取真实 SSL 对象的版本、cipher 和客户端证书验证结果。 */
    inline auto InspectTls(SSL* Ssl) -> TlsMetadata
    {
        if (!Ssl)
            throw std::runtime_error("TLS metadata requested from a null SSL");
        const auto* Cipher = SSL_get_current_cipher(Ssl);
        TlsMetadata Result;
        Result.Version = SSL_get_version(Ssl);
        Result.Cipher = Cipher ? SSL_CIPHER_get_name(Cipher) : "<none>";
        Result.PeerVerified = SSL_get_verify_result(Ssl) == X509_V_OK;
        if (std::string_view{Result.Version} != ExpectedVersion)
            throw std::runtime_error("path cost arm did not negotiate TLS 1.3");
        if (std::string_view{Result.Cipher} != ExpectedCipher)
            throw std::runtime_error("path cost arm did not negotiate TLS_AES_128_GCM_SHA256");
        return Result;
    }

    inline auto EscapeJson(const std::string& Value) -> std::string
    {
        std::string Result;
        Result.reserve(Value.size());
        for (const char Character : Value)
        {
            switch (Character)
            {
            case '\\':
                Result += "\\\\";
                break;
            case '"':
                Result += "\\\"";
                break;
            case '\n':
                Result += "\\n";
                break;
            case '\r':
                Result += "\\r";
                break;
            case '\t':
                Result += "\\t";
                break;
            default:
                Result.push_back(Character);
                break;
            }
        }
        return Result;
    }

    /** @brief 每个 arm 的样本和汇总写入同一 JSONL；文件在测量结束后才打开。 */
    class JsonlOutput final
    {
    public:
        explicit JsonlOutput(const std::filesystem::path& Directory)
        {
            std::error_code Error;
            std::filesystem::create_directories(Directory, Error);
            if (Error)
                throw std::runtime_error("could not create path cost output directory");
            Path_ = Directory / "tls-path-cost.jsonl";
            File_.open(Path_, std::ios::out | std::ios::trunc);
            if (!File_)
                throw std::runtime_error("could not create tls-path-cost.jsonl");
        }

        [[nodiscard]] auto Path() const noexcept -> const std::filesystem::path&
        {
            return Path_;
        }

        auto WriteSample(const Sample& Value) -> void
        {
            File_ << "{\"schema\":\"tls-path-cost/1\",\"record\":\"sample\",\"arm\":\""
                  << EscapeJson(Value.Arm) << "\",\"phase\":\"" << EscapeJson(Value.Phase)
                  << "\",\"repeat\":" << Value.Repeat << ",\"payloadBytes\":" << Value.Bytes
                  << ",\"writeBytes\":" << WriteBytes << ",\"bytes\":" << Value.Bytes
                  << ",\"pid\":" << ProcessId()
                  << ",\"cpuClock\":\"GetProcessTimes-user+kernel\",\"timer\":\"steady_clock\""
                  << ",\"writeCalls\":" << Value.WriteCalls << ",\"readCalls\":" << Value.ReadCalls
                  << ",\"wallNs\":" << Value.WallNs << ",\"cpuNs\":" << Value.CpuNs
                  << ",\"completed\":" << (Value.Completed ? "true" : "false") << ",\"failure\":\""
                  << EscapeJson(Value.Failure) << "\"}\n";
        }

        auto WriteResult(const ArmResult& Value) -> void
        {
            for (const auto& Item : Value.Samples)
                WriteSample(Item);
            std::vector<std::uint64_t> Wall;
            std::vector<std::uint64_t> Cpu;
            std::vector<std::size_t> Bytes;
            std::uint64_t CpuNs = 0;
            for (const auto& Item : Value.Samples)
            {
                if (Item.Phase != "measured")
                    continue;
                Wall.push_back(Item.WallNs);
                Cpu.push_back(Item.CpuNs);
                Bytes.push_back(Item.Bytes);
                CpuNs += Item.CpuNs;
            }
            if (!Wall.empty())
            {
                std::sort(Wall.begin(), Wall.end());
                std::sort(Cpu.begin(), Cpu.end());
                std::sort(Bytes.begin(), Bytes.end());
                const auto MedianWall = Wall[Wall.size() / 2U];
                const auto MedianCpu = Cpu[Cpu.size() / 2U];
                const auto MedianBytes = Bytes[Bytes.size() / 2U];
                const auto CpuPerGiB = MedianBytes == 0 ? 0.0
                                                        : static_cast<double>(MedianCpu) *
                        static_cast<double>(PayloadBytes) / static_cast<double>(MedianBytes);
                File_ << "{\"schema\":\"tls-path-cost/1\",\"record\":\"armSummary\",\"arm\":\""
                      << EscapeJson(Value.Arm) << "\",\"measuredSamples\":" << Wall.size()
                      << ",\"medianBytes\":" << MedianBytes << ",\"medianWallNs\":" << MedianWall
                      << ",\"medianCpuNs\":" << MedianCpu << ",\"cpuNsPerGiB\":" << std::fixed
                      << std::setprecision(3) << CpuPerGiB << ",\"totalMeasuredCpuNs\":" << CpuNs
                      << ",\"tlsVersion\":\"" << EscapeJson(Value.TlsVersion) << "\",\"cipher\":\""
                      << EscapeJson(Value.Cipher)
                      << "\",\"peerVerified\":" << (Value.PeerVerified ? "true" : "false") << ",\"path\":\""
                      << EscapeJson(Value.Path) << "\",\"timedOut\":" << (Value.TimedOut ? "true" : "false")
                      << ",\"socketOptions\":\"" << EscapeJson(Value.SocketOptions)
                      << "\",\"verification\":\"" << EscapeJson(Value.Verification)
                      << "\",\"completed\":" << (Value.Completed ? "true" : "false")
                      << ",\"correctnessPassed\":" << (Value.CorrectnessPassed ? "true" : "false")
                      << ",\"failure\":\"" << EscapeJson(Value.FailureText) << "\"}\n";
            }
            else if (!Value.FailureText.empty())
            {
                File_ << "{\"schema\":\"tls-path-cost/1\",\"record\":\"armFailure\",\"arm\":\""
                      << EscapeJson(Value.Arm) << "\",\"path\":\"" << EscapeJson(Value.Path)
                      << "\",\"timedOut\":" << (Value.TimedOut ? "true" : "false") << ",\"socketOptions\":\""
                      << EscapeJson(Value.SocketOptions) << "\",\"verification\":\""
                      << EscapeJson(Value.Verification) << "\",\"failure\":\""
                      << EscapeJson(Value.FailureText) << "\"}\n";
            }
            File_.flush();
        }

        auto PrintResult(const ArmResult& Value) -> void
        {
            if (!Value.FailureText.empty())
                std::cout << "[TlsPathCost] arm=" << Value.Arm << " failure=" << Value.FailureText << '\n';
            for (const auto& Item : Value.Samples)
            {
                if (Item.Phase != "measured")
                    continue;
                std::cout << "[TlsPathCost] arm=" << Item.Arm << " repeat=" << Item.Repeat
                          << " bytes=" << Item.Bytes << " wall_ns=" << Item.WallNs << " cpu_ns=" << Item.CpuNs
                          << " write_calls=" << Item.WriteCalls << '\n';
            }
        }

    private:
        [[nodiscard]] static auto ProcessId() noexcept -> unsigned long
        {
#ifdef _WIN32
            return static_cast<unsigned long>(::_getpid());
#else
            return static_cast<unsigned long>(::getpid());
#endif
        }

        std::filesystem::path Path_;
        std::ofstream File_;
    };

    inline auto OutputDirectory() -> std::filesystem::path
    {
        const auto* Value = std::getenv("PRISM_TLS_PATH_COST_OUTPUT_DIR");
        if (!Value || !*Value)
            throw std::runtime_error("PRISM_TLS_PATH_COST_OUTPUT_DIR must name a clean output directory");
        return std::filesystem::path{Value};
    }

    inline TlsContexts::TlsContexts()
        : Server(Net::ssl::context::tls_server), Client(Net::ssl::context::tls_client)
    {
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        const auto Certificate = (Repository / "cert.pem").generic_string();
        const auto PrivateKey = (Repository / "key.pem").generic_string();
        Server.use_certificate_chain_file(Certificate);
        Server.use_private_key_file(PrivateKey, Net::ssl::context::pem);
        Client.load_verify_file(Certificate);
        Client.set_verify_mode(Net::ssl::verify_peer);
        for (auto* Context : {&Server, &Client})
        {
            if (SSL_CTX_set_min_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1)
                throw std::runtime_error("could not set TLS 1.3 minimum");
            if (SSL_CTX_set_max_proto_version(Context->native_handle(), TLS1_3_VERSION) != 1)
                throw std::runtime_error("could not set TLS 1.3 maximum");
        }
        if (SSL_CTX_set_num_tickets(Server.native_handle(), 0) != 1)
            throw std::runtime_error("could not disable TLS session tickets");
        (void)SSL_CTX_set_session_cache_mode(Server.native_handle(), SSL_SESS_CACHE_OFF);
    }
} // namespace Prism::Test::TlsPathCost
