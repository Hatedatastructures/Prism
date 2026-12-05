/** @file TlsFixture.hpp @brief TLS 证书、连接与明文校验夹具。 */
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

namespace Prism::Test::TlsFixture
{
    namespace Net = boost::asio;

    /** @brief 完整传输载荷的字节数。 */
    constexpr std::size_t PayloadBytes = 1024ULL * 1024ULL * 1024ULL;

    /** @brief 每次写入的明文字节数。 */
    constexpr std::size_t WriteBytes = 16ULL * 1024ULL;

    /** @brief 测量前预热传输的字节数。 */
    constexpr std::size_t WarmupBytes = 64ULL * 1024ULL * 1024ULL;

    /** @brief 每种场景的重复次数。 */
    constexpr std::size_t Repeats = 3;

    /** @brief 测试块首部存储偏移的字节数。 */
    constexpr std::size_t ChunkHeaderBytes = sizeof(std::uint64_t);

    /** @brief 测试要求协商出的密码套件。 */
    constexpr std::string_view ExpectedCipher = "TLS_AES_128_GCM_SHA256";

    /** @brief 测试要求协商出的 TLS 版本。 */
    constexpr std::string_view ExpectedVersion = "TLSv1.3";

    /** @brief 从 SSL 对象读取的协议、密码套件和验证结果。 */
    struct TlsMetadata final
    {
        /** @brief SSL 对象报告的协议版本。 */
        std::string Version;
        /** @brief 当前密码套件；未设置时记录占位文本。 */
        std::string Cipher;
        /** @brief SSL_get_verify_result 是否等于 X509_V_OK。 */
        bool PeerVerified{false};
    };

    /** @brief 复用仓库真实证书的 TLS 1.3 服务端/客户端上下文。 */
    class TlsContexts final
    {
    public:
        /** @brief 加载仓库证书并配置服务端与客户端 TLS 1.3 上下文。 */
        TlsContexts();

        /** @brief 持有服务端证书和私钥的 TLS 上下文。 */
        Net::ssl::context Server;

        /** @brief 使用仓库证书验证对端的客户端 TLS 上下文。 */
        Net::ssl::context Client;
    };

    /** @brief 持有服务端和对端测试 socket。 */
    struct SocketPair final
    {
        /** @brief 回环连接的服务端套接字。 */
        Net::ip::tcp::socket Server;

        /** @brief 回环连接的对端套接字。 */
        Net::ip::tcp::socket Peer;
    };

    /** @brief 保存测试 socket 的缓冲区和无延迟设置。 */
    struct SocketOptionsObservation final
    {
        /** @brief 系统读回的接收缓冲大小，单位为字节。 */
        int ReceiveBuffer{0};

        /** @brief 系统读回的发送缓冲大小，单位为字节。 */
        int SendBuffer{0};

        /** @brief 系统读回的 TCP_NODELAY 开关。 */
        bool NoDelay{false};
    };

    /**
     * @brief 设置 TCP_NODELAY 并读回 socket 选项。
     * @param[in,out] Socket 待配置的连接；缓冲区大小不由本函数设置。
     * @return 接收缓冲、发送缓冲和 TCP_NODELAY 的读回值；设置或读取失败时抛出异常。
     */
    inline auto ConfigureProductionTlsSocketOptions(Net::ip::tcp::socket& Socket)
        -> SocketOptionsObservation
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

    /**
     * @brief 描述两端实际读回的套接字选项。
     * @param Server 服务端读回的选项。
     * @param Peer 对端读回的选项。
     * @return 包含 TCP_NODELAY 和系统默认缓冲区大小的文本。
     */
    inline auto DescribeSocketOptions(const SocketOptionsObservation& Server,
                                      const SocketOptionsObservation& Peer)
        -> std::string
    {
        std::ostringstream Text;
        char ServerNoDelay = '0';
        if (Server.NoDelay)
        {
            ServerNoDelay = '1';
        }
        char PeerNoDelay = '0';
        if (Peer.NoDelay)
        {
            PeerNoDelay = '1';
        }
        Text << "production-tls-leaf; TCP_NODELAY=" << ServerNoDelay << '/'
             << PeerNoDelay << "; buffers=OS-default (not set); "
             << "receiveBuffer=" << Server.ReceiveBuffer << '/' << Peer.ReceiveBuffer
             << "; sendBuffer=" << Server.SendBuffer << '/' << Peer.SendBuffer;
        return Text.str();
    }

    /**
     * @brief 读取当前进程的 CPU 时间。
     * @return CPU 纳秒数；平台时钟读取失败时返回零。
     */
    inline auto ProcessCpuNanoseconds()
        -> std::uint64_t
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

    /**
     * @brief 同步建立一对回环 TCP socket。
     * @param Executor 监听及连接使用的执行器。
     * @return 服务端和客户端 socket；连接失败时抛出异常。
     */
    inline auto ConnectLoopback(const Net::any_io_executor& Executor)
        -> SocketPair
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Peer(Executor);
        Peer.connect(Acceptor.local_endpoint());
        return {Acceptor.accept(), std::move(Peer)};
    }

    /**
     * @brief 生成带偏移头空间的 16 KiB 明文模板。
     * @param Seed 生成模板内容使用的种子。
     * @return 拥有型块；前八字节留给后续写入偏移。
     */
    inline auto MakeChunkTemplate(const std::uint64_t Seed)
        -> std::vector<std::byte>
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

    /**
     * @brief 将偏移写入块首部。
     * @param[in,out] Chunk 待更新的块；长度不足八字节时抛出异常。
     * @param Offset 以本机字节序写入的偏移。
     */
    inline auto SetChunkOffset(std::vector<std::byte>& Chunk, const std::uint64_t Offset)
        -> void
    {
        if (Chunk.size() < ChunkHeaderBytes)
            throw std::logic_error("chunk smaller than its offset header");
        std::memcpy(Chunk.data(), &Offset, ChunkHeaderBytes);
    }

    /**
     * @brief 检查块首部记录的偏移。
     * @param Actual 待检查的块。
     * @param Offset 预期偏移。
     * @return 首部完整且偏移一致时返回 true，否则返回 false。
     */
    inline auto MatchesChunkHeader(const std::vector<std::byte>& Actual, const std::uint64_t Offset)
        -> bool
    {
        if (Actual.size() < ChunkHeaderBytes)
            return false;
        std::uint64_t Header = 0;
        std::memcpy(&Header, Actual.data(), ChunkHeaderBytes);
        return Header == Offset;
    }

    /**
     * @brief 比较预期块与实际块的全部字节。
     * @param Expected 含预期首部和载荷的块。
     * @param Actual 待检查的块。
     * @return 长度及内容均相同时返回 true，否则返回 false。
     */
    inline auto MatchesChunk(const std::vector<std::byte>& Expected, const std::vector<std::byte>& Actual)
        -> bool
    {
        return Actual.size() == Expected.size() &&
            std::memcmp(Expected.data(), Actual.data(), Expected.size()) == 0;
    }

    /**
     * @brief 读取 SSL 对象的版本、密码套件和对端验证结果。
     * @param Ssl 借用的 SSL 对象；为空时抛出异常。
     * @return 协商信息及验证结果；版本或密码套件不符合预期时抛出异常。
     * @note PeerVerified 只反映 SSL_get_verify_result 的当前返回值。
     */
    inline auto InspectTls(SSL* Ssl)
        -> TlsMetadata
    {
        if (!Ssl)
            throw std::runtime_error("TLS metadata requested from a null SSL");
        const auto* Cipher = SSL_get_current_cipher(Ssl);
        TlsMetadata Result;
        Result.Version = SSL_get_version(Ssl);
        Result.Cipher = "<none>";
        if (Cipher)
        {
            Result.Cipher = SSL_CIPHER_get_name(Cipher);
        }
        Result.PeerVerified = SSL_get_verify_result(Ssl) == X509_V_OK;
        if (std::string_view{Result.Version} != ExpectedVersion)
            throw std::runtime_error("path cost arm did not negotiate TLS 1.3");
        if (std::string_view{Result.Cipher} != ExpectedCipher)
            throw std::runtime_error("path cost arm did not negotiate TLS_AES_128_GCM_SHA256");
        return Result;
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
} // namespace Prism::Test::TlsFixture
