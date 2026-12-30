/**
 * @file TlsBurst.cpp
 * @brief 回环 TLS 小块读取的探索性成本与暂存观察。
 */
#include <Prism/Network/Transport/Detail/TlsPlane.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/Connector.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl.hpp>
#include <openssl/ssl.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <vector>

#include "../../../Prism/Network/Transport/Tls/Retire/TlsAct.hpp"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <ctime>
#endif

namespace Prism::Transport::Detail
{
    /** @brief 为基准读取 TLS 数据面内部输入缓冲的分配状态。 */
    struct TlsAccess final
    {
        /**
         * @brief 检查输入暂存缓冲是否已分配。
         * @param Plane 借用的 TLS 数据面。
         * @return 暂存缓冲容量非零时为 true，否则为 false。
         */
        static auto TailAllocated(const TlsPlane& Plane) noexcept
            -> bool
        {
            return Plane.InputStage_.capacity() != 0;
        }
    };
} // namespace Prism::Transport::Detail

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 保存 TLS 突发读取的调用、字节和资源测量值。 */
    struct Counts final
    {
        /** @brief 数据面读取调用次数。 */
        std::uint64_t ReadCalls{0};

        /** @brief 读取后观察到输入暂存缓冲已分配的次数。 */
        std::uint64_t TailSeen{0};

        /** @brief 已完整读取的载荷字节数。 */
        std::uint64_t Bytes{0};

        /** @brief 测量窗口内进程 CPU 时间差，单位为秒。 */
        double CpuSeconds{0};

        /** @brief 测量窗口的墙钟时间，单位为秒。 */
        double WallSeconds{0};

        /** @brief TLS 握手协商出的协议版本。 */
        std::string Version;

        /** @brief TLS 握手协商出的密码套件。 */
        std::string Cipher;
    };

    /** @brief 借用 TLS 读取目标、数据面和计数结果。 */
    struct ReadRequest final
    {
        /** @brief 执行读取的数据面。 */
        Prism::Transport::ByteStream& Plane;

        /** @brief 用于检查输入暂存状态的 TLS 数据面。 */
        Prism::Transport::Detail::TlsPlane& Detail;

        /** @brief 接收明文的借用缓冲。 */
        std::span<std::byte> Bytes;

        /** @brief 接收读取次数和字节数的借用统计。 */
        Counts& Result;
    };

    /**
     * @brief 读取当前进程消耗的 CPU 时间。
     * @return CPU 时间的秒数；Windows 查询失败时抛出异常。
     */
    auto ProcessCpuSeconds()
        -> double
    {
#ifdef _WIN32
        FILETIME Creation{}, Exit{}, Kernel{}, User{};
        if (!GetProcessTimes(GetCurrentProcess(), &Creation, &Exit, &Kernel, &User))
            throw std::runtime_error("GetProcessTimes failed");
        ULARGE_INTEGER K{}, U{};
        K.LowPart = Kernel.dwLowDateTime;
        K.HighPart = Kernel.dwHighDateTime;
        U.LowPart = User.dwLowDateTime;
        U.HighPart = User.dwHighDateTime;
        return static_cast<double>(K.QuadPart + U.QuadPart) / 1.0e7;
#else
        return static_cast<double>(std::clock()) / CLOCKS_PER_SEC;
#endif
    }

    /**
     * @brief 从客户端发送完整测试载荷。
     * @param Client 借用的 TLS 流，须保持有效直至任务完成。
     * @param Bytes 借用的明文，须保持有效且不变直至任务完成。
     * @return 等待结束表示载荷已写入；写入失败或长度不足时抛出异常。
     */
    auto SendBlock(Prism::Transport::TlsStream& Client, std::span<const std::byte> Bytes)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        co_await Net::post(Executor, Net::use_awaitable);
        const auto Count =
            co_await Net::async_write(Client, Net::buffer(Bytes.data(), Bytes.size()), Net::use_awaitable);
        if (Count != Bytes.size())
            throw std::runtime_error("TLS client short write");
    }

    /**
     * @brief 读满目标缓冲并累计读取和暂存观察结果。
     * @param Request 按值接收的借用请求，其中引用和缓冲须保持有效直至任务完成。
     * @return 等待结束表示已读满并更新统计；读取失败、无进度或越界时抛出异常。
     */
    auto ReadBlock(ReadRequest Request)
        -> Net::awaitable<void>
    {
        std::size_t Offset = 0;
        while (Offset < Request.Bytes.size())
        {
            const auto Read = co_await Request.Plane.ReadSome(Request.Bytes.subspan(Offset));
            ++Request.Result.ReadCalls;
            if (Prism::Transport::Detail::TlsAccess::TailAllocated(Request.Detail))
            {
                ++Request.Result.TailSeen;
            }
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Request.Bytes.size() - Offset)
                throw std::runtime_error("TLS server read failed");
            Offset += Read.Bytes;
        }
        Request.Result.Bytes += Offset;
    }

    /**
     * @brief 建立回环 TLS 连接并重复发送和读取固定载荷。
     * @param BlockBytes 每次传输的字节数。
     * @param Repeats 重复次数。
     * @param[out] Result 借用的统计结果，须保持有效至协程完成。
     * @return 等待传输和载体退休结束；设置、传输或退休失败时抛出异常。
     * @note CPU 和墙钟计时覆盖传输与逐次校验，不包含握手和后续关闭。
     */
    auto Run(std::size_t BlockBytes, std::size_t Repeats, Counts& Result)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "Docs/Tutorial/Examples/cert.pem").string());
        ServerContext.use_private_key_file((Root / "Docs/Tutorial/Examples/key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        if (!SSL_CTX_set_min_proto_version(ServerContext.native_handle(), TLS1_3_VERSION) ||
            !SSL_CTX_set_max_proto_version(ServerContext.native_handle(), TLS1_3_VERSION) ||
            !SSL_CTX_set_min_proto_version(ClientContext.native_handle(), TLS1_3_VERSION) ||
            !SSL_CTX_set_max_proto_version(ClientContext.native_handle(), TLS1_3_VERSION))
            throw std::runtime_error("TLS 1.3 setup failed");
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Socket(Executor);
        Socket.connect(Acceptor.local_endpoint());
        auto ServerLeaf = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Server = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ServerLeaf),
            ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ClientLeaf),
            ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        Result.Version = SSL_get_version(Server->native_handle());
        Result.Cipher = SSL_get_cipher_name(Server->native_handle());
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsAct::Activate(Server, ServerLeaf);
        auto* Detail = dynamic_cast<Prism::Transport::Detail::TlsPlane*>(Plane.get());
        if (!Detail)
            throw std::runtime_error("TLS activation failed");
        std::vector<std::byte> Payload(BlockBytes, std::byte{0x6d}), Received(BlockBytes);
        const auto CpuStart = ProcessCpuSeconds();
        const auto WallStart = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Repeats; ++Index)
        {
            co_await (
                ReadBlock(ReadRequest{*Plane, *Detail, Received, Result}) && SendBlock(*Client, Payload));
            if (Received != Payload)
                throw std::runtime_error("TLS payload mismatch");
        }
        Result.WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStart).count();
        Result.CpuSeconds = ProcessCpuSeconds() - CpuStart;
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        if (!ServerClose.Close || !ServerClose.Drain || !ClientClose.Close || !ClientClose.Drain)
            throw std::runtime_error("TLS fixture retirement failed");
        if (!(co_await Server->Activity()->Drain()) || !(co_await Client->Activity()->Drain()))
            throw std::runtime_error("TLS activity retirement failed");
    }
} // namespace

/**
 * @brief 解析参数并执行 TLS 小块传输观察。
 * @param Argc 参数个数。
 * @param Argv 参数数组；可选块大小和重复次数。
 * @return 成功且字节数符合预算时返回 0，否则返回 1。
 */
int main(int Argc, char** Argv)
{
    try
    {
        auto Block = 4096ULL;
        if (Argc > 1)
        {
            Block = std::stoull(Argv[1]);
        }
        auto Repeats = 2000ULL;
        if (Argc > 2)
        {
            Repeats = std::stoull(Argv[2]);
        }
        if (Block == 0 || Block > 65536U || Repeats == 0 || Repeats > 100000U)
            throw std::invalid_argument("invalid benchmark size or repeats");
        Net::io_context Io;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        Counts Result;
        std::exception_ptr Error;
        Net::co_spawn(Executor, Run(Block, Repeats, Result),
            [&Error](std::exception_ptr Value) { Error = Value; });
        Io.run();
        if (Error)
            std::rethrow_exception(Error);
        std::cout << "bytes=" << Result.Bytes << " reads=" << Result.ReadCalls
                  << " tail_seen=" << Result.TailSeen << " cpu_s=" << Result.CpuSeconds
                  << " wall_s=" << Result.WallSeconds << " tls=" << Result.Version
                  << " cipher=" << Result.Cipher << '\n';
        if (Result.Bytes == Block * Repeats)
        {
            return 0;
        }
        return 1;
    }
    catch (const std::exception& Error)
    {
        std::cerr << Error.what() << '\n';
        return 1;
    }
}
