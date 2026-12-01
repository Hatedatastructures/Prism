/** @file TlsBurstCost.cpp @brief 回环 TLS 小块读取的探索性成本与暂存观察。 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Detail/TlsDataPlane.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include "../../Transport/Tls/TlsActivationTestSupport.hpp"
#include "../../Transport/Core/Resources.hpp"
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
#include <vector>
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
    struct TlsDataPlaneTestAccess final
    {
        static auto TailAllocated(const TlsDataPlane& Plane) noexcept -> bool
        { return Plane.InputStage_.capacity() != 0; }
    };
}

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;
    struct Counts final
    {
        std::uint64_t ReadCalls{0};
        std::uint64_t TailSeen{0};
        std::uint64_t Bytes{0};
        double CpuSeconds{0};
        double WallSeconds{0};
        std::string Version;
        std::string Cipher;
    };
    struct ReadRequest final
    {
        Prism::Transport::IByteStream& Plane;
        Prism::Transport::Detail::TlsDataPlane& Detail;
        std::span<std::byte> Bytes;
        Counts& Result;
    };

    auto ProcessCpuSeconds() -> double
    {
#ifdef _WIN32
        FILETIME Creation{}, Exit{}, Kernel{}, User{};
        if (!GetProcessTimes(GetCurrentProcess(), &Creation, &Exit, &Kernel, &User))
            throw std::runtime_error("GetProcessTimes failed");
        ULARGE_INTEGER K{}, U{};
        K.LowPart = Kernel.dwLowDateTime; K.HighPart = Kernel.dwHighDateTime;
        U.LowPart = User.dwLowDateTime; U.HighPart = User.dwHighDateTime;
        return static_cast<double>(K.QuadPart + U.QuadPart) / 1.0e7;
#else
        return static_cast<double>(std::clock()) / CLOCKS_PER_SEC;
#endif
    }

    auto SendBlock(Prism::Transport::TlsStream& Client, std::span<const std::byte> Bytes)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        co_await Net::post(Executor, Net::use_awaitable);
        const auto Count = co_await Net::async_write(Client, Net::buffer(Bytes.data(), Bytes.size()), Net::use_awaitable);
        if (Count != Bytes.size()) throw std::runtime_error("TLS client short write");
    }

    auto ReadBlock(ReadRequest Request) -> Net::awaitable<void>
    {
        std::size_t Offset = 0;
        while (Offset < Request.Bytes.size())
        {
            const auto Read = co_await Request.Plane.ReadSome(Request.Bytes.subspan(Offset));
            ++Request.Result.ReadCalls;
            Request.Result.TailSeen += Prism::Transport::Detail::TlsDataPlaneTestAccess::TailAllocated(Request.Detail) ? 1U : 0U;
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Request.Bytes.size() - Offset)
                throw std::runtime_error("TLS server read failed");
            Offset += Read.Bytes;
        }
        Request.Result.Bytes += Offset;
    }

    auto Run(std::size_t BlockBytes, std::size_t Repeats, Counts& Result) -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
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
        auto Server = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ServerLeaf), ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ClientLeaf), ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        Result.Version = SSL_get_version(Server->native_handle());
        Result.Cipher = SSL_get_cipher_name(Server->native_handle());
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsActivationTestAccess::Activate(Server, ServerLeaf);
        auto* Detail = dynamic_cast<Prism::Transport::Detail::TlsDataPlane*>(Plane.get());
        if (!Detail) throw std::runtime_error("TLS activation failed");
        std::vector<std::byte> Payload(BlockBytes, std::byte{0x6d}), Received(BlockBytes);
        const auto CpuStart = ProcessCpuSeconds();
        const auto WallStart = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Repeats; ++Index)
        {
            co_await (ReadBlock(ReadRequest{*Plane, *Detail, Received, Result}) && SendBlock(*Client, Payload));
            if (Received != Payload) throw std::runtime_error("TLS payload mismatch");
        }
        Result.WallSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStart).count();
        Result.CpuSeconds = ProcessCpuSeconds() - CpuStart;
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        if (!ServerClose.Close || !ServerClose.Drain || !ClientClose.Close || !ClientClose.Drain)
            throw std::runtime_error("TLS fixture retirement failed");
        if (!(co_await Server->Activity()->Drain()) || !(co_await Client->Activity()->Drain()))
            throw std::runtime_error("TLS activity retirement failed");
    }
}

int main(int argc, char** argv)
{
    try
    {
        const auto Block = argc > 1 ? std::stoull(argv[1]) : 4096ULL;
        const auto Repeats = argc > 2 ? std::stoull(argv[2]) : 2000ULL;
        if (Block == 0 || Block > 65536U || Repeats == 0 || Repeats > 100000U)
            throw std::invalid_argument("invalid benchmark size or repeats");
        Net::io_context Io;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        Counts Result;
        std::exception_ptr Error;
        Net::co_spawn(Executor, Run(Block, Repeats, Result), [&Error](std::exception_ptr Value) { Error = Value; });
        Io.run();
        if (Error) std::rethrow_exception(Error);
        std::cout << "bytes=" << Result.Bytes << " reads=" << Result.ReadCalls << " tail_seen=" << Result.TailSeen
                  << " cpu_s=" << Result.CpuSeconds << " wall_s=" << Result.WallSeconds
                  << " tls=" << Result.Version << " cipher=" << Result.Cipher << '\n';
        return Result.Bytes == Block * Repeats ? 0 : 1;
    }
    catch (const std::exception& Error)
    {
        std::cerr << Error.what() << '\n';
        return 1;
    }
}
