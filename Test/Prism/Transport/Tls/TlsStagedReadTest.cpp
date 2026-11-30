/** @file TlsStagedReadTest.cpp @brief 已暂存 TLS record 的批量读取。 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Detail/TlsDataPlane.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <exception>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <vector>

#include "../Core/Resources.hpp"

namespace Prism::Transport::Detail
{
    struct TlsDataPlaneTestAccess final
    {
        static auto Stage(TlsDataPlane& Plane, const std::vector<std::byte>& Ciphertext) -> void
        {
            std::size_t Offset = 0;
            for (const auto Buffer : Plane.Scratch_)
            {
                const auto Count = (std::min)(Buffer.size(), Ciphertext.size() - Offset);
                std::memcpy(Buffer.data(), Ciphertext.data() + Offset, Count);
                Offset += Count;
                if (Offset == Ciphertext.size())
                    break;
            }
            if (Offset != Ciphertext.size() || Plane.InputOffset_ != Plane.InputEnd_)
                throw std::runtime_error("TLS staging fixture cannot hold ciphertext");
            Plane.InputOffset_ = 0;
            Plane.InputEnd_ = Offset;
            Plane.PendingInput_ = false;
        }
    };
}

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    auto CheckStagedRecords(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        if (!SSL_CTX_set_min_proto_version(ServerContext.native_handle(), TLS1_3_VERSION) ||
            !SSL_CTX_set_min_proto_version(ClientContext.native_handle(), TLS1_3_VERSION))
            throw std::runtime_error("TLS 1.3 setup failed");
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket ClientSocket(Executor);
        ClientSocket.connect(Acceptor.local_endpoint());
        auto ServerLeaf = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
        auto Server = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(ServerLeaf), ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(ClientLeaf), ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = Server->AcquireDataPlane(ServerLeaf, Executor);
        auto* DataPlane = dynamic_cast<Prism::Transport::Detail::TlsDataPlane*>(Plane.get());
        if (!DataPlane)
            throw std::runtime_error("TLS takeover failed");

        constexpr std::size_t RecordBytes = 16U * 1024U;
        constexpr std::size_t CipherRecordBytes = RecordBytes + 22U;
        std::vector<std::byte> Payload(2U * RecordBytes);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        EXPECT_EQ(co_await Net::async_write(*Client, Net::buffer(Payload), Net::use_awaitable), Payload.size());
        std::vector<std::byte> Ciphertext(2U * CipherRecordBytes);
        EXPECT_EQ(co_await Net::async_read(ServerLeaf->NativeSocket(), Net::buffer(Ciphertext),
            Net::use_awaitable), Ciphertext.size());
        Prism::Transport::Detail::TlsDataPlaneTestAccess::Stage(*DataPlane, Ciphertext);
        std::vector<std::byte> Received(Payload.size());
        const auto First = co_await Plane->ReadSome(Received);
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_EQ(First.Bytes, Payload.size());
        auto Total = First.Bytes;
        while (Total < Received.size())
        {
            const auto Next = co_await Plane->ReadSome(std::span<std::byte>(Received).subspan(Total));
            if (Next.Failure.Failed() || Next.Bytes == 0)
                throw std::runtime_error("TLS staged read failed");
            Total += Next.Bytes;
        }
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        Server->ReleaseDataPlane();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Activity()->Drain()).has_value());
    }
}

TEST(TlsDataPlaneStagedRead, ReadsBufferedRecordsInOneCall)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckStagedRecords(Executor),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}
