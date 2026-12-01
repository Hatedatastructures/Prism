/** @file TlsStagedReadTest.cpp @brief 已暂存 TLS record 的批量读取。 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Detail/TlsDataPlane.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <exception>
#include <filesystem>
#include <memory>
#include <new>
#include <stdexcept>
#include <thread>
#include <vector>

#include "../Core/Resources.hpp"
#include "TlsActivationTestSupport.hpp"

namespace Prism::Transport::Detail
{
    struct TlsDataPlaneTestAccess final
    {
        static auto IdleBuffersReleased(const TlsDataPlane& Plane) -> bool
        {
            return Plane.InputStage_.capacity() == 0 && Plane.RetainedAggregateCapacity() == 0;
        }
        static auto AggregateCapacity(const TlsDataPlane& Plane) -> std::size_t
        {
            return Plane.RetainedAggregateCapacity();
        }
        static auto InputTailCapacity(const TlsDataPlane& Plane) -> std::size_t
        {
            return Plane.InputStage_.capacity();
        }
        static auto HoldIdleState(const TlsDataPlane& Plane) -> std::shared_ptr<void>
        {
            return Plane.IdleAggregate_;
        }
        static auto WaitReturned(TlsDataPlane& Plane) -> boost::asio::awaitable<bool>
        {
            return Plane.Activity_->WaitReturned();
        }
        static auto RejectIdleAggregate(boost::asio::any_io_executor)
            -> std::shared_ptr<TlsDataPlane::IdleAggregateState>
        {
            throw std::bad_alloc();
        }
        static auto InjectIdleAllocationFailure(TlsDataPlane& Plane) -> bool
        {
            if (Plane.IdleAggregate_ || !Plane.InputWaiting_ || !Plane.EnsureAggregate(68U * 1024U))
                return false;
            Plane.ScheduleIdleAggregate(&RejectIdleAggregate);
            return true;
        }
        static auto HasStagedInput(const TlsDataPlane& Plane) -> bool
        {
            return Plane.InputOffset_ < Plane.InputEnd_;
        }
        static auto ReleaseIdle(TlsDataPlane& Plane) -> void
        {
            Plane.ReleaseIdleBuffers();
        }
        static auto HasPendingOutput(const TlsDataPlane& Plane) -> bool
        {
            return Plane.Aggregate_ && Plane.AggregateSent_ < Plane.AggregateUsed_;
        }
        static auto SeedAggregate(TlsDataPlane& Plane, std::span<const std::byte> Bytes,
            std::size_t Sent) -> void
        {
            Plane.Aggregate_ = std::make_unique<std::byte[]>(Bytes.size());
            std::memcpy(Plane.Aggregate_.get(), Bytes.data(), Bytes.size());
            Plane.AggregateCapacity_ = Bytes.size();
            Plane.AggregateUsed_ = Bytes.size();
            Plane.AggregateSent_ = Sent;
        }

        static auto Flush(TlsDataPlane& Plane) -> boost::asio::awaitable<Prism::IoResult>
        {
            co_return co_await Plane.FlushAggregateWith(Plane.Leaf_->NativeSocket());
        }
        template<typename Socket>
        static auto FlushWith(TlsDataPlane& Plane, Socket& SocketValue) -> boost::asio::awaitable<Prism::IoResult>
        {
            co_await boost::asio::this_coro::throw_if_cancelled(false);
            co_return co_await Plane.FlushAggregateWith(SocketValue);
        }

        static auto Encode(TlsDataPlane& Plane, std::span<const std::byte> Bytes) -> std::size_t
        {
            if (!Plane.EnsureAggregate(68U * 1024U)) throw std::bad_alloc();
            boost::system::error_code Error;
            std::size_t Encrypted = 0;
            Plane.Engine_.write(boost::asio::buffer(Bytes.data(), Bytes.size()), Error, Encrypted);
            if (Error || Encrypted != Bytes.size()) throw std::runtime_error("TLS fixture encoding failed");
            const auto Output = Plane.Engine_.get_output(
                boost::asio::buffer(Plane.Aggregate_.get(), Plane.AggregateCapacity_));
            Plane.AggregateUsed_ = Output.size();
            return Output.size();
        }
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
            if (Plane.InputOffset_ != Plane.InputEnd_ || Ciphertext.size() - Offset > Plane.InputTailCapacity_)
                throw std::runtime_error("TLS staging fixture cannot hold ciphertext");
            Plane.InputStage_.assign(Ciphertext.begin() + static_cast<std::ptrdiff_t>(Offset), Ciphertext.end());
            Plane.InputOffset_ = 0;
            Plane.InputEnd_ = Ciphertext.size();
            Plane.PendingInput_ = false;
        }
    };
}

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    struct ShortWriteSocket final
    {
        Net::ip::tcp::socket& Socket;
        Net::cancellation_signal& Signal;
        Net::steady_timer Timer;
        std::size_t Calls{0};
        bool WaitStarted{false};

        auto write_some(Net::const_buffer Bytes, boost::system::error_code& Error) -> std::size_t
        {
            if (Calls++ == 0)
                return Socket.write_some(Net::buffer(Bytes, 4096), Error);
            Error = Net::error::would_block;
            return 0;
        }

        template<typename Token>
        auto async_wait(Net::socket_base::wait_type, Token&& Completion)
        {
            WaitStarted = true;
            Net::post(Socket.get_executor(), [this] { Signal.emit(Net::cancellation_type::all); });
            return Timer.async_wait(std::forward<Token>(Completion));
        }
    };

    auto CancelWrite(Net::any_io_executor Executor, Net::cancellation_signal& Signal) -> Net::awaitable<void>
    {
        co_await Net::post(Executor, Net::use_awaitable);
        Signal.emit(Net::cancellation_type::all);
    }

    auto CheckIdleAndSend(Net::any_io_executor Executor, Prism::Transport::TlsStream& Client,
        Prism::Transport::Detail::TlsDataPlane& Plane) -> Net::awaitable<void>
    {
        co_await Net::post(Executor, Net::use_awaitable);
        EXPECT_TRUE(Prism::Transport::Detail::TlsDataPlaneTestAccess::IdleBuffersReleased(Plane));
        const std::array<std::byte, 1> Payload{std::byte{42}};
        EXPECT_EQ(co_await Net::async_write(Client, Net::buffer(Payload), Net::use_awaitable), 1U);
    }

    auto ReadComplete(Prism::Transport::IByteStream& Plane, std::span<std::byte> Bytes)
        -> Net::awaitable<std::size_t>
    {
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            const auto Read = co_await Plane.ReadSome(Bytes.subspan(Offset));
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Bytes.size() - Offset)
                throw std::runtime_error("TLS bulk read failed");
            Offset += Read.Bytes;
        }
        co_return Offset;
    }

    auto CheckPlaneWrite(Prism::Transport::IByteStream& Plane, Prism::Transport::TlsStream& Client,
        std::span<const std::byte> Payload) -> Net::awaitable<void>
    {
        std::vector<std::byte> Received(Payload.size());
        const auto [Written, Read] = co_await (Plane.WriteSome(Payload) &&
            Net::async_read(Client, Net::buffer(Received), Net::use_awaitable));
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_EQ(Written.Bytes, Payload.size());
        EXPECT_EQ(Read, Payload.size());
        EXPECT_TRUE(std::equal(Received.begin(), Received.end(), Payload.begin()));
    }

    auto CheckPartialStagedInput(Prism::Transport::Detail::TlsDataPlane& Plane,
        Prism::Transport::TlsStream& Client, Net::ip::tcp::socket& Socket) -> Net::awaitable<void>
    {
        constexpr std::size_t RecordBytes = 16U * 1024U;
        constexpr std::size_t CipherRecordBytes = RecordBytes + 22U;
        std::vector<std::byte> Payload(4U * RecordBytes);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        EXPECT_EQ(co_await Net::async_write(Client, Net::buffer(Payload), Net::use_awaitable),
            Payload.size());
        std::vector<std::byte> Ciphertext(4U * CipherRecordBytes);
        EXPECT_EQ(co_await Net::async_read(Socket, Net::buffer(Ciphertext), Net::use_awaitable),
            Ciphertext.size());
        Prism::Transport::Detail::TlsDataPlaneTestAccess::Stage(Plane, Ciphertext);
        std::vector<std::byte> Received(Payload.size());
        const auto First = co_await Plane.ReadSome(std::span<std::byte>(Received).first(1U));
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_EQ(First.Bytes, 1U);
        EXPECT_TRUE(Prism::Transport::Detail::TlsDataPlaneTestAccess::HasStagedInput(Plane));
        EXPECT_GT(Prism::Transport::Detail::TlsDataPlaneTestAccess::InputTailCapacity(Plane), 0U);
        Prism::Transport::Detail::TlsDataPlaneTestAccess::ReleaseIdle(Plane);
        EXPECT_GT(Prism::Transport::Detail::TlsDataPlaneTestAccess::InputTailCapacity(Plane), 0U);
        EXPECT_EQ(co_await ReadComplete(Plane, std::span<std::byte>(Received).subspan(1U)),
            Payload.size() - 1U);
        EXPECT_EQ(Received, Payload);
    }

    auto CheckWriteWhileReadWaits(Prism::Transport::IByteStream& Plane, Prism::Transport::TlsStream& Client,
        Prism::Transport::Detail::TlsDataPlane& DataPlane) -> Net::awaitable<void>
    {
        co_await Net::post(Plane.Executor(), Net::use_awaitable);
        const bool Injected =
            Prism::Transport::Detail::TlsDataPlaneTestAccess::InjectIdleAllocationFailure(DataPlane);
        EXPECT_TRUE(Injected);
        EXPECT_EQ(Prism::Transport::Detail::TlsDataPlaneTestAccess::AggregateCapacity(DataPlane), 0U);
        std::vector<std::byte> Payload(32U * 1024U, std::byte{17});
        co_await CheckPlaneWrite(Plane, Client, Payload);
        EXPECT_GE(Prism::Transport::Detail::TlsDataPlaneTestAccess::AggregateCapacity(DataPlane),
            Payload.size());
        Net::steady_timer Idle(Plane.Executor());
        Idle.expires_after(std::chrono::seconds(1));
        co_await Idle.async_wait(Net::use_awaitable);
        co_await CheckPlaneWrite(Plane, Client, Payload);
        Idle.expires_after(std::chrono::milliseconds(1250));
        co_await Idle.async_wait(Net::use_awaitable);
        EXPECT_GE(Prism::Transport::Detail::TlsDataPlaneTestAccess::AggregateCapacity(DataPlane),
            Payload.size());
        Idle.expires_after(std::chrono::seconds(3));
        co_await Idle.async_wait(Net::use_awaitable);
        EXPECT_EQ(Prism::Transport::Detail::TlsDataPlaneTestAccess::AggregateCapacity(DataPlane), 0U);
        const std::array<std::byte, 1> Next{std::byte{43}};
        EXPECT_EQ(co_await Net::async_write(Client, Net::buffer(Next), Net::use_awaitable), 1U);
    }

    auto CheckCancelAfterIdleWrite(Prism::Transport::Detail::TlsDataPlane& Plane,
        Prism::Transport::TlsStream& Client) -> Net::awaitable<void>
    {
        const auto Executor = Plane.Executor();
        Net::experimental::channel<void(boost::system::error_code, Prism::IoResult)> Done(Executor, 1);
        Net::cancellation_signal Cancellation;
        std::exception_ptr Error;
        std::array<std::byte, 1> Received{};
        Net::co_spawn(Executor, Plane.ReadSome(Received),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Error](std::exception_ptr Failure, Prism::IoResult Result)
                {
                    Error = Failure;
                    (void)Done.try_send(boost::system::error_code{}, Result);
                }));
        co_await Net::post(Executor, Net::use_awaitable);
        EXPECT_FALSE(Done.ready());
        const std::vector<std::byte> Payload(32U * 1024U, std::byte{61});
        co_await CheckPlaneWrite(Plane, Client, Payload);
        EXPECT_GE(Prism::Transport::Detail::TlsDataPlaneTestAccess::AggregateCapacity(Plane), Payload.size());
        Cancellation.emit(Net::cancellation_type::all);
        const auto Read = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Canceled);
    }

    struct ReceivedTls final
    {
        std::vector<std::byte> Bytes;
        boost::system::error_code Error;
    };

    auto ReadToEnd(Prism::Transport::TlsStream& Client) -> Net::awaitable<ReceivedTls>
    {
        ReceivedTls Result;
        std::array<std::byte, 16384> Buffer{};
        while (!Result.Error)
        {
            const auto Count = co_await Client.async_read_some(Net::buffer(Buffer),
                Net::redirect_error(Net::use_awaitable, Result.Error));
            Result.Bytes.insert(Result.Bytes.end(), Buffer.begin(), Buffer.begin() + Count);
        }
        co_return Result;
    }

    auto ReadRawToEnd(Net::ip::tcp::socket& Socket) -> Net::awaitable<ReceivedTls>
    {
        ReceivedTls Result;
        std::array<std::byte, 16384> Buffer{};
        while (!Result.Error)
        {
            const auto Count = co_await Socket.async_read_some(Net::buffer(Buffer),
                Net::redirect_error(Net::use_awaitable, Result.Error));
            Result.Bytes.insert(Result.Bytes.end(), Buffer.begin(), Buffer.begin() + Count);
        }
        co_return Result;
    }

    auto FlushAndClose(Prism::Transport::Detail::TlsDataPlane& Plane,
        Net::ip::tcp::socket& Socket) -> Net::awaitable<Prism::IoResult>
    {
        const auto Result = co_await Prism::Transport::Detail::TlsDataPlaneTestAccess::Flush(Plane);
        boost::system::error_code Error;
        Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        co_return Result;
    }

    auto CheckResumedFlush(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket ClientSocket(Executor);
        ClientSocket.open(Net::ip::tcp::v4());
        ClientSocket.set_option(Net::socket_base::receive_buffer_size(4096));
        ClientSocket.connect(Acceptor.local_endpoint());
        auto ServerLeaf = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
        ServerLeaf->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096));
        auto Server = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(ServerLeaf), ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(ClientLeaf), ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsActivationTestAccess::Activate(Server, ServerLeaf);
        auto* DataPlane = dynamic_cast<Prism::Transport::Detail::TlsDataPlane*>(Plane.get());
        if (!DataPlane) throw std::runtime_error("TLS takeover failed");
        ServerLeaf->NativeSocket().non_blocking(true);
        std::vector<std::byte> Payload(64U * 1024U);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        constexpr std::size_t Prefix = 4096;
        EXPECT_EQ(co_await Net::async_write(ServerLeaf->NativeSocket(), Net::buffer(Payload.data(), Prefix),
            Net::use_awaitable), Prefix);
        Prism::Transport::Detail::TlsDataPlaneTestAccess::SeedAggregate(*DataPlane, Payload, Prefix);
        const auto [Second, Received] = co_await (FlushAndClose(*DataPlane, ServerLeaf->NativeSocket()) &&
            ReadRawToEnd(ClientLeaf->NativeSocket()));
        EXPECT_FALSE(Second.Failure.Failed());
        EXPECT_EQ(Second.Bytes, Payload.size() - Prefix);
        EXPECT_EQ(Received.Error, Net::error::eof);
        EXPECT_EQ(Received.Bytes.size(), Payload.size());
        EXPECT_TRUE(Received.Bytes == Payload);
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Activity()->Drain()).has_value());
    }

    auto CheckCanceledWrite(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket ClientSocket(Executor);
        ClientSocket.connect(Acceptor.local_endpoint());
        auto ServerLeaf = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
        auto ClientLeaf = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
        ServerLeaf->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096));
        auto Server = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(ServerLeaf), ServerContext);
        auto Client = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(ClientLeaf), ClientContext);
        co_await (Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
            Client->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsActivationTestAccess::Activate(Server, ServerLeaf);
        if (!Plane) throw std::runtime_error("TLS takeover failed");
        std::vector<std::byte> Payload(8U * 1024U * 1024U);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        Net::cancellation_signal Signal;
        const auto Written = co_await (Net::co_spawn(Executor, Plane->WriteSome(Payload),
            Net::bind_cancellation_slot(Signal.slot(), Net::use_awaitable)) && CancelWrite(Executor, Signal));
        EXPECT_EQ(Written.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_GT(Written.Bytes, 0U);
        EXPECT_LT(Written.Bytes, Payload.size());
        const auto Retry = co_await Plane->WriteSome(std::span<const std::byte>(Payload).subspan(Written.Bytes));
        EXPECT_TRUE(Retry.Failure.Failed());
        EXPECT_EQ(Retry.Bytes, 0U);
        const auto [Shutdown, Received] = co_await (Plane->ShutdownWrite() && ReadToEnd(*Client));
        EXPECT_TRUE(Shutdown.has_value());
        EXPECT_EQ(Received.Error, Net::error::eof);
        EXPECT_EQ(Received.Bytes.size(), Written.Bytes);
        EXPECT_TRUE(Received.Bytes.size() <= Payload.size() &&
            std::equal(Received.Bytes.begin(), Received.Bytes.end(), Payload.begin()));
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Activity()->Drain()).has_value());
    }

    auto CheckMockCanceledFlush(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        Net::ssl::context ServerContext(Net::ssl::context::tls_server);
        Net::ssl::context ClientContext(Net::ssl::context::tls_client);
        const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
        ServerContext.use_certificate_chain_file((Root / "cert.pem").string());
        ServerContext.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
        ClientContext.set_verify_mode(Net::ssl::verify_none);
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
        auto Plane = co_await Prism::Transport::Detail::TlsActivationTestAccess::Activate(Server, ServerLeaf);
        auto* DataPlane = dynamic_cast<Prism::Transport::Detail::TlsDataPlane*>(Plane.get());
        if (!DataPlane) throw std::runtime_error("TLS takeover failed");
        std::vector<std::byte> Payload(16384);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::byte>(Index % 251U);
        const auto CipherBytes = Prism::Transport::Detail::TlsDataPlaneTestAccess::Encode(*DataPlane, Payload);
        Net::cancellation_signal Signal;
        ShortWriteSocket Mock{ServerLeaf->NativeSocket(), Signal, Net::steady_timer(Executor)};
        Mock.Timer.expires_at(Net::steady_timer::time_point::max());
        const auto First = co_await Net::co_spawn(Executor,
            Prism::Transport::Detail::TlsDataPlaneTestAccess::FlushWith(*DataPlane, Mock),
            Net::bind_cancellation_slot(Signal.slot(), Net::use_awaitable));
        EXPECT_TRUE(Mock.WaitStarted);
        EXPECT_EQ(Mock.Calls, 2U);
        EXPECT_EQ(First.Bytes, 4096U);
        EXPECT_LT(First.Bytes, CipherBytes);
        EXPECT_EQ(First.Failure.Code, Prism::Fault::Code::Canceled);
        Prism::Transport::Detail::TlsDataPlaneTestAccess::ReleaseIdle(*DataPlane);
        EXPECT_TRUE(Prism::Transport::Detail::TlsDataPlaneTestAccess::HasPendingOutput(*DataPlane));
        const auto [Shutdown, Received] = co_await (Plane->ShutdownWrite() && ReadToEnd(*Client));
        EXPECT_TRUE(Shutdown.has_value());
        EXPECT_EQ(Received.Error, Net::error::eof);
        EXPECT_TRUE(Received.Bytes == Payload);
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Server->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Client->Activity()->Drain()).has_value());
    }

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
        auto Plane = co_await Prism::Transport::Detail::TlsActivationTestAccess::Activate(Server, ServerLeaf);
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
        std::array<std::byte, 1> Next{};
        co_await CheckPlaneWrite(*Plane, *Client, Payload);
        EXPECT_GE(Prism::Transport::Detail::TlsDataPlaneTestAccess::AggregateCapacity(*DataPlane), Payload.size());
        Next[0] = std::byte{};
        const auto WaitingRead = co_await (Plane->ReadSome(Next) &&
            CheckWriteWhileReadWaits(*Plane, *Client, *DataPlane));
        EXPECT_FALSE(WaitingRead.Failure.Failed());
        EXPECT_EQ(WaitingRead.Bytes, 1U);
        EXPECT_EQ(Next[0], std::byte{43});
        const auto ReadResult = co_await (Plane->ReadSome(Next) && CheckIdleAndSend(Executor, *Client, *DataPlane));
        EXPECT_FALSE(ReadResult.Failure.Failed());
        EXPECT_EQ(ReadResult.Bytes, 1U);
        EXPECT_EQ(Next[0], std::byte{42});
        EXPECT_EQ(Prism::Transport::Detail::TlsDataPlaneTestAccess::InputTailCapacity(*DataPlane), 0U);
        for (std::size_t Index = 0; Index < 4U; ++Index)
        {
            const auto Again =
                co_await (Plane->ReadSome(Next) && CheckIdleAndSend(Executor, *Client, *DataPlane));
            EXPECT_FALSE(Again.Failure.Failed());
            EXPECT_EQ(Again.Bytes, 1U);
            EXPECT_EQ(Next[0], std::byte{42});
            EXPECT_EQ(Prism::Transport::Detail::TlsDataPlaneTestAccess::InputTailCapacity(*DataPlane), 0U);
        }
        co_await CheckPartialStagedInput(*DataPlane, *Client, ServerLeaf->NativeSocket());
        std::vector<std::byte> Bulk(128U * 1024U);
        for (std::size_t Index = 0; Index < Bulk.size(); ++Index)
            Bulk[Index] = static_cast<std::byte>(Index % 251U);
        std::vector<std::byte> BulkReceived(Bulk.size());
        const auto [Sent, ReadCount] =
            co_await (Net::async_write(*Client, Net::buffer(Bulk), Net::use_awaitable) &&
                ReadComplete(*Plane, BulkReceived));
        EXPECT_EQ(Sent, Bulk.size());
        EXPECT_EQ(ReadCount, Bulk.size());
        EXPECT_EQ(BulkReceived, Bulk);
        co_await CheckPlaneWrite(*Plane, *Client, Bulk);
        co_await CheckPlaneWrite(*Plane, *Client, Payload);
        EXPECT_GE(Prism::Transport::Detail::TlsDataPlaneTestAccess::AggregateCapacity(*DataPlane),
            Payload.size());
        co_await CheckCancelAfterIdleWrite(*DataPlane, *Client);
        auto IdleState = Prism::Transport::Detail::TlsDataPlaneTestAccess::HoldIdleState(*DataPlane);
        EXPECT_TRUE(IdleState);
        const std::weak_ptr<void> IdleObserver = IdleState;
        EXPECT_TRUE(co_await Prism::Transport::Detail::TlsDataPlaneTestAccess::WaitReturned(*DataPlane));
        std::thread Destroyer([Plane = std::move(Plane)]() mutable { Plane.reset(); });
        Destroyer.join();
        Net::steady_timer AfterDestruction(Executor);
        AfterDestruction.expires_after(std::chrono::seconds(3));
        co_await AfterDestruction.async_wait(Net::use_awaitable);
        IdleState.reset();
        EXPECT_TRUE(IdleObserver.expired());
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

TEST(TlsDataPlaneStagedRead, CanceledPartialWriteContinuesWithoutDuplicateCiphertext)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckCanceledWrite(Executor),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error) std::rethrow_exception(Error);
}

TEST(TlsDataPlaneStagedRead, ResumedFlushDoesNotResendDeliveredPrefix)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckResumedFlush(Executor),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error) std::rethrow_exception(Error);
}

TEST(TlsDataPlaneStagedRead, PartialFlushCancellationThenCloseNotify)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckMockCanceledFlush(Executor),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error) std::rethrow_exception(Error);
}
