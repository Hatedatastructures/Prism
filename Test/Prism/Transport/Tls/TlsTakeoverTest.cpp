/** @file TlsTakeoverTest.cpp @brief TLS 单向数据面激活与排他契约。 */
#include "TlsActivationTestSupport.hpp"
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/EstablishedActivation.hpp>
#include <Prism/Transport/MemoryStream.hpp>
#include <Prism/Transport/Preview.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/TcpStream.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#endif

#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

}

#include <Prism/Transport/Reliable.hpp>
#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <filesystem>
#include <exception>
#include "../Core/Resources.hpp"

namespace
{
    using Net::experimental::awaitable_operators::operator&&;
    using ResultChannel = Net::experimental::channel<Net::any_io_executor,
        void(boost::system::error_code, Prism::IoResult)>;

    class OpaqueTlsCarrier final : public Prism::Transmission
    {
    public:
        explicit OpaqueTlsCarrier(Prism::SharedTransmission Inner)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner)) {}
        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override { return Inner_.get(); }
        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        { return Inner_.get(); }
    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        { Inner_->ReadSome(Buffer, std::move(Handler)); }
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        { Inner_->WriteSome(Buffer, std::move(Handler)); }
        auto StartWriteShutdown(Completion Handler) -> void override
        { Inner_->WriteShutdown(std::move(Handler)); }
        [[nodiscard]] auto OnClose() -> ControlResult override { return Inner_->Close(); }
        [[nodiscard]] auto OnCancel() -> ControlResult override { return Inner_->Cancel(); }
    private:
        Prism::SharedTransmission Inner_;
    };

    struct TakeoverFixture final
    {
        explicit TakeoverFixture(Net::any_io_executor Executor, bool Opaque)
            : Executor_(std::move(Executor)), ServerContext_(Net::ssl::context::tls_server),
              ClientContext_(Net::ssl::context::tls_client)
        {
            const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
            ServerContext_.use_certificate_chain_file((Root / "cert.pem").string());
            ServerContext_.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
            ClientContext_.set_verify_mode(Net::ssl::verify_none);
            Net::ip::tcp::acceptor Acceptor(Executor_, {Net::ip::address_v4::loopback(), 0});
            Net::ip::tcp::socket ClientSocket(Executor_);
            ClientSocket.connect(Acceptor.local_endpoint());
            ServerLeaf_ = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
            ClientLeaf_ = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
            ServerInput_ = ServerLeaf_;
            if (Opaque) ServerInput_ = std::make_shared<OpaqueTlsCarrier>(ServerLeaf_);
            Server_ = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(ServerInput_), ServerContext_);
            Client_ = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(ClientLeaf_), ClientContext_);
        }

        auto Handshake() -> Net::awaitable<void>
        {
            co_await (Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                Client_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        }

        auto Close() -> Net::awaitable<void>
        {
            if (ServerInput_ != ServerLeaf_)
            {
                const auto WrapperClose = co_await Prism::Testing::CloseFixture(ServerInput_);
                Prism::Testing::ExpectFixtureCloseReceipt(WrapperClose);
            }
            const auto ServerClose = co_await Prism::Testing::CloseFixture(ServerLeaf_);
            const auto ClientClose = co_await Prism::Testing::CloseFixture(ClientLeaf_);
            Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
            Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
            EXPECT_TRUE((co_await Server_->Activity()->Drain()).has_value());
            EXPECT_TRUE((co_await Client_->Activity()->Drain()).has_value());
        }

        Net::any_io_executor Executor_;
        Net::ssl::context ServerContext_, ClientContext_;
        std::shared_ptr<Prism::Transport::Reliable> ServerLeaf_, ClientLeaf_;
        Prism::SharedTransmission ServerInput_;
        std::shared_ptr<Prism::Transport::TlsStream> Server_, Client_;
    };

    auto CheckBusyTakeover(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        ResultChannel Done(Fixture->Executor_, 1);
        std::array<std::byte, 1> Received{};
        Fixture->Server_->ReadSome(Received, [&Done](Prism::IoResult Result) {
            EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Result));
        });
        EXPECT_FALSE(Fixture->Server_->IsIdle());
        const std::array<std::byte, 1> Payload{std::byte{0x5a}};
        auto [Plane, Sent] = co_await (
            Prism::Transport::Detail::TlsActivationTestAccess::Activate(Fixture->Server_, Fixture->ServerLeaf_) &&
            Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable));
        EXPECT_TRUE(Plane) << "activation must wait for the in-flight read to retire";
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Sent, 1U);
        EXPECT_EQ(Result.Bytes, 1U);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        co_await Fixture->Close();
    }

    auto CheckActiveTakeover(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        const bool WasNonBlocking = Fixture->ServerLeaf_->NativeSocket().non_blocking();
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_, Pool);
        auto Activated = co_await Prism::Transport::Encrypted::Activate(Encrypted);
        EXPECT_TRUE(Activated);
        if (!Activated)
        {
            co_await Fixture->Close();
            co_return;
        }
        auto Plane = std::move(*Activated);
        EXPECT_TRUE(Fixture->ServerLeaf_->NativeSocket().non_blocking());
        ResultChannel Done(Fixture->Executor_, 1);
        const std::array<std::byte, 1> Payload{std::byte{0x5a}};
        Fixture->Server_->WriteSome(Payload, [&Done](Prism::IoResult Result) {
            EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Result));
        });
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Result.Bytes, 0U);
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Canceled);
        Plane.reset();
        EXPECT_EQ(Fixture->ServerLeaf_->NativeSocket().non_blocking(), WasNonBlocking);
        Fixture->Server_->WriteSome(Payload, [&Done](Prism::IoResult Value) {
            EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value));
        });
        const auto Rejected = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Rejected.Bytes, 0U);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::Canceled);
        co_await Fixture->Close();
    }

    auto CheckRelayTakeover(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        ResultChannel Done(Fixture->Executor_, 1);
        std::array<std::byte, 1> Received{};
        Net::co_spawn(Fixture->Executor_, Fixture->Server_->ReadRelay(Received),
            [&Done](std::exception_ptr Error, Prism::IoResult Result) {
                EXPECT_FALSE(Error);
                EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Result));
            });
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        const std::array<std::byte, 1> Payload{std::byte{0x73}};
        auto [Plane, Sent] = co_await (
            Prism::Transport::Detail::TlsActivationTestAccess::Activate(Fixture->Server_, Fixture->ServerLeaf_) &&
            Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable));
        EXPECT_TRUE(Plane) << "activation must wait for the in-flight relay read to retire";
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Sent, 1U);
        EXPECT_EQ(Result.Bytes, 1U);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        co_await Fixture->Close();
    }

    auto CheckUnrelatedLeaf(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Plane = co_await Prism::Transport::Detail::TlsActivationTestAccess::Activate(Fixture->Server_, Fixture->ClientLeaf_);
        EXPECT_FALSE(Plane) << "takeover must use the leaf actually owned by the TLS connector";
        co_await Fixture->Close();
    }

    auto CheckOpaqueCarrier(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_TRUE(Fixture->Server_->IsIdle());
        auto Plane = co_await Prism::Transport::Detail::TlsActivationTestAccess::Activate(
            Fixture->Server_, Fixture->ServerLeaf_);
        EXPECT_FALSE(Plane) << "takeover must not bypass an opaque TLS carrier";
        co_await Fixture->Close();
    }

    auto RunTakeoverScenario(int Scenario) -> void
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        auto Fixture = std::make_shared<TakeoverFixture>(Executor, Scenario == 4);
        std::exception_ptr Error;
        bool Done = false;
        auto Completion = [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; };
        if (Scenario == 4)
            Net::co_spawn(Executor, CheckOpaqueCarrier(Fixture), Completion);
        else if (Scenario == 3)
            Net::co_spawn(Executor, CheckUnrelatedLeaf(Fixture), Completion);
        else if (Scenario == 2)
            Net::co_spawn(Executor, CheckRelayTakeover(Fixture), Completion);
        else if (Scenario == 1)
            Net::co_spawn(Executor, CheckBusyTakeover(Fixture), Completion);
        else
            Net::co_spawn(Executor, CheckActiveTakeover(Fixture), Completion);
        Context.run();
        EXPECT_TRUE(Done);
        if (Error) std::rethrow_exception(Error);
    }
}

TEST(TlsDataPlaneTakeover, WaitsForInFlightFacadeRead)
{
    RunTakeoverScenario(1);
}

TEST(TlsDataPlaneTakeover, RejectsFacadeWriteWhilePlaneOwnsEngine)
{
    RunTakeoverScenario(0);
}

TEST(TlsDataPlaneTakeover, WaitsForInFlightRelayRead)
{
    RunTakeoverScenario(2);
}

TEST(TlsDataPlaneTakeover, RejectsUnrelatedLeaf)
{
    RunTakeoverScenario(3);
}

TEST(TlsDataPlaneTakeover, RejectsOpaqueCarrier)
{
    RunTakeoverScenario(4);
}

namespace
{
    auto CheckEstablishedPrefix(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_, Pool);
        const std::array Prefix{std::byte{0x41}, std::byte{0x42}};
        auto Root = Prism::Transport::PreviewTransport::Create(Encrypted, {Prefix, Pool, {}});
        if (!Root) throw std::runtime_error("preview creation failed");
        auto Selected = co_await Prism::Transport::EstablishedActivation::Select(*Root);
        if (!Selected) throw std::runtime_error("activation failed");
        auto Plane = std::move(*Selected);
        std::array<std::byte, 2> ReadPrefix{};
        const auto First = co_await Plane->ReadSome(ReadPrefix);
        EXPECT_EQ(First.Bytes, Prefix.size());
        EXPECT_EQ(ReadPrefix, Prefix);
        const std::array Payload{std::byte{0x59}};
        std::array<std::byte, 1> Received{};
        const auto [Sent, Read] = co_await (
            Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable) &&
            Plane->ReadSome(Received));
        EXPECT_EQ(Sent, Payload.size());
        EXPECT_EQ(Read.Bytes, Payload.size());
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        const auto ServerClose = co_await Prism::Testing::CloseFixture(*Root);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    auto CheckSealedActivation(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_, Pool);
        auto Ticket = Fixture->Server_->TakeHandshaken();
        EXPECT_TRUE(Ticket);
        if (!Ticket) co_return;
        EXPECT_FALSE(Fixture->Server_->TakeHandshaken());
        auto Activated = co_await Encrypted->ActivateDataPlane(std::move(*Ticket), Fixture->ServerLeaf_);
        EXPECT_TRUE(Activated);
        if (!Activated) co_return;
        EXPECT_FALSE(Encrypted->ReleaseStream());
        auto Plane = std::move(*Activated);
        const std::array<std::byte, 1> Payload{std::byte{0x62}};
        std::array<std::byte, 1> Received{};
        const auto [Sent, Read] = co_await (
            Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable) &&
            Plane->ReadSome(Received));
        EXPECT_EQ(Sent, 1U);
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        Plane.reset();
        EXPECT_FALSE(Fixture->Server_->TakeHandshaken());
        ResultChannel Done(Fixture->Executor_, 1);
        Encrypted->WriteSome(Payload, [&Done](Prism::IoResult Value) {
            EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value));
        });
        const auto Rejected = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::Canceled);
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    auto CheckCrossStrandWrite(Prism::Transport::IByteStream& Stream, Net::any_io_executor Target)
        -> Net::awaitable<bool>
    {
        auto TargetRan = std::make_shared<bool>(false);
        Net::post(Target, [TargetRan] { *TargetRan = true; });
        const auto Result = co_await Stream.WriteSome({});
        EXPECT_EQ(Result.Bytes, 0U);
        EXPECT_FALSE(Result.Failure.Failed());
        co_return *TargetRan;
    }

    auto CheckRelaySessionTakeover(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_, Pool);
        auto Session = co_await Prism::Transport::RelaySession::Open(Encrypted, Fixture->Executor_);
        if (!Session) throw std::runtime_error("relay session open failed");
        if (!(co_await Session->ActivateTls())) throw std::runtime_error("TLS activation failed");
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Fixture->Executor_);
        if (!Session->PrepareStream(Lifetime)) throw std::runtime_error("relay prepare failed");
        auto Result = Session->CommitStream();
        if (!Result) throw std::runtime_error("relay commit failed");
        auto Stream = std::move(*Result);

        auto Yielded = std::make_shared<bool>(false);
        Net::post(Fixture->Executor_, [Yielded] { *Yielded = true; });
        const auto EmptyWrite = co_await Stream->WriteSome({});
        EXPECT_EQ(EmptyWrite.Bytes, 0U);
        EXPECT_FALSE(EmptyWrite.Failure.Failed());
        EXPECT_FALSE(*Yielded) << "same-executor empty TLS write must not schedule another task";
        const auto Other = Net::make_strand(Fixture->Executor_);
        const auto TargetRan = co_await Net::co_spawn(Other,
            CheckCrossStrandWrite(*Stream, Fixture->Executor_), Net::use_awaitable);
        EXPECT_TRUE(TargetRan) << "cross-executor TLS write must enter the target strand";

        const std::array<std::byte, 1> Probe{std::byte{0x35}};
        ResultChannel Done(Fixture->Executor_, 1);
        Fixture->Server_->WriteSome(Probe, [&Done](Prism::IoResult Value) {
            EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value));
        });
        const auto Facade = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Facade.Bytes, 0U);
        EXPECT_EQ(Facade.Failure.Code, Prism::Fault::Code::Canceled)
            << "relay session must transfer TLS driving ownership to the data plane";
        if (Facade.Bytes != 0)
        {
            std::array<std::byte, 1> Discard{};
            co_await Fixture->Client_->async_read_some(Net::buffer(Discard), Net::use_awaitable);
        }
        const std::array<std::byte, 1> Payload{std::byte{0x62}};
        std::array<std::byte, 1> Received{};
        const auto [Sent, Read] = co_await (
            Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable) &&
            Stream->ReadSome(Received));
        EXPECT_EQ(Sent, 1U);
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_FALSE(Read.Failure.Failed());
        EXPECT_EQ(Received, Payload);
        const std::array<std::byte, 2> Reply{std::byte{0x17}, std::byte{0x29}};
        std::array<std::byte, 2> ReplyReceived{};
        const auto [Written, ReplyRead] = co_await (
            Stream->WriteSome(Reply) &&
            Fixture->Client_->async_read_some(Net::buffer(ReplyReceived), Net::use_awaitable));
        EXPECT_EQ(Written.Bytes, Reply.size());
        EXPECT_FALSE(Written.Failure.Failed());
        EXPECT_EQ(ReplyRead, Reply.size());
        EXPECT_EQ(ReplyReceived, Reply);
        Stream.reset();
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_TRUE((co_await Session->FinishTransferred()).has_value());
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    auto CheckUncommittedRelaySession(std::shared_ptr<TakeoverFixture> Fixture) -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(Fixture->Server_, Pool);
        auto Session = co_await Prism::Transport::RelaySession::Open(Encrypted, Fixture->Executor_);
        if (!Session) throw std::runtime_error("relay session open failed");
        if (!(co_await Session->ActivateTls())) throw std::runtime_error("TLS activation failed");
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Fixture->Executor_);
        if (!Session->PrepareStream(Lifetime)) throw std::runtime_error("relay prepare failed");
        EXPECT_TRUE((co_await Session->AbortUncommitted()).has_value());
        Session.reset();

        const std::array<std::byte, 1> Payload{std::byte{0x47}};
        ResultChannel Done(Fixture->Executor_, 1);
        Fixture->Server_->WriteSome(Payload, [&Done](Prism::IoResult Value) {
            EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Value));
        });
        const auto Rejected = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_EQ(Rejected.Bytes, 0U);
        EXPECT_EQ(Rejected.Failure.Code, Prism::Fault::Code::Canceled);
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    enum class PendingEnd { Cancel, HalfClose, Reset };
    using StartedChannel = Net::experimental::channel<Net::any_io_executor, void(boost::system::error_code)>;

    auto StartAttachedRead(Prism::Transport::IByteStream& Stream, std::span<std::byte> Buffer,
        StartedChannel& Started) -> Net::awaitable<Prism::IoResult>
    {
        (void)Started.try_send(boost::system::error_code{});
        co_return co_await Stream.ReadSome(Buffer);
    }

    auto CheckAttachedPendingRead(std::shared_ptr<TakeoverFixture> Fixture, PendingEnd End)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(
            Fixture->Server_, std::make_shared<Prism::Memory::BytePool>());
        auto Session = co_await Prism::Transport::RelaySession::Open(Encrypted, Fixture->Executor_);
        if (!Session || !(co_await Session->ActivateTls())) throw std::runtime_error("TLS relay open failed");
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Fixture->Executor_);
        if (!Session->PrepareStream(Lifetime)) throw std::runtime_error("TLS relay prepare failed");
        auto Commit = Session->CommitStream();
        if (!Commit) throw std::runtime_error("TLS relay commit failed");
        auto Stream = std::move(*Commit);
        std::array<std::byte, 32> Buffer{};
        StartedChannel Started(Fixture->Executor_, 1);
        ResultChannel Done(Fixture->Executor_, 1);
        Net::cancellation_signal Cancellation;
        std::exception_ptr Error;
        Net::co_spawn(Fixture->Executor_, StartAttachedRead(*Stream, Buffer, Started),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Error](std::exception_ptr Failure, Prism::IoResult Result)
                { Error = Failure; (void)Done.try_send(boost::system::error_code{}, Result); }));
        co_await Started.async_receive(Net::use_awaitable);
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_FALSE(Done.ready());
        if (End == PendingEnd::Cancel)
            Cancellation.emit(Net::cancellation_type::terminal);
        else if (End == PendingEnd::HalfClose)
            co_await Fixture->Client_->AsyncWriteShutdown(Net::use_awaitable);
        else
        {
            boost::system::error_code SocketError;
            Fixture->ClientLeaf_->NativeSocket().set_option(Net::socket_base::linger(true, 0), SocketError);
            EXPECT_FALSE(SocketError);
            Fixture->ClientLeaf_->NativeSocket().close(SocketError);
            EXPECT_FALSE(SocketError);
        }
        const auto Read = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Read.Bytes, 0U);
        if (End == PendingEnd::Cancel) EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Canceled);
        if (End == PendingEnd::HalfClose) EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::Eof);
        if (End == PendingEnd::Reset) EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::ConnectionReset);
        Stream.reset();
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_TRUE((co_await Session->FinishTransferred()).has_value());
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }

    auto StartAttachedWrite(Prism::Transport::IByteStream& Stream, std::span<const std::byte> Buffer,
        StartedChannel& Started) -> Net::awaitable<Prism::IoResult>
    {
        (void)Started.try_send(boost::system::error_code{});
        co_return co_await Stream.WriteSome(Buffer);
    }

    auto CheckAttachedPendingWrite(std::shared_ptr<TakeoverFixture> Fixture, PendingEnd End)
        -> Net::awaitable<void>
    {
        co_await Fixture->Handshake();
        boost::system::error_code SocketError;
        Fixture->ServerLeaf_->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096), SocketError);
        EXPECT_FALSE(SocketError);
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(
            Fixture->Server_, std::make_shared<Prism::Memory::BytePool>());
        auto Session = co_await Prism::Transport::RelaySession::Open(Encrypted, Fixture->Executor_);
        if (!Session || !(co_await Session->ActivateTls())) throw std::runtime_error("TLS relay open failed");
        auto Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Fixture->Executor_);
        if (!Session->PrepareStream(Lifetime)) throw std::runtime_error("TLS relay prepare failed");
        auto Commit = Session->CommitStream();
        if (!Commit) throw std::runtime_error("TLS relay commit failed");
        auto Stream = std::move(*Commit);
        std::vector<std::byte> Buffer(4U * 1024U * 1024U, std::byte{0x73});
        StartedChannel Started(Fixture->Executor_, 1);
        ResultChannel Done(Fixture->Executor_, 1);
        Net::cancellation_signal Cancellation;
        std::exception_ptr Error;
        Net::co_spawn(Fixture->Executor_, StartAttachedWrite(*Stream, Buffer, Started),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Done, &Error](std::exception_ptr Failure, Prism::IoResult Result)
                { Error = Failure; (void)Done.try_send(boost::system::error_code{}, Result); }));
        co_await Started.async_receive(Net::use_awaitable);
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_FALSE(Done.ready());
        if (End == PendingEnd::Cancel)
            Cancellation.emit(Net::cancellation_type::terminal);
        else if (End == PendingEnd::Reset)
        {
            Fixture->ClientLeaf_->NativeSocket().set_option(Net::socket_base::linger(true, 0), SocketError);
            EXPECT_FALSE(SocketError);
            Fixture->ClientLeaf_->NativeSocket().close(SocketError);
            EXPECT_FALSE(SocketError);
        }
        else
        {
            co_await Fixture->Client_->AsyncWriteShutdown(Net::use_awaitable);
            std::vector<std::byte> Received(Buffer.size());
            const auto [Written, Count] = co_await (Done.async_receive(Net::use_awaitable) &&
                Net::async_read(*Fixture->Client_, Net::buffer(Received), Net::use_awaitable));
            EXPECT_FALSE(Error);
            EXPECT_FALSE(Written.Failure.Failed());
            EXPECT_EQ(Written.Bytes, Buffer.size());
            EXPECT_EQ(Count, Buffer.size());
            EXPECT_EQ(Received, Buffer);
        }
        if (End != PendingEnd::HalfClose)
        {
            const auto Written = co_await Done.async_receive(Net::use_awaitable);
            EXPECT_FALSE(Error);
            EXPECT_LT(Written.Bytes, Buffer.size());
            if (End == PendingEnd::Cancel) EXPECT_EQ(Written.Failure.Code, Prism::Fault::Code::Canceled);
            if (End == PendingEnd::Reset) EXPECT_EQ(Written.Failure.Code, Prism::Fault::Code::ConnectionReset);
        }
        Stream.reset();
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        EXPECT_TRUE((co_await Session->FinishTransferred()).has_value());
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Encrypted);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }
}

TEST(TlsDataPlaneTakeover, EstablishedActivationPreservesPrefixBeforeTlsPayload)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckEstablishedPrefix(Fixture),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error) std::rethrow_exception(Error);
}

TEST(TlsDataPlaneTakeover, SealedActivationConsumesHandshakeAndNeverReopensFacade)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckSealedActivation(Fixture),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error) std::rethrow_exception(Error);
}

TEST(TlsDataPlaneTakeover, RelaySessionUsesExclusiveTlsDataPlane)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckRelaySessionTakeover(Fixture),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error) std::rethrow_exception(Error);
}

TEST(TlsDataPlaneTakeover, UncommittedRelaySessionKeepsTlsFacadeSealed)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckUncommittedRelaySession(Fixture),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error) std::rethrow_exception(Error);
}

namespace
{
    auto ExpectAttachedPendingRead(PendingEnd End) -> void
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, CheckAttachedPendingRead(Fixture, End),
            [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error) std::rethrow_exception(Error);
    }

    auto ExpectAttachedPendingWrite(PendingEnd End) -> void
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        auto Fixture = std::make_shared<TakeoverFixture>(Executor, false);
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, CheckAttachedPendingWrite(Fixture, End),
            [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error) std::rethrow_exception(Error);
    }
}

TEST(TlsDataPlaneTakeover, AttachedPendingReadCanceledAndRetired)
{
    ExpectAttachedPendingRead(PendingEnd::Cancel);
}

TEST(TlsDataPlaneTakeover, AttachedPendingReadObservesPeerHalfClose)
{
    ExpectAttachedPendingRead(PendingEnd::HalfClose);
}

TEST(TlsDataPlaneTakeover, AttachedPendingReadObservesPeerReset)
{
    ExpectAttachedPendingRead(PendingEnd::Reset);
}

TEST(TlsDataPlaneTakeover, AttachedPendingWriteCanceledAndRetired)
{
    ExpectAttachedPendingWrite(PendingEnd::Cancel);
}

TEST(TlsDataPlaneTakeover, AttachedPendingWriteSurvivesPeerHalfClose)
{
    ExpectAttachedPendingWrite(PendingEnd::HalfClose);
}

TEST(TlsDataPlaneTakeover, AttachedPendingWriteObservesPeerReset)
{
    ExpectAttachedPendingWrite(PendingEnd::Reset);
}
