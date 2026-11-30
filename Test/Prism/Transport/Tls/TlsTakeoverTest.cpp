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

#include <Prism/Transport/Detail/DirectTlsByteStream.hpp>
#include <Prism/Transport/Detail/TlsDataPlane.hpp>
#include <Prism/Transport/Preview.hpp>

namespace
{
    struct PreviewLeaseFixture final
    {
        PreviewLeaseFixture(Net::any_io_executor Executor, bool Terminal) : Executor_(std::move(Executor))
        {
            Net::ip::tcp::acceptor Acceptor(Executor_, {Net::ip::address_v4::loopback(), 0});
            Net::ip::tcp::socket PeerSocket(Executor_);
            PeerSocket.connect(Acceptor.local_endpoint());
            Leaf_ = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
            Peer_ = std::make_shared<Prism::Transport::Reliable>(std::move(PeerSocket));
            auto Pool = std::make_shared<Prism::Memory::BytePool>();
            const std::array<std::byte, 1> Prefix{std::byte{0x39}};
            const auto Failure = Terminal ? Prism::Fault::Failure{Prism::Fault::Code::Eof} :
                Prism::Fault::Failure{};
            auto Created = Prism::Transport::PreviewTransport::Create(Leaf_, {Prefix, Pool, Failure});
            if (!Created) throw std::runtime_error("could not create preview carrier");
            Preview_ = std::move(*Created);
        }
        Net::any_io_executor Executor_;
        std::shared_ptr<Prism::Transport::Reliable> Leaf_, Peer_;
        Prism::SharedTransmission Preview_;
    };

    auto CheckPreviewUpgrade(std::shared_ptr<PreviewLeaseFixture> Fixture, bool Terminal)
        -> Net::awaitable<void>
    {
        auto Lease = Fixture->Preview_->AcquireRelayStream();
        auto* View = dynamic_cast<Prism::Transport::Detail::DirectTlsByteStream*>(Lease.get());
        EXPECT_TRUE(View);
        if (!View) co_return;
        EXPECT_TRUE(View->PrepareWriteOnlyLease());
        EXPECT_FALSE(View->TryUpgradeToDuplex());
        std::array<std::byte, 1> Received{};
        const auto Read = co_await Fixture->Preview_->ReadSome(Received);
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_EQ(Received[0], std::byte{0x39});
        EXPECT_EQ(Read.Failure.Code, Terminal ? Prism::Fault::Code::Eof : Prism::Fault::Code::Success);
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        const bool Upgraded = View->TryUpgradeToDuplex();
        EXPECT_EQ(Upgraded, !Terminal);
        if (Upgraded)
        {
            EXPECT_TRUE(View->IsDuplexValid());
            EXPECT_TRUE(Fixture->Leaf_->NativeSocket().non_blocking());
            EXPECT_TRUE(Fixture->Preview_->Close().has_value());
            EXPECT_TRUE((co_await Fixture->Preview_->AwaitCloseDispatch()).has_value());
            EXPECT_FALSE(View->IsDuplexValid());
        }
        Lease.reset();
        const auto PreviewClose = co_await Prism::Testing::CloseFixture(Fixture->Preview_);
        Prism::Testing::ExpectFixtureCloseReceipt(PreviewClose);
        const auto PeerClose = co_await Prism::Testing::CloseFixture(Fixture->Peer_);
        Prism::Testing::ExpectFixtureCloseReceipt(PeerClose);
    }

    auto RunPreviewUpgrade(bool Terminal) -> void
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        auto Fixture = std::make_shared<PreviewLeaseFixture>(Executor, Terminal);
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, CheckPreviewUpgrade(Fixture, Terminal),
            [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error) std::rethrow_exception(Error);
    }
}

TEST(TlsDuplexLease, PreviewRequiresConsumedPrefixAndRevokesOnClose)
{
    RunPreviewUpgrade(false);
}

TEST(TlsDuplexLease, PreviewStickyTerminalNeverUpgrades)
{
    RunPreviewUpgrade(true);
}

namespace
{
    auto ReadPlaneFully(Prism::Transport::IByteStream& Plane, std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        std::size_t Total = 0;
        while (Total < Buffer.size())
        {
            const auto Part = co_await Plane.ReadSome(Buffer.subspan(Total));
            Total += Part.Bytes;
            if (Part.Failure.Failed()) co_return Prism::IoResult{Total, Part.Failure};
            if (Part.Bytes == 0) co_return Prism::IoResult{Total, {Prism::Fault::Code::IoError}};
        }
        co_return Prism::IoResult{Total, {}};
    }

    struct PreviewTlsFixture final
    {
        explicit PreviewTlsFixture(Net::any_io_executor Executor)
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
            Leaf_ = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
            ClientLeaf_ = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
            Client_ = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(ClientLeaf_), ClientContext_);
        }
        Net::any_io_executor Executor_;
        Net::ssl::context ServerContext_, ClientContext_;
        std::shared_ptr<Prism::Transport::Reliable> Leaf_, ClientLeaf_;
        Prism::SharedTransmission Preview_;
        std::shared_ptr<Prism::Transport::TlsStream> Server_, Client_;
    };

    auto CheckPreviewTlsTransfer(std::shared_ptr<PreviewTlsFixture> Fixture) -> Net::awaitable<void>
    {
        Net::experimental::channel<Net::any_io_executor, void(boost::system::error_code, bool)> HandshakeDone(
            Fixture->Executor_, 1);
        Net::co_spawn(Fixture->Executor_,
            Fixture->Client_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable),
            [&HandshakeDone](std::exception_ptr Error) {
                EXPECT_TRUE(HandshakeDone.try_send(boost::system::error_code{}, !Error));
            });
        std::array<std::byte, 4096> Prefix{};
        const auto Read = co_await Fixture->Leaf_->ReadSome(Prefix);
        if (Read.Failure.Failed() || Read.Bytes == 0) throw std::runtime_error("client hello preread failed");
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Created = Prism::Transport::PreviewTransport::Create(
            Fixture->Leaf_, {std::span<const std::byte>(Prefix).first(Read.Bytes), Pool, {}});
        if (!Created) throw std::runtime_error("could not create handshake preview");
        Fixture->Preview_ = std::move(*Created);
        Fixture->Server_ = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(Fixture->Preview_), Fixture->ServerContext_);
        co_await Fixture->Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable);
        EXPECT_TRUE(co_await HandshakeDone.async_receive(Net::use_awaitable));
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsActivationTestAccess::Activate(Fixture->Server_, Fixture->Leaf_);
        EXPECT_TRUE(Plane) << "consumed preview should retain the TLS fast path";
        if (Plane)
        {
            const std::array<std::byte, 4> Payload{std::byte{0x11}, std::byte{0x22},
                std::byte{0x33}, std::byte{0x44}};
            std::array<std::byte, 4> Received{};
            const auto [Sent, ReceivedByPlane] = co_await (
                Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable) &&
                Plane->ReadSome(Received));
            EXPECT_EQ(Sent, Payload.size());
            EXPECT_EQ(ReceivedByPlane.Bytes, Payload.size());
            EXPECT_FALSE(ReceivedByPlane.Failure.Failed());
            EXPECT_EQ(Received, Payload);
            Received.fill(std::byte{});
            const auto [SentByPlane, ReceivedByClient] = co_await (
                Plane->WriteSome(Payload) &&
                Fixture->Client_->async_read_some(Net::buffer(Received), Net::use_awaitable));
            EXPECT_EQ(SentByPlane.Bytes, Payload.size());
            EXPECT_FALSE(SentByPlane.Failure.Failed());
            EXPECT_EQ(ReceivedByClient, Payload.size());
            EXPECT_EQ(Received, Payload);
            std::vector<std::byte> Bulk(256U * 1024U);
            for (std::size_t Index = 0; Index < Bulk.size(); ++Index)
                Bulk[Index] = std::byte{static_cast<unsigned char>(Index % 251U)};
            std::vector<std::byte> BulkReceived(Bulk.size());
            const auto [BulkSent, BulkRead] = co_await (
                Net::async_write(*Fixture->Client_, Net::buffer(Bulk), Net::use_awaitable) &&
                ReadPlaneFully(*Plane, BulkReceived));
            EXPECT_EQ(BulkSent, Bulk.size());
            EXPECT_EQ(BulkRead.Bytes, Bulk.size());
            EXPECT_FALSE(BulkRead.Failure.Failed());
            EXPECT_EQ(BulkReceived, Bulk);
            std::fill(BulkReceived.begin(), BulkReceived.end(), std::byte{});
            const auto [BulkWritten, ClientRead] = co_await (
                Plane->WriteSome(Bulk) &&
                Net::async_read(*Fixture->Client_, Net::buffer(BulkReceived), Net::use_awaitable));
            EXPECT_EQ(BulkWritten.Bytes, Bulk.size());
            EXPECT_FALSE(BulkWritten.Failure.Failed());
            EXPECT_EQ(ClientRead, Bulk.size());
            EXPECT_EQ(BulkReceived, Bulk);
            EXPECT_TRUE(Fixture->Preview_->Close().has_value());
            EXPECT_TRUE((co_await Fixture->Preview_->AwaitCloseDispatch()).has_value());
            const auto ClosedRead = co_await Plane->ReadSome(Received);
            EXPECT_EQ(ClosedRead.Bytes, 0U);
            EXPECT_EQ(ClosedRead.Failure.Code, Prism::Fault::Code::Canceled);
            const auto ClosedWrite = co_await Plane->WriteSome(Payload);
            EXPECT_EQ(ClosedWrite.Bytes, 0U);
            EXPECT_EQ(ClosedWrite.Failure.Code, Prism::Fault::Code::Canceled);
            Plane.reset();
        }
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Fixture->Preview_);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Server_->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }
}

TEST(TlsDuplexLease, RealTlsPreviewHandshakeAndBidirectionalTransfer)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<PreviewTlsFixture>(Executor);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckPreviewTlsTransfer(Fixture),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error) std::rethrow_exception(Error);
}

TEST(TlsDuplexLease, IdleDataPlaneDoesNotEmbedLargeWriteStorage)
{
    EXPECT_LT(sizeof(Prism::Transport::Detail::TlsDataPlane), 16U * 1024U);
}

#ifdef _WIN32
namespace
{
    using PageQuery = BOOL(WINAPI*)(HANDLE, PVOID, DWORD);
    using StartedChannel = Net::experimental::channel<Net::any_io_executor, void(boost::system::error_code, bool)>;

    [[nodiscard]] auto ResidentPages(void* Memory, std::size_t Size) -> std::size_t
    {
        SYSTEM_INFO Info{};
        ::GetSystemInfo(&Info);
        const auto Count = (Size + Info.dwPageSize - 1U) / Info.dwPageSize;
        std::vector<PSAPI_WORKING_SET_EX_INFORMATION> Pages(Count);
        for (std::size_t Index = 0; Index < Count; ++Index)
            Pages[Index].VirtualAddress = static_cast<std::byte*>(Memory) + Index * Info.dwPageSize;
        const auto Query = reinterpret_cast<PageQuery>(
            ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "K32QueryWorkingSetEx"));
        if (!Query || !Query(::GetCurrentProcess(), Pages.data(),
                static_cast<DWORD>(Pages.size() * sizeof(Pages[0]))))
            throw std::runtime_error("working set query failed");
        return static_cast<std::size_t>(std::count_if(Pages.begin(), Pages.end(),
            [](const auto& Page) { return Page.VirtualAttributes.Valid != 0; }));
    }

    [[nodiscard]] auto PendingDirectRead(Prism::Transport::TcpStream& Stream,
        std::span<std::byte> Buffer, StartedChannel& Started) -> Net::awaitable<Prism::IoResult>
    {
        if (!Started.try_send(boost::system::error_code{}, true))
            throw std::runtime_error("read start signal failed");
        co_return co_await Stream.ReadSomeDirect(Buffer);
    }

    auto CheckPendingReadResidency(Prism::Transport::TcpStream& Stream, Net::ip::tcp::socket& Peer,
        std::span<std::byte> Buffer) -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        StartedChannel Started(Executor, 1);
        ResultChannel Done(Executor, 1);
        std::exception_ptr ReadError;
        Net::co_spawn(Executor, PendingDirectRead(Stream, Buffer, Started),
            [&Done, &ReadError](std::exception_ptr Error, Prism::IoResult Result) {
                ReadError = Error;
                EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Result));
            });
        EXPECT_TRUE(co_await Started.async_receive(Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        EXPECT_EQ(ResidentPages(Buffer.data(), Buffer.size()), 0U)
            << "an idle direct TCP read must not pin the user buffer";
        const std::array<std::byte, 1> Payload{std::byte{0x5a}};
        EXPECT_EQ(co_await Net::async_write(Peer, Net::buffer(Payload), Net::use_awaitable), 1U);
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(ReadError);
        EXPECT_EQ(Result.Bytes, 1U);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Buffer[0], Payload[0]);
    }
}

TEST(TlsDataPlaneTakeover, PendingDirectTcpReadDoesNotPinBuffer)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
    Net::ip::tcp::socket Peer(Executor);
    Peer.connect(Acceptor.local_endpoint());
    Prism::Transport::TcpStream Stream({.Socket = Acceptor.accept()});
    constexpr std::size_t Size = 64U * 1024U;
    void* Memory = ::VirtualAlloc(nullptr, Size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ASSERT_NE(Memory, nullptr);
    EXPECT_EQ(ResidentPages(Memory, Size), 0U);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor,
        CheckPendingReadResidency(Stream, Peer, {static_cast<std::byte*>(Memory), Size}),
        [&Error, &Done](std::exception_ptr Value) { Error = Value; Done = true; });
    Context.run();
    EXPECT_TRUE(Done);
    EXPECT_TRUE(::VirtualFree(Memory, 0, MEM_RELEASE));
    if (Error) std::rethrow_exception(Error);
}
#endif
