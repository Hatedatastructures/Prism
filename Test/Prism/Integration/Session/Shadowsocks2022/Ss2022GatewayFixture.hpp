#pragma once

#include <gtest/gtest.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <TestSupport/Prism/ProviderBindings.hpp>
#include <TestSupport/Prism/Account/Admission.hpp>
#include <TestSupport/Fixtures/RuntimeTestHelpers.hpp>
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Contract/Services/Datagram/Association.hpp>
#include <Prism/Net/Datagram/Association.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/steady_timer.hpp>

namespace Prism::Testing::Shadowsocks2022Gateway
{
    namespace Net = boost::asio;
    namespace Ss = Prism::Shadowsocks2022;
    using Udp = Net::ip::udp;

    inline auto ReportCoroutineFailure(std::exception_ptr Error) -> void
    {
        if (!Error)
            return;
        try
        {
            std::rethrow_exception(Error);
        }
        catch (const std::exception& Exception)
        {
            ADD_FAILURE() << Exception.what();
        }
        catch (...)
        {
            ADD_FAILURE() << "unknown exception";
        }
    }

    struct FixtureOptions final
    {
        std::shared_ptr<Prism::Contract::DatagramAssociationFactory> Associations{};
        std::chrono::milliseconds PeerIdleTimeout{60000};
        std::shared_ptr<Prism::Foundation::TrafficSink> Traffic{};
        std::uint32_t MaxConnections{1U};
    };

    struct Fixture final
    {
        std::shared_ptr<Prism::Executor::ClosingStorage> Storage =
            std::make_shared<Prism::Executor::ClosingStorage>();
        std::shared_ptr<Prism::Executor::ContextOwner> Context =
            Prism::Executor::ContextOwner::Create(Storage);
        Net::io_context& Io = Context->Io;
        Udp::socket Echo{Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0)};
        Udp::socket Client{Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0)};
        std::shared_ptr<Udp::socket> Listener =
            std::make_shared<Udp::socket>(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        Prism::Foundation::GenerationPin Pin = Prism::Testing::ProviderPin();
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState =
            std::make_shared<Prism::Foundation::GenerationUseState>();
        std::shared_ptr<Prism::Account::AccountStore> Accounts =
            std::make_shared<Prism::Account::AccountStore>();
        Prism::Account::CredentialIndexView Credentials;
        std::array<std::uint8_t, 16> Key{}, OtherKey{};
        std::shared_ptr<Ss::Binding> Binding;
        std::shared_ptr<Prism::Contract::RawDatagramIngress> Gateway;

        auto Consume(Prism::Contract::DatagramPacket Packet) -> void
        {
            std::array<Prism::Contract::DatagramPacket, 1> Packets{std::move(Packet)};
            (void)Gateway->Consume(Packets);
        }

        explicit Fixture(FixtureOptions Options = {})
        {
            Key.fill(0x32);
            OtherKey.fill(0x77);
            for (const auto& [Id, Bytes] : std::array{std::pair{1, Key}, std::pair{2, OtherKey}})
            {
                std::vector<Prism::Account::CredentialMaterial> Materials;
                Materials.push_back({Prism::Account::CredentialScope{1U}, {},
                    Prism::Account::Credential::Psk(
                        std::string_view(reinterpret_cast<const char*>(Bytes.data()), Bytes.size()))});
                auto Owned = std::make_shared<const Prism::Account::AccountMaterials>(
                    Prism::Account::AccountMaterials::CreateRequest{
                        Prism::AccountId{static_cast<std::uint64_t>(Id)}, "ss2022-gateway-account",
                        std::move(Materials)});
                auto Prepared = Accounts->PrepareUpsert(Prism::Account::AccountDefinition{
                    std::move(Owned), {.Quota = {.MaxConnections = Options.MaxConnections}}});
                EXPECT_TRUE(Prepared);
                if (!Prepared)
                    continue;
                EXPECT_TRUE(Accounts->Commit(*Prepared));
            }
            const auto Authority =
                Prism::Testing::AttachAccountAdmissionAuthority(Accounts->RuntimeRegistry());
            if (!Authority)
                throw std::runtime_error("account authority attachment failed");
            auto View = Accounts->CompileScope(Prism::Account::CredentialScope{1U});
            EXPECT_TRUE(View);
            if (View)
                Credentials = std::move(*View);
            auto Resolver = std::make_shared<Prism::Network::Dns::Resolver>(Io.get_executor());
            auto Prepared =
                Ss::Prepare({"raw", Pin, {.RawUdp = true, .PeerIdleTimeout = Options.PeerIdleTimeout}},
                    {Io.get_executor(),
                        {Pin, Credentials,
                            std::make_shared<Prism::DirectoryAuthenticator>(Credentials)},
                        Options.Associations
                            ? std::move(Options.Associations)
                            : std::make_shared<Prism::Network::DatagramAssociationFactory>(
                                  std::move(Resolver)),
                        std::make_shared<Prism::Boundary::DatagramSender>(Listener),
                        std::move(Options.Traffic)});
            if (!Prepared)
                throw std::runtime_error("gateway prepare failed");
            Binding = *Ss::Bind(std::move(*Prepared), {});
            Gateway = Binding->RawIngress();
        }

        /** @brief Peer 只决定回程地址；association 身份由凭据与 SS2022 客户端会话组成。 */
        struct PeerIdentity final
        {
            Udp::endpoint Peer;
            std::array<std::uint8_t, Ss::SessionIdLen> ClientSession{};
        };

        auto Packet(const std::array<std::uint8_t, 16>& Bytes, std::uint64_t Id = 0)
            -> Prism::Contract::DatagramPacket
        {
            const PeerIdentity Identity{.Peer = Client.local_endpoint()};
            return PacketWithIdentity(Bytes, Identity, Id);
        }

        auto PacketWithIdentity(const std::array<std::uint8_t, 16>& Bytes,
            const PeerIdentity& Identity, const std::uint64_t PacketId = 0)
            -> Prism::Contract::DatagramPacket
        {
            const Ss::Address Target{
                Ss::AddressType::Ipv4, "127.0.0.1", Echo.local_endpoint().port()};
            const std::string Payload = "account-linked-raw-udp";
            auto Wire = Ss::BuildUdpPacket(Ss::UdpBuildInput{Bytes, PacketId, &Target,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Payload.data()), Payload.size()),
                std::span<const std::uint8_t>(Identity.ClientSession)});
            Prism::Contract::DatagramPacket Result{
                {reinterpret_cast<const std::byte*>(Wire.data()),
                    reinterpret_cast<const std::byte*>(Wire.data() + Wire.size())},
                Identity.Peer, PacketId};
            auto Lease = UseState->Acquire();
            EXPECT_TRUE(Lease);
            if (Lease)
                Result.GenerationUse = std::move(*Lease);
            return Result;
        }

        /** @brief 为重放场景复制相同 wire 身份并取得独立 move-only 代次租约。 */
        auto CloneWithNewUseLease(const Prism::Contract::DatagramPacket& Original)
            -> Prism::Contract::DatagramPacket
        {
            Prism::Contract::DatagramPacket Copy{
                Original.Payload, Original.Peer, Original.Sequence};
            auto Lease = UseState->Acquire();
            EXPECT_TRUE(Lease);
            if (Lease)
                Copy.GenerationUse = std::move(*Lease);
            return Copy;
        }

        auto EchoOnce() -> Net::awaitable<void>
        {
            std::array<std::byte, 2048> Bytes{};
            Udp::endpoint Peer;
            const auto Size =
                co_await Echo.async_receive_from(Net::buffer(Bytes), Peer, Net::use_awaitable);
            EXPECT_EQ(
                std::string(reinterpret_cast<const char*>(Bytes.data()), Size),
                "account-linked-raw-udp");
            co_await Echo.async_send_to(
                Net::buffer(Bytes.data(), Size), Peer, Net::use_awaitable);
        }

        auto Receive(const std::array<std::uint8_t, 16>& Bytes) -> Net::awaitable<void>
        {
            std::array<std::uint8_t, 4096> Wire{};
            Udp::endpoint Peer;
            const auto Size =
                co_await Client.async_receive_from(Net::buffer(Wire), Peer, Net::use_awaitable);
            Ss::Address Target;
            std::vector<std::uint8_t> Payload;
            std::uint8_t Type = 0;
            EXPECT_EQ(Ss::ParseUdpPacket(
                          Ss::UdpParseInput{Bytes, std::span(Wire).first(Size), &Target, &Payload,
                              nullptr, nullptr, nullptr, &Type}),
                Prism::Error::None);
            EXPECT_EQ(Type, Ss::HeaderTypeServer);
            EXPECT_EQ(
                std::string(Payload.begin(), Payload.end()), "account-linked-raw-udp");
        }

        auto Run(Net::awaitable<void> Operation) -> void
        {
            Net::co_spawn(Io, std::move(Operation), ReportCoroutineFailure);
            Io.run();
        }
    };

    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    inline auto Notify(const std::shared_ptr<Signal>& Event,
        const boost::system::error_code Error = {}) noexcept -> void
    {
        if (!Event)
        {
            return;
        }
        try
        {
            (void)Event->try_send(Error);
        }
        catch (...)
        {
        }
    }

    struct ObservedFactoryState final
    {
        std::shared_ptr<Prism::Executor::ContextOwner> Context;
        std::atomic<std::size_t> Opens{0U};
        std::atomic<std::size_t> Resolves{0U};
        std::atomic<std::size_t> Sends{0U};
        std::atomic<std::size_t> Receives{0U};
        std::atomic<std::size_t> Closes{0U};
        std::atomic<std::size_t> Drains{0U};
        std::atomic<bool> SendAborted{false};
        bool Scripted{false};
        bool HoldSend{false};
        bool FailFirstSend{false};
        Udp::endpoint ResolveTo{Udp::v4(), 9U};
        Prism::Contract::DatagramSendResult SendResult{};
        std::deque<Prism::Contract::DatagramPacketResult> Replies;
        std::shared_ptr<Signal> Opened;
        std::shared_ptr<Signal> SendStarted;
        std::shared_ptr<Signal> SendFailed;
        std::shared_ptr<Signal> Closed;
        std::shared_ptr<Signal> Drained;

        auto Observe(std::shared_ptr<Prism::Executor::ContextOwner> Owner) -> void
        {
            Context = std::move(Owner);
            const auto Executor = Context->Io.get_executor();
            Opened = std::make_shared<Signal>(Executor, 16U);
            SendStarted = std::make_shared<Signal>(Executor, 16U);
            SendFailed = std::make_shared<Signal>(Executor, 1U);
            Closed = std::make_shared<Signal>(Executor, 16U);
            Drained = std::make_shared<Signal>(Executor, 16U);
        }
    };

    class ObservedAssociation final : public Prism::Contract::DatagramAssociation
    {
    public:
        ObservedAssociation(std::unique_ptr<Prism::Contract::DatagramAssociation> Inner,
            std::shared_ptr<ObservedFactoryState> State)
            : Inner_(std::move(Inner)), State_(std::move(State))
        {
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Send(Udp::endpoint Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            const auto SendIndex = ++State_->Sends;
            Notify(State_->SendStarted);
            if (!State_->Scripted)
            {
                co_return co_await Inner_->Send(std::move(Target), Payload);
            }
            if (State_->FailFirstSend && SendIndex == 1U)
            {
                Notify(State_->SendFailed);
                co_return Prism::Contract::DatagramSendResult{0U, {Prism::Fault::Code::IoError}};
            }
            if (State_->HoldSend)
            {
                Net::steady_timer Wait(co_await Net::this_coro::executor);
                Wait.expires_after(std::chrono::seconds(30));
                boost::system::error_code Error;
                co_await Wait.async_wait(Net::redirect_error(Net::use_awaitable, Error));
                State_->SendAborted = Error == Net::error::operation_aborted;
                co_return Prism::Contract::DatagramSendResult{};
            }
            co_return State_->SendResult;
        }

        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Buffer)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            ++State_->Receives;
            co_return co_await Inner_->Receive(Family, Buffer);
        }

        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Scratch)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            ++State_->Receives;
            if (!State_->Scripted)
            {
                co_return co_await Inner_->ReceivePacket(Family, Scratch);
            }
            if (!State_->Replies.empty())
            {
                auto Result = std::move(State_->Replies.front());
                State_->Replies.pop_front();
                co_return Result;
            }
            Net::steady_timer Wait(co_await Net::this_coro::executor);
            Wait.expires_after(std::chrono::seconds(30));
            boost::system::error_code Error;
            co_await Wait.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            co_return Prism::Contract::DatagramPacketResult{
                .Failure = {Prism::Fault::Code::Canceled}};
        }

        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            auto Result = Inner_->Close();
            if (Result)
            {
                ++State_->Closes;
                Notify(State_->Closed);
            }
            return Result;
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            auto Result = co_await Inner_->Drain();
            if (Result)
            {
                ++State_->Drains;
                Notify(State_->Drained);
            }
            co_return Result;
        }

    private:
        std::unique_ptr<Prism::Contract::DatagramAssociation> Inner_;
        std::shared_ptr<ObservedFactoryState> State_;
    };

    class ObservedAssociationFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        ObservedAssociationFactory() : State_(std::make_shared<ObservedFactoryState>())
        {
        }

        [[nodiscard]] auto Open(Net::any_io_executor Executor,
            Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssociation>,
                Prism::Fault::Failure> override
        {
            auto Inner = Inner_.Open(std::move(Executor), Limits);
            if (!Inner)
            {
                return std::unexpected(Inner.error());
            }
            ++State_->Opens;
            Notify(State_->Opened);
            return std::unique_ptr<Prism::Contract::DatagramAssociation>(
                new ObservedAssociation(std::move(*Inner), State_));
        }

        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<
                std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            ++State_->Resolves;
            if (State_->Scripted)
            {
                co_return State_->ResolveTo;
            }
            co_return co_await Inner_.Resolve(std::move(Target));
        }

        [[nodiscard]] auto State() const noexcept
            -> const std::shared_ptr<ObservedFactoryState>&
        {
            return State_;
        }

    private:
        std::shared_ptr<ObservedFactoryState> State_;
        Prism::Network::DatagramAssociationFactory Inner_{nullptr};
    };
} // namespace Prism::Testing::Shadowsocks2022Gateway
