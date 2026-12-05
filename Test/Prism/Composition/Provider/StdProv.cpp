/** @file StdProv.cpp @brief 实际服务、材料和 epoch 的发布前拒绝合同。 */
#include <gtest/gtest.h>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_future.hpp>
#include <utility>
#include "CatFix.hpp"
#include <Prism/Net/Datagram/AssocFact.hpp>
#include <Prism/Net/Dns/Config.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Composition/Provider/Credential/Prepare.hpp>

namespace
{
    namespace P = Prism::Composition::Provider;
    using E = Prism::Contract::ProviderError;

    TEST(StandardProvider, ExposesStableKeysAndCapabilities)
    {
        const auto Socks = Prism::Composition::Protocol::ProtoCat::Find("socks5");
        const auto Ss = Prism::Composition::Protocol::ProtoCat::Find("ss2022");
        ASSERT_TRUE(Socks);
        ASSERT_TRUE(Ss);
        EXPECT_TRUE(Socks->SupportsTcp);
        EXPECT_TRUE(Socks->Provides.Declares(Prism::Composition::Builtin::Capability::Datagram));
        EXPECT_TRUE(Ss->SupportsTcp);
        EXPECT_TRUE(Ss->Provides.Declares(Prism::Composition::Builtin::Capability::Datagram));
        EXPECT_TRUE(P::ProvCat::Handles("socks5"));
        EXPECT_TRUE(P::ProvCat::Handles("tuic"));
        using CredentialKind = Prism::Account::CredentialKind;
        const auto Password = Prism::Composition::Provider::ProtocolCredentialPreparation::Prepare(
            Prism::Contract::ProtocolType::Http, "secret-value");
        const auto Trojan = Prism::Composition::Provider::ProtocolCredentialPreparation::Prepare(
            Prism::Contract::ProtocolType::Trojan, "trojan-secret");
        const auto Uuid = Prism::Composition::Provider::ProtocolCredentialPreparation::Prepare(
            Prism::Contract::ProtocolType::Vless, "00112233-4455-6677-8899-aabbccddeeff");
        const auto Psk = Prism::Composition::Provider::ProtocolCredentialPreparation::Prepare(
            Prism::Contract::ProtocolType::Shadowsocks, "MDEyMzQ1Njc4OWFiY2RlZg==");
        ASSERT_TRUE(Password);
        ASSERT_TRUE(Trojan);
        ASSERT_TRUE(Uuid);
        ASSERT_TRUE(Psk);
        EXPECT_EQ(Password->Kind(), CredentialKind::Password);
        EXPECT_EQ(Trojan->Kind(), CredentialKind::Token);
        EXPECT_EQ(Uuid->Kind(), CredentialKind::Uuid);
        EXPECT_EQ(Psk->Kind(), CredentialKind::Psk);
        const auto Invalid = Prism::Composition::Provider::ProtocolCredentialPreparation::Prepare(
            Prism::Contract::ProtocolType::Tls, "must-not-fall-back");
        ASSERT_FALSE(Invalid);
        EXPECT_EQ(Invalid.error().Code, E::UnsupportedInstance);
    }

    TEST(StandardProvider, RegistersAndPreparesWithoutStringHotPathLookup)
    {
        ProviderTesting::CatFix Fixture;
        auto Prepared = P::ProvCat::Prepare(Fixture.Input(), Fixture.Services());
        ASSERT_TRUE(Prepared);
        EXPECT_EQ(Prepared->Entries().size(), 1);
        auto Frozen = Prepared->Freeze();
        ASSERT_TRUE(Frozen);
        auto Bound = Frozen->Bind({});
        ASSERT_TRUE(Bound);
        ASSERT_NE(Bound->Find("socks-instance"), nullptr);
        EXPECT_EQ(Bound->Find("socks-instance")->Stream()->Name(), "socks5");
        Bound->Close();
        Fixture.Io.run();
    }

    TEST(StandardProvider, RejectsSocks5PublicationWithoutAuthenticationAndResolver)
    {
        ProviderTesting::CatFix Fixture;
        auto Input = Fixture.Input();
        Input.Instances[0].Authentication.Authenticator.reset();
        auto Prepared = P::ProvCat::Prepare(std::move(Input), Fixture.Services());
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, E::MissingAuthentication);
        Input = Fixture.Input();
        Input.Instances[0].Udp = true;
        auto MissingResolver = P::ProvCat::Prepare(std::move(Input), Fixture.Services());
        ASSERT_FALSE(MissingResolver);
        EXPECT_EQ(MissingResolver.error().Code, E::MissingResolver);
    }

    TEST(StandardProvider, RejectsSs2022PublicationWithoutAccountKeysAndRawSender)
    {
        ProviderTesting::CatFix Fixture;
        Prism::Shadowsocks2022::Preparation Input{"ss-instance", Fixture.Pin, {.RawUdp = true}};
        auto Prepared = Prism::Shadowsocks2022::Prepare(Input, {Fixture.Io.get_executor(), {}, {}, {}, {}});
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, E::GenerationMismatch);
        auto Auth = Fixture.Input().Instances[0].Authentication;
        Prepared = Prism::Shadowsocks2022::Prepare(Input, {Fixture.Io.get_executor(), Auth, {}, {}, {}});
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, E::MissingResolver);
        EXPECT_EQ(Prepared.error().Path, "Datagrams.Associations");
    }

    TEST(StandardProvider, RejectsEqualNumericEpochWithDifferentGenerationOwner)
    {
        ProviderTesting::CatFix Fixture;
        auto Input = Fixture.Input();
        Input.Generation = Prism::Testing::ProviderPin();
        auto Prepared = P::ProvCat::Prepare(std::move(Input), Fixture.Services());
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, E::GenerationMismatch);
    }

    TEST(StandardProvider, BindRechecksMissingAuthenticationBeforePublication)
    {
        ProviderTesting::CatFix Fixture;
        Prism::Socks5::ServerConfig Config;
        Config.EnableAuth = true;
        Config.EnableUdp = false;
        auto Auth = Fixture.Input().Instances[0].Authentication;
        auto Prepared =
            Prism::Socks5::Prepare({"socks", Fixture.Pin, Config}, {Fixture.Io.get_executor(), Auth, {}});
        ASSERT_TRUE(Prepared);
        Prepared->Services.Authentication.Authenticator.reset();
        auto Bound = Prism::Socks5::Bind(std::move(*Prepared), {});
        EXPECT_FALSE(Bound);
    }

    TEST(StandardProvider, InvalidAccountKeyCannotPublishTcpFactory)
    {
        ProviderTesting::CatFix Fixture;
        auto Auth = Fixture.Input().Instances[0].Authentication;
        auto Prepared = Prism::Shadowsocks2022::Prepare({"ss", Fixture.Pin, {}},
                                                        {Fixture.Io.get_executor(), Auth, {}, {}, {}});
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, E::InvalidCredential);
        EXPECT_EQ(Prepared.error().Path, "Accounts.Credential");
    }

    TEST(StandardProvider, Ss2022RejectsTimestampWindowAboveThirtySeconds)
    {
        ProviderTesting::CatFix Fixture;
        auto Directory =
            Prism::Testing::ProviderAccount(Prism::Account::Credential::Psk(std::string(16, 'p')));
        Prism::Shadowsocks2022::BindingServices Services{
            .Executor = Fixture.Io.get_executor(),
            .Authentication = {Fixture.Pin, Directory->Credentials, Directory->Authenticator},
        };
        auto Accepted = Prism::Shadowsocks2022::Prepare(
            {"ss", Fixture.Pin, {.TimeWindow = 30U}}, Services);
        ASSERT_TRUE(Accepted);
        auto Rejected = Prism::Shadowsocks2022::Prepare(
            {"ss", Fixture.Pin, {.TimeWindow = 31U}}, std::move(Services));
        ASSERT_FALSE(Rejected);
        EXPECT_EQ(Rejected.error().Code, E::InvalidConfiguration);
        EXPECT_EQ(Rejected.error().Path, "Options.TimeWindow");
    }

    TEST(StandardProvider, RawUdpRequiresRealSenderBeforePublication)
    {
        ProviderTesting::CatFix Fixture;
        auto Directory =
            Prism::Testing::ProviderAccount(Prism::Account::Credential::Psk(std::string(16, 'p')));
        auto Resolver = std::make_shared<Prism::Network::Dns::Resolver>(Fixture.Io.get_executor(),
                                                                        Prism::Network::Dns::Config{});
        Prism::Shadowsocks2022::BindingServices Services{
            .Executor = Fixture.Io.get_executor(),
            .Authentication = {Fixture.Pin, Directory->Credentials, Directory->Authenticator},
            .Associations = std::make_shared<Prism::Network::AssocFact>(Resolver),
        };
        auto Prepared =
            Prism::Shadowsocks2022::Prepare({"ss", Fixture.Pin, {.RawUdp = true}}, std::move(Services));
        ASSERT_FALSE(Prepared);
        EXPECT_EQ(Prepared.error().Code, E::MissingSender);
        EXPECT_EQ(Prepared.error().Path, "Datagrams.Sender");
    }

    TEST(StandardProvider, Ss2022TcpOnlyBindingDoesNotPublishRawIngressAndRetires)
    {
        ProviderTesting::CatFix Fixture;
        auto Directory =
            Prism::Testing::ProviderAccount(Prism::Account::Credential::Psk(std::string(16, 'p')));
        Prism::Shadowsocks2022::BindingServices Services{
            .Executor = Fixture.Io.get_executor(),
            .Authentication = {Fixture.Pin, Directory->Credentials, Directory->Authenticator},
        };
        auto Prepared = Prism::Shadowsocks2022::Prepare(
            {"ss", Fixture.Pin, {.EnableTcp = true, .RawUdp = false}}, std::move(Services));
        ASSERT_TRUE(Prepared);
        auto Bound = Prism::Shadowsocks2022::Bind(std::move(*Prepared), {});
        ASSERT_TRUE(Bound);
        ASSERT_TRUE(*Bound);
        EXPECT_EQ((*Bound)->RawIngress(), nullptr);
        EXPECT_FALSE((*Bound)->IsRetired());

        (*Bound)->Close();
        auto Completion = boost::asio::co_spawn(Fixture.Io, (*Bound)->Drain(), boost::asio::use_future);
        Fixture.Io.run();
        EXPECT_TRUE(Completion.get());
        EXPECT_TRUE((*Bound)->IsRetired());
        EXPECT_EQ((*Bound)->RawIngress(), nullptr);
    }
} // namespace
