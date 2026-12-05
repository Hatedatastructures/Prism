/**
 * @file PrepTest.cpp
 * @brief Reality Prepared 配置与认证拒绝行为。
 */

#include "../Core/CarrHelp.hpp"

#include <Prism/Protocols/Reality/Prepared.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>

#include <openssl/curve25519.h>

#include <array>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    namespace Test = Prism::Tests::Protocols::Reality;
    using Test::BuildClientHello;
    using Test::ClientHelloKeyMaterial;
    /** @brief 保存预配置握手拒绝及两端退休结果。 */
    struct PreparedFailureResult final
    {
        std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure> Accepted{
            std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable})};
        bool InboundRetired{false};
        bool PeerDrained{false};
    };
    /** @brief 提供预配置握手拒绝场景的配置、ClientHello 和两端载体。 */
    struct PreparedFailureRequest final
    {
        Prism::Reality::PreparedConfig Config;
        Test::ClientHelloWire Hello;
        Prism::SharedIoCarrier Inbound;
        Prism::SharedIoCarrier Peer;
    };

    auto RunRejectedPreparedHandshake(PreparedFailureRequest Request)
        -> Net::awaitable<PreparedFailureResult>
    {
        PreparedFailureResult Result;
        Result.Accepted = co_await Prism::Reality::AcceptPrepared(Prism::Reality::PreparedRequest{
            Request.Inbound, std::move(Request.Config), Request.Hello.Random, Request.Hello.SessionId,
            Request.Hello.PublicKey, Request.Hello.Message, "example.com"});
        Result.InboundRetired = Request.Inbound->Activity()->IsRetired();
        const auto PeerClose = Request.Peer->Close();
        const auto PeerDrain = co_await Request.Peer->Activity()->Drain();
        Result.PeerDrained = PeerClose.has_value() && PeerDrain.has_value();
        co_return Result;
    }
}

TEST(RealityCarrier, PreparedProfileRetainsShortIdsAndServerNames)
{
    Prism::Reality::PreparedConfig Config;
    Config.PrivateKey.fill(0x11);
    const std::array<std::uint8_t, Prism::Reality::MaxShortIdLen> ShortId{0x01, 0x02, 0x03, 0x04,
                                                                          0x05, 0x06, 0x07, 0x08};
    Config.ShortIds.push_back(ShortId);
    Config.ServerNames.emplace_back("example.com");

    EXPECT_EQ(Config.PrivateKey.front(), 0x11);
    ASSERT_EQ(Config.ShortIds.size(), 1U);
    EXPECT_EQ(Config.ShortIds.front(), ShortId);
    ASSERT_EQ(Config.ServerNames.size(), 1U);
    EXPECT_EQ(Config.ServerNames.front(), "example.com");
}

TEST(RealityCarrier, RejectsUnconfiguredShortIdAndReturnsRetiredInbound)
{
    Net::io_context Context;
    auto [InboundStream, PeerStream] = Prism::MakeMemoryPair(Context.get_executor());
    auto Inbound = std::make_shared<Prism::MemStream>(std::move(InboundStream));
    auto Peer = std::make_shared<Prism::MemStream>(std::move(PeerStream));

    std::array<std::uint8_t, Prism::Reality::KeyLen> ServerPrivate{};
    std::array<std::uint8_t, Prism::Reality::KeyLen> ServerPublic{};
    std::array<std::uint8_t, Prism::Reality::KeyLen> ClientPrivate{};
    ServerPrivate.fill(0x11);
    ClientPrivate.fill(0x22);
    X25519_public_from_private(ServerPublic.data(), ServerPrivate.data());
    const std::array<std::uint8_t, Prism::Reality::MaxShortIdLen> ClientShortId{0x01, 0x02, 0x03, 0x04,
                                                                                0x05, 0x06, 0x07, 0x08};
    const std::array<std::uint8_t, Prism::Reality::MaxShortIdLen> AllowedShortId{0x08, 0x07, 0x06, 0x05,
                                                                                 0x04, 0x03, 0x02, 0x01};
    std::array<std::uint8_t, 32> Random{};
    Random.fill(0x42);
    auto Hello = BuildClientHello(ClientHelloKeyMaterial{ServerPublic, ClientPrivate, Random}, ClientShortId,
                                  "example.com");
    std::optional<PreparedFailureResult> Result;
    std::exception_ptr Failure;
    Net::co_spawn(Context,
                  RunRejectedPreparedHandshake(PreparedFailureRequest{
                      Prism::Reality::PreparedConfig{ServerPrivate, {AllowedShortId}, {"example.com"}},
                      std::move(Hello), Inbound, Peer}),
                  [&Result, &Failure](std::exception_ptr Error, PreparedFailureResult Value)
                  {
                      Failure = std::move(Error);
                      Result = std::move(Value);
                  });
    Context.run();

    EXPECT_FALSE(Failure);
    ASSERT_TRUE(Result);
    ASSERT_FALSE(Result->Accepted);
    EXPECT_EQ(Result->Accepted.error().Code, Prism::Fault::Code::Unauth);
    EXPECT_TRUE(Result->InboundRetired);
    EXPECT_TRUE(Result->PeerDrained);
}
