/**
 * @file Plane.cpp
 * @brief 验证 SOCKS5 typed 数据面 move 后的传输、账户租约和回复回调所有权。
 */

#include <Prism/Account/Account.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <memory>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;

    /**
     * @brief 关闭或排空测试载体并检查回执。
     * @param Io 驱动回执的事件循环。
     * @param Transport 非空载体；按值持有至关闭或排空尝试结束。
     */
    auto FinalizeTransport(Net::io_context& Io, Prism::SharedIoTransport Transport)
        -> void
    {
        if (Transport->IsOpen())
        {
            Prism::Testing::ExpectFixtureCloseReceipt(Prism::Testing::DriveClose(Io, std::move(Transport)));
            return;
        }
        EXPECT_TRUE(Prism::Testing::DriveDrain(Io, std::move(Transport)));
    }

    /**
     * @brief 使用已移交的载体执行并检查协议回调。
     * @param Plane 提供回调和载体的数据面，须活到等待结束。
     * @return 等待回调和断言结束。
     */
    auto Reply(Prism::Contract::ProtocolDataPlane& Plane)
        -> Net::awaitable<void>
    {
        const auto Failure = co_await Plane.PostDial(Plane.Transport(), Fault::Failure{});
        EXPECT_TRUE(Failure.Succeeded());
    }
} // namespace

TEST(Socks5TypedHandoff, MovingPlaneTransfersTransportLeaseAndPostDial)
{
    Net::io_context Io;
    auto [RawTransport, RawPeer] = Prism::MakeMemoryPair(Io.get_executor());
    auto Transport = std::make_shared<Prism::MemStream>(std::move(RawTransport));
    auto Peer = std::make_shared<Prism::MemStream>(std::move(RawPeer));
    const auto AccountId = Prism::AccountId{7301};
    auto Directory = Prism::Testing::ProviderAccount(Prism::Account::Credential::Password("typed-password"),
        AccountId, {.MaxConnections = 1});
    const auto Record = Directory->Store->FindById(AccountId);
    ASSERT_TRUE(Record);
    auto AuthResult = Directory->Authenticator->Authenticate(Prism::AuthenticationRequest{.AccountId = {},
        .Identity = {},
        .Credential = Prism::Account::CredentialView::Password("typed-password"),
        .Rate = {}});
    ASSERT_TRUE(AuthResult);
    ASSERT_TRUE(*AuthResult);

    Prism::Contract::ProtocolDataPlane Result;
    Result.ProtocolAuthenticated = true;
    Result.AccountId = AuthResult->AccountId();
    Result.AccountLease = std::move(*AuthResult);
    Result.Root = Prism::Contract::StreamDataPlane{Transport};
    const auto CallbackCalled = std::make_shared<bool>(false);
    Result.PostDial = [CallbackCalled](Prism::SharedIoTransport,
                          Fault::Failure) -> Net::awaitable<Fault::Failure>
    {
        *CallbackCalled = true;
        co_return Fault::Failure{};
    };

    auto Accepted = std::move(Result);
    ASSERT_TRUE(Accepted.HasTransport());
    EXPECT_EQ(Accepted.Transport().get(), Transport.get());
    EXPECT_FALSE(Result.Transport());
    ASSERT_TRUE(Accepted.AccountLease);
    EXPECT_EQ(Record->Runtime()->ActiveConnections(), 1U);
    ASSERT_TRUE(Accepted.PostDial);

    Prism::Testing::RunCoro(Io, Reply(Accepted));
    EXPECT_TRUE(*CallbackCalled);

    Accepted.AccountLease.Release();
    EXPECT_FALSE(static_cast<bool>(Accepted.AccountLease));
    EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
    FinalizeTransport(Io, Transport);
    FinalizeTransport(Io, Peer);
}
