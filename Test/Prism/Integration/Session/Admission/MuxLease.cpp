/**
 * @file MuxLease.cpp
 * @brief 协议 mux adapter 的真实握手与账户租约生命周期测试。
 */

#include <gtest/gtest.h>
#include <TestSupport/Fixtures/StreamFact.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <optional>

#include <Prism/Account/Account.hpp>
#include <Prism/Protocols/Anytls/Ingress.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Mux/RootBind.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Protocols/Trojan/Trojan.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/Transport.hpp>
#include <TestSupport/Fixtures/VmessWire.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>
#include <TestSupport/Prism/ProvBind.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;

    using Prism::Error;
    using Prism::MemStream;
    using Prism::SharedIoCarrier;
    using Prism::Testing::RunCoro;
    namespace Fault = Prism::Fault;

    /**
     * @brief 将连续容器的元素表示为只读字节视图。
     * @tparam Buffer 提供 data、size 和 value_type 的容器类型。
     * @param Value 借用的容器，视图使用期间须保持其数据有效。
     * @return 指向容器元素表示的字节视图。
     */
    template <typename Buffer>
    auto WireBytes(const Buffer &Value)
        -> std::span<const std::byte>
    {
        using Element = typename Buffer::value_type;
        const std::span<const Element> Bytes(Value.data(), Value.size());
        return std::as_bytes(Bytes);
    }

    /** @brief 驱动一次 Mux 接入所需的传输、输入和输出位置。 */
    struct AdapterDriveRequest final
    {
        /** @brief 待调用的接入工厂。 */
        std::shared_ptr<Prism::Contract::StrmFact> Handler;
        /** @brief 移交给接入工厂的入站传输。 */
        SharedIoCarrier Inbound;
        /** @brief 写入测试请求的客户端传输。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 借用的请求字节，须保持有效直至协程完成。 */
        std::span<const std::byte> Wire;
        /** @brief 随输入移交的代次使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief 接入成功时写入的数据面位置，须保持有效直至协程完成。 */
        Prism::Contract::ProtocolDataPlane *Context;
        /** @brief 接入结束后写入的状态位置，须保持有效直至协程完成。 */
        Fault::Code *Code;
    };

    /**
     * @brief 创建含入站传输和有界字节池的接入输入。
     * @param Inbound 按值移交的入站传输。
     * @param GenerationUseState 按值移交的代次使用状态。
     * @return 持有传输、字节池和代次状态的输入。
     */
    auto MakeMuxAcceptInput(SharedIoCarrier Inbound,
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState)
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), {},
            std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{.BlockCount = 8}),
            std::move(GenerationUseState)};
    }

    /**
     * @brief 从测试账户目录构造协议接入账户集合。
     * @param Directory 提供账户、凭据和发布状态的非空目录。
     * @param GenerationUseState 按值移交的代次使用状态。
     * @return 持有共享账户资源的接入账户集合。
     */
    auto MakeProtocolIngressAccounts(
        const std::shared_ptr<Prism::Testing::ProvAcct> &Directory,
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState)
        -> std::shared_ptr<Prism::Testing::ProtocolIngressAccounts>
    {
        auto Accounts = std::make_shared<Prism::Testing::ProtocolIngressAccounts>();
        Accounts->Store = Directory->Store;
        Accounts->Credentials = Directory->Credentials;
        Accounts->Authenticator = Directory->Authenticator;
        Accounts->Generation = Directory->Generation;
        Accounts->Publication = Directory->Publication;
        Accounts->GenerationUseState = std::move(GenerationUseState);
        return Accounts;
    }

    /**
     * @brief 创建使用不可用出站能力的测试 Mux 根绑定。
     * @param GenerationUseState 供绑定共享的代次使用状态。
     * @return 新建的根绑定。
     */
    auto MakeMuxRootBinding(
        const std::shared_ptr<Prism::Foundation::GenerationUseState> &GenerationUseState)
        -> std::shared_ptr<Prism::Mux::RootBind>
    {
        return std::make_shared<Prism::Mux::RootBind>(Prism::Mux::RootOpts{
            .Services = {.Egress = Prism::Testing::UnavailableEgress()},
            .GenerationUseState = GenerationUseState});
    }

    /**
     * @brief 驱动测试传输关闭或排空并检查结果。
     * @param Io 驱动收尾的事件循环。
     * @param Transport 按值接收的传输；为空时直接返回。
     */
    auto FinalizeTransport(Net::io_context &Io, SharedIoCarrier Transport)
        -> void
    {
        if (!Transport) return;
        if (Transport->IsOpen())
        {
            Prism::Testing::ExpectFixtureCloseReceipt(
                Prism::Testing::DriveClose(Io, std::move(Transport)));
            return;
        }
        EXPECT_TRUE(Prism::Testing::DriveDrain(Io, std::move(Transport)));
    }

    /**
     * @brief 关闭 Mux 会话并检查活动排空与退休状态。
     * @param Io 驱动收尾的事件循环。
     * @param Session 待关闭的会话；为空时直接返回。
     */
    auto FinalizeMuxSession(Net::io_context &Io,
        const std::shared_ptr<Prism::Contract::MuxSession> &Session)
        -> void
    {
        if (!Session) return;
        Session->Close();
        const auto Activity = Session->Activity();
        ASSERT_TRUE(Activity);
        std::optional<std::expected<void, Fault::Failure>> Result;
        Io.restart();
        RunCoro(Io, [&]() -> Net::awaitable<void>
        {
            Result = co_await Activity->Drain();
        });
        if (!Result)
        {
            ADD_FAILURE() << "mux session drain did not complete";
            return;
        }
        EXPECT_TRUE(*Result);
        EXPECT_TRUE(Session->IsRetired());
    }

    /**
     * @brief 关闭协议接入工厂并检查排空与退休状态。
     * @tparam Ingress 提供 Close、Drain 和 IsRetired 的接入工厂类型。
     * @param Io 驱动收尾的事件循环。
     * @param Handler 待关闭的接入工厂；为空时直接返回。
     */
    template <typename Ingress>
    auto FinalizeIngress(Net::io_context &Io,
        const std::shared_ptr<Ingress> &Handler)
        -> void
    {
        if (!Handler) return;
        Io.restart();
        Handler->Close();
        std::optional<std::expected<void, Fault::Failure>> Result;
        RunCoro(Io, [&]() -> Net::awaitable<void>
        {
            Result = co_await Handler->Drain();
        });
        if (!Result)
        {
            ADD_FAILURE() << "protocol ingress drain did not complete";
            return;
        }
        EXPECT_TRUE(*Result) << "protocol ingress drain failed with code="
            << static_cast<unsigned>(Result->error().Code)
            << " native=" << Result->error().Native.message()
            << " retired=" << Handler->IsRetired();
        EXPECT_TRUE(Handler->IsRetired());
    }

    /**
     * @brief 写入 Mux 请求并驱动接入工厂。
     * @param Request 按值接收的传输及输出位置；借用项须保持有效直至协程完成。
     * @return 写入或接入尝试结束后完成；写入失败时不更新接入输出。
     */
    auto RunAdapterDrive(AdapterDriveRequest Request)
        -> Net::awaitable<void>
    {
        const auto Written = co_await Request.Client->WriteExact(Request.Wire);
        if (Written.Failure.Failed())
        {
            ADD_FAILURE() << "mux request write failed: "
                          << Fault::ToNative(Written.Failure).message();
            co_return;
        }
        if (Written.Bytes != Request.Wire.size())
        {
            ADD_FAILURE() << "mux request write incomplete: " << Written.Bytes
                          << "/" << Request.Wire.size();
            co_return;
        }
        auto Accepted = co_await Request.Handler->Accept(MakeMuxAcceptInput(
            std::move(Request.Inbound), std::move(Request.GenerationUseState)));
        auto Code = Fault::Code::Success;
        if (!Accepted)
        {
            Code = Accepted.error().Code;
        }
        *Request.Code = Code;
        if (Accepted)
        {
            *Request.Context = std::move(*Accepted);
        }
    }

    /** @brief 驱动 AnyTLS 握手与接入所需的传输和输出位置。 */
    struct AnytlsHandshakeRequest final
    {
        /** @brief 待调用的 AnyTLS 接入工厂。 */
        std::shared_ptr<Prism::Anytls::Ingress> Handler;
        /** @brief 移交给接入工厂的入站传输。 */
        SharedIoCarrier Inbound;
        /** @brief 用于发起握手的客户端传输。 */
        std::shared_ptr<MemStream> Client;
        /** @brief 随输入移交的代次使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief 接入成功时写入的数据面位置，须保持有效直至协程完成。 */
        Prism::Contract::ProtocolDataPlane *Context;
        /** @brief 接入结束后写入的状态位置，须保持有效直至协程完成。 */
        Fault::Code *Code;
    };

    /**
     * @brief 建立 AnyTLS 测试连接并驱动服务端接入。
     * @param Request 按值接收的传输及输出位置；借用项须保持有效直至协程完成。
     * @return 握手失败或接入及客户端关闭尝试结束后完成。
     */
    auto RunAnytlsHandshake(AnytlsHandshakeRequest Request)
        -> Net::awaitable<void>
    {
        auto Connected = co_await Prism::Anytls::Connect(
            Request.Client, Prism::Anytls::ClientConfig{"mux-password"});
        if (!Connected)
        {
            ADD_FAILURE() << "AnyTLS client handshake failed";
            co_return;
        }
        auto ClientConnection = std::move(*Connected);
        auto Accepted = co_await Request.Handler->Accept(MakeMuxAcceptInput(
            std::move(Request.Inbound), std::move(Request.GenerationUseState)));
        auto Code = Fault::Code::Success;
        if (!Accepted)
        {
            Code = Accepted.error().Code;
        }
        *Request.Code = Code;
        if (Accepted)
        {
            *Request.Context = std::move(*Accepted);
        }
        EXPECT_TRUE(ClientConnection->Close());
    }

    /**
     * @brief 创建连接和流配额均为一的测试账户。
     * @param AccountId 测试账户标识。
     * @param CredentialValue 按值移交的凭据。
     * @return 持有账户及认证资源的夹具。
     */
    auto MakeAccountRecord(Prism::AccountId AccountId,
                           Prism::Account::Credential CredentialValue)
        -> std::shared_ptr<Prism::Testing::ProvAcct>
    {
        return Prism::Testing::ProviderAccount(
            std::move(CredentialValue), AccountId, {.MaxConnections = 1, .MaxStreams = 1});
    }

    /**
     * @brief 使用 UUID 凭据创建测试账户。
     * @param AccountId 测试账户标识。
     * @param Uuid UUID 字节，调用期间借用。
     * @return 持有账户及认证资源的夹具。
     */
    auto MakeUuidAccountRecord(Prism::AccountId AccountId,
                               const std::array<std::uint8_t, 16> &Uuid)
        -> std::shared_ptr<Prism::Testing::ProvAcct>
    {
        std::array<std::byte, 16> CredentialBytes{};
        for (std::size_t Index = 0; Index < CredentialBytes.size(); ++Index)
        {
            CredentialBytes[Index] = static_cast<std::byte>(Uuid[Index]);
        }
        return MakeAccountRecord(
            AccountId, Prism::Account::Credential::Uuid(CredentialBytes));
    }

    /** @brief 为 Mux 接入与账户租约场景持有一对内存流和数据面。 */
    class AdapterMuxLeaseTest : public ::testing::Test
    {
    protected:
        AdapterMuxLeaseTest()
        {
            auto [Client, Server] = Prism::MakeMemoryPair(Io_.get_executor());
            Client_ = std::make_shared<MemStream>(std::move(Client));
            Server_ = std::make_shared<MemStream>(std::move(Server));
        }

        /**
         * @brief 驱动请求写入及服务端接入。
         * @param Handler 按值接收的接入工厂。
         * @param Wire 请求字节，在本次调用返回前保持有效。
         * @param GenerationUseState 按值接收的代次使用状态。
         * @return 接入状态；请求写入未完成时保留初始 IoError。
         */
        auto Drive(std::shared_ptr<Prism::Contract::StrmFact> Handler,
            std::span<const std::byte> Wire,
            std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState)
            -> Fault::Code
        {
            auto Code = Fault::Code::IoError;
            RunCoro(Io_, RunAdapterDrive(AdapterDriveRequest{
                std::move(Handler), Server_, Client_, Wire,
                std::move(GenerationUseState), &Context_, &Code}));
            return Code;
        }

        /**
         * @brief 校验 Mux 账户连接和子流租约的获取、释放及收尾。
         * @tparam Ingress 待关闭的协议接入工厂类型。
         * @param Handler 持有到接入排空完成的协议工厂。
         * @param RootBinding 可选的根绑定；非空时同时检查其退休状态。
         */
        template <typename Ingress>
        auto ExpectLeaseLifecycle(
            const std::shared_ptr<Ingress> &Handler,
            const std::shared_ptr<Prism::Mux::RootBind> &RootBinding = {})
            -> void
        {
            ASSERT_TRUE(Record_);
            ASSERT_TRUE(Handler);
            EXPECT_TRUE(Context_.IsMux());
            ASSERT_TRUE(static_cast<bool>(Context_.AccountLease));
            EXPECT_EQ(Record_->Runtime()->ActiveConnections(), 1U);

            auto Child = Context_.AccountLease.TryAcquireStream();
            ASSERT_TRUE(Child);
            ASSERT_TRUE(static_cast<bool>(*Child));
            EXPECT_EQ(Record_->Runtime()->ActiveStreams(), 1U);
            auto OverQuota = Context_.AccountLease.TryAcquireStream();
            EXPECT_FALSE(static_cast<bool>(OverQuota));

            Child->Release();
            EXPECT_EQ(Record_->Runtime()->ActiveStreams(), 0U);
            EXPECT_EQ(Record_->Runtime()->ActiveConnections(), 1U);
            auto Replacement = Context_.AccountLease.TryAcquireStream();
            ASSERT_TRUE(Replacement);
            ASSERT_TRUE(static_cast<bool>(*Replacement));
            Replacement->Release();

            const auto Transport = Context_.Transport();
            ASSERT_TRUE(Transport);
            Context_ = {};
            EXPECT_EQ(Record_->Runtime()->ActiveConnections(), 0U);
            FinalizeTransport(Io_, Client_);
            FinalizeIngress(Io_, Handler);
            EXPECT_FALSE(Transport->IsOpen());
            const auto TransportActivity = Transport->Activity();
            ASSERT_TRUE(TransportActivity);
            EXPECT_TRUE(TransportActivity->IsRetired());
            if (RootBinding)
            {
                EXPECT_TRUE(RootBinding->IsRetired());
                const auto Failure = RootBinding->DrainFailure();
                EXPECT_FALSE(Failure.Failed())
                    << "mux root drain failure code="
                    << static_cast<unsigned>(Failure.Code);
            }
            EXPECT_EQ(Record_->Runtime()->ActiveConnections(), 0U);
        }

        Net::io_context Io_;
        std::shared_ptr<MemStream> Client_;
        std::shared_ptr<MemStream> Server_;
        Prism::Contract::ProtocolDataPlane Context_;
        std::shared_ptr<const Prism::Account::AcctBind> Record_;
    };

    TEST_F(AdapterMuxLeaseTest, TrojanMuxAdapterKeepsAccountLeaseUntilContextClose)
    {
        const std::string Password = "trojan-mux-password";
        const auto Credential = Prism::Trojan::Credential(Password);
        auto Directory = MakeAccountRecord(
            Prism::AccountId{7111}, Prism::Account::Credential::Token(Credential));
        Record_ = Directory->Store->FindById(Prism::AccountId{7111});
        ASSERT_TRUE(Record_);

        const auto GenerationUseState = Prism::Testing::MakeProtocolIngressUseState();
        const auto Accounts = MakeProtocolIngressAccounts(Directory, GenerationUseState);
        const auto RootBinding = MakeMuxRootBinding(GenerationUseState);
        Prism::Trojan::ServerConfig Config;
        Config.Password = Password;
        Config.EnableTcp = true;
        Config.EnableUdp = false;
        Config.EnableMux = true;
        Config.AuthenticatorOwner = Directory->Authenticator;
        auto Handler = Prism::Testing::MakeTrojanIngress(std::move(Config),
            Prism::Testing::ProtocolIngressResources{
                .UseState = GenerationUseState,
                .Executor = Io_.get_executor(),
                .Accounts = Accounts},
            {.Mux = RootBinding});
        const auto Wire = Prism::Trojan::BuildRequest(
            Credential,
            Prism::Trojan::Command::Mux,
            Prism::Trojan::Address{
                Prism::Trojan::AddressType::Domain, "example.com", 443});

        EXPECT_EQ(Drive(Handler, WireBytes(Wire), Handler->GenerationUseState()),
            Fault::Code::Success);
        // 保持 binding 存活至 ingress Drain 完成，覆盖 root 退休时清空 provider Mux 槽的路径。
        ExpectLeaseLifecycle(Handler, RootBinding);
    }

    TEST_F(AdapterMuxLeaseTest, VlessMuxAdapterKeepsAccountLeaseUntilContextClose)
    {
        const std::array<std::uint8_t, Prism::Vless::UuidLen> Uuid{
            0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
            0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80};
        auto Directory = MakeUuidAccountRecord(Prism::AccountId{7112}, Uuid);
        Record_ = Directory->Store->FindById(Prism::AccountId{7112});
        ASSERT_TRUE(Record_);

        const auto GenerationUseState = Prism::Testing::MakeProtocolIngressUseState();
        const auto Accounts = MakeProtocolIngressAccounts(Directory, GenerationUseState);
        Prism::Vless::ServerConfig Config;
        Config.uuid = Uuid;
        Config.EnableUdp = false;
        Config.AuthenticatorOwner = Directory->Authenticator;
        auto Handler = Prism::Testing::MakeVlessIngress(std::move(Config),
            Prism::Testing::ProtocolIngressResources{
                .UseState = GenerationUseState,
                .Executor = Io_.get_executor(),
                .Accounts = Accounts}, {});
        Prism::Vless::RequestHeader Request;
        Request.Uuid = Uuid;
        Request.Cmd = Prism::Vless::Command::Mux;
        Request.Target = Prism::Vless::Address{
            Prism::Vless::AddressType::Domain, "example.com", 443};
        const auto Wire = Prism::Vless::BuildRequest(Request);

        EXPECT_EQ(Drive(Handler, WireBytes(Wire), Handler->GenerationUseState()),
            Fault::Code::Success);
        ExpectLeaseLifecycle(Handler);
    }

    TEST_F(AdapterMuxLeaseTest, VmessMuxAdapterKeepsAccountLeaseUntilContextClose)
    {
        const std::array<std::uint8_t, 16> Uuid{
            0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
            0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F, 0x90};
        auto Directory = MakeUuidAccountRecord(Prism::AccountId{7113}, Uuid);
        Record_ = Directory->Store->FindById(Prism::AccountId{7113});
        ASSERT_TRUE(Record_);
        const auto GenerationUseState = Prism::Testing::MakeProtocolIngressUseState();
        const auto Accounts = MakeProtocolIngressAccounts(Directory, GenerationUseState);
        auto RootBinding = MakeMuxRootBinding(GenerationUseState);
        Prism::Vmess::ServerConfig Config;
        Config.uuid = Uuid;
        Config.AuthenticatorOwner = Directory->Authenticator;
        Config.EnableUdp = false;
        Config.EnableMux = true;
        auto Handler = Prism::Testing::MakeVmessIngress(std::move(Config),
            Prism::Testing::VmessIngressResources{
                .Authenticator = Directory->Authenticator,
                .Credentials = Directory->Credentials,
                .UseState = GenerationUseState,
                .Executor = Io_.get_executor(),
                .Accounts = Accounts},
            {.Mux = RootBinding});

        Prism::Vmess::RequestHeader Header;
        Header.Cmd = Prism::Vmess::CmdMux;
        Header.Target = Prism::Vmess::Address{
            Prism::Vmess::AddressType::Domain, "example.com", 443};
        std::array<std::uint8_t, 16> Nonce{};
        std::array<std::uint8_t, 16> Key{};
        Nonce.fill(0x31);
        Key.fill(0x42);
        const auto Buffer = Prism::Testing::VmessWire::Build(Uuid, Header, {Nonce, Key, 0, 0});
        ASSERT_FALSE(Buffer.empty());
        const auto Wire = WireBytes(Buffer);

        EXPECT_EQ(Drive(Handler, Wire, Handler->GenerationUseState()),
            Fault::Code::Success);
        // 保持 binding 存活至 ingress Drain 完成，覆盖 root 退休时清空 provider Mux 槽的路径。
        ExpectLeaseLifecycle(Handler, RootBinding);
    }

    TEST_F(AdapterMuxLeaseTest, AnytlsMuxAdapterAcceptsRealHandshake)
    {
        const auto GenerationUseState = Prism::Testing::MakeProtocolIngressUseState();
        auto Accept =
            std::make_shared<Prism::Anytls::Ingress>(Prism::Anytls::IngressOptions{.Configuration = Prism::Anytls::ServerConfig{"mux-password"}, .Streams = {.Egress = Prism::Testing::UnavailableEgress()}});
        SharedIoCarrier Inbound = Server_;
        auto Code = Fault::Code::IoError;
        RunCoro(Io_, RunAnytlsHandshake(
            AnytlsHandshakeRequest{std::move(Accept), Inbound, Client_,
                GenerationUseState, &Context_, &Code}));

        EXPECT_EQ(Code, Fault::Code::Success);
        EXPECT_TRUE(Context_.IsMux());
        EXPECT_TRUE(Context_.ProtocolAuthenticated);
        EXPECT_FALSE(static_cast<bool>(Context_.AccountLease));
        const auto *MuxPlane = Context_.Mux();
        ASSERT_TRUE(MuxPlane);
        FinalizeMuxSession(Io_, MuxPlane->Session);
        const auto Transport = Context_.Transport();
        ASSERT_TRUE(Transport);
        EXPECT_FALSE(Transport->IsOpen());
        EXPECT_TRUE(Transport->Close());
        Context_ = {};
        FinalizeTransport(Io_, Transport);
        FinalizeTransport(Io_, Client_);
    }

    TEST_F(AdapterMuxLeaseTest, VlessMuxRejectsUnknownAccountWithoutLease)
    {
        const std::array<std::uint8_t, Prism::Vless::UuidLen> AcceptedUuid{
            0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
            0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0};
        const std::array<std::uint8_t, Prism::Vless::UuidLen> RejectedUuid{
            0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
            0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0};
        auto Directory = MakeUuidAccountRecord(Prism::AccountId{7114}, AcceptedUuid);
        Record_ = Directory->Store->FindById(Prism::AccountId{7114});
        ASSERT_TRUE(Record_);
        const auto GenerationUseState = Prism::Testing::MakeProtocolIngressUseState();
        const auto Accounts = MakeProtocolIngressAccounts(Directory, GenerationUseState);
        Prism::Vless::ServerConfig Config;
        Config.uuid = AcceptedUuid;
        Config.EnableUdp = false;
        Config.AuthenticatorOwner = Directory->Authenticator;
        auto Handler = Prism::Testing::MakeVlessIngress(std::move(Config),
            Prism::Testing::ProtocolIngressResources{
                .UseState = GenerationUseState,
                .Executor = Io_.get_executor(),
                .Accounts = Accounts}, {});
        Prism::Vless::RequestHeader Request;
        Request.Uuid = RejectedUuid;
        Request.Cmd = Prism::Vless::Command::Mux;
        Request.Target = Prism::Vless::Address{
            Prism::Vless::AddressType::Domain, "example.com", 443};
        const auto Wire = Prism::Vless::BuildRequest(Request);

        EXPECT_NE(Drive(Handler, WireBytes(Wire), Handler->GenerationUseState()),
            Fault::Code::Success);
        EXPECT_FALSE(Context_.HasTransport());
        EXPECT_FALSE(static_cast<bool>(Context_.AccountLease));
        EXPECT_EQ(Record_->Runtime()->ActiveConnections(), 0U);
        Context_ = {};
        FinalizeIngress(Io_, Handler);
        FinalizeTransport(Io_, Client_);
        EXPECT_EQ(Record_->Runtime()->ActiveConnections(), 0U);
    }
} // namespace
