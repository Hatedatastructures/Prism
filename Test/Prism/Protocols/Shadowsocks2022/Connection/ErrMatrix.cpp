/**
 * @file ErrMatrix.cpp
 * @brief Shadowsocks 2022 Conn 错误、认证 lease 和边界测试。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Account/Account.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Fixtures/RecogWire.hpp>
#include <TestSupport/Fixtures/Ss2022Wire.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <TestSupport/Prism/ProvBind.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace SS2022 = Prism::Shadowsocks2022;
    using Prism::AsBytes;
    using Prism::MakeMemoryPair;
    using Prism::MemStream;
    using FaultCode = Prism::Fault::Code;
    using TypedFailure = Prism::Fault::Failure;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存已启动测试任务的完成通知与首个异常。 */
    struct EagerTask final
    {
        std::shared_ptr<CompletionChannel> Done;
        std::shared_ptr<std::exception_ptr> Failure;
    };

    auto CompleteEager(EagerTask State, std::exception_ptr Failure)
        -> void
    {
        if (!*State.Failure)
        {
            *State.Failure = std::move(Failure);
        }
        (void)State.Done->try_send(boost::system::error_code{});
    }

    auto RunCoroutine(Net::io_context& IoContext, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        auto Completion = [&Failure](std::exception_ptr ErrorValue)
        {
            if (!Failure)
            {
                Failure = std::move(ErrorValue);
            }
        };
        IoContext.restart();
        Net::co_spawn(IoContext, std::move(Operation), std::move(Completion));
        IoContext.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    auto SpawnEager(Net::any_io_executor Executor, Net::awaitable<void> Operation)
        -> EagerTask
    {
        EagerTask State{std::make_shared<CompletionChannel>(Executor, 1),
                        std::make_shared<std::exception_ptr>()};
        Net::co_spawn(Executor, std::move(Operation), [State](std::exception_ptr ErrorValue)
                      { CompleteEager(State, std::move(ErrorValue)); });
        return State;
    }

    auto AwaitEager(EagerTask State)
        -> Net::awaitable<std::exception_ptr>
    {
        (void)co_await State.Done->async_receive(Net::use_awaitable);
        co_return *State.Failure;
    }

    [[nodiscard]] auto MakeAddress(const SS2022::AddressType Type, std::string Host, const std::uint16_t Port)
        -> SS2022::Address
    {
        return SS2022::Address{Type, std::move(Host), Port};
    }

    /** @brief 持有服务端错误测试的双方内存流。 */
    struct ServerErrorStreams final
    {
        MemStream Server;
        std::shared_ptr<MemStream> Client;
    };

    /** @brief 提供服务端错误测试的密钥、输入和预期错误。 */
    struct ServerErrorCase final
    {
        std::array<std::uint8_t, 16> Psk;
        std::vector<std::uint8_t> Wire;
        FaultCode Expected;
    };

    /**
     * @brief 验证服务端拒绝请求，并在意外接受时关闭和排空连接。
     * @param Server 按值持有的服务端载体。
     * @param Config 按值持有的服务端配置。
     * @param Expected 预期的握手错误码。
     * @return 等待握手及必要的关闭排空结束。
     */
    auto RunExpectedServer(Prism::SharedIoCarrier Server, SS2022::ServerConfig Config,
                           const FaultCode Expected)
        -> Net::awaitable<void>
    {
        const auto Accepted = co_await SS2022::Accept(Server, Config);
        EXPECT_FALSE(Accepted);
        if (Accepted)
        {
            const auto Connection = Accepted->Connection;
            EXPECT_TRUE(Connection);
            if (Connection)
            {
                const auto Closed = Connection->Close();
                EXPECT_TRUE(Closed);
                const auto Dispatched = co_await Connection->AwaitCloseDispatch();
                EXPECT_TRUE(Dispatched);
                const auto Activity = Connection->Activity();
                EXPECT_TRUE(Activity);
                if (Activity)
                {
                    const auto Drained = co_await Activity->Drain();
                    EXPECT_TRUE(Drained);
                    EXPECT_TRUE(Activity->IsRetired());
                }
            }
            co_return;
        }
        EXPECT_EQ(Accepted.error().Code, Expected);
    }

    auto RunServerError(ServerErrorStreams Streams, ServerErrorCase Case)
        -> Net::awaitable<void>
    {
        auto Server = std::make_shared<MemStream>(std::move(Streams.Server));
        SS2022::ServerConfig Config;
        Config.Psk = Case.Psk;
        auto Task = SpawnEager(Server->Executor(), RunExpectedServer(Server, Config, Case.Expected));
        std::exception_ptr Failure;
        try
        {
            std::error_code ErrorCode;
            const auto Write =
                co_await Streams.Client->WriteSome(AsBytes(std::span<const std::uint8_t>(Case.Wire)));
            ErrorCode = Prism::Fault::ToNative(Write.Failure);
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        (void)Streams.Client->Close();
        const auto TaskFailure = co_await AwaitEager(std::move(Task));
        (void)Server->Close();
        if (!Failure)
        {
            Failure = TaskFailure;
        }
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /** @brief 持有错误密码场景的服务端配置和双方流。 */
    struct BadPasswordCase final
    {
        std::shared_ptr<MemStream> Server;
        SS2022::ServerConfig Config;
        MemStream ClientMemory;
    };

    auto RunBadPassword(BadPasswordCase Case)
        -> Net::awaitable<void>
    {
        auto Task = SpawnEager(Case.Server->Executor(),
                               RunExpectedServer(Case.Server, Case.Config, FaultCode::AuthFailed));
        std::exception_ptr Failure;
        SS2022::ClientConfig ClientConfig;
        ClientConfig.Psk.fill(0x42);
        auto ClientTransport = std::make_shared<MemStream>(std::move(Case.ClientMemory));
        SS2022::SharedConn Connection;
        TypedFailure ConnectFailure{};
        try
        {
            auto Result = co_await SS2022::Connect(
                ClientTransport, ClientConfig, MakeAddress(SS2022::AddressType::Domain, "t.internal", 443));
            if (Result)
            {
                Connection = std::move(*Result);
            }
            else
            {
                ConnectFailure = Result.error();
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
            (void)ClientTransport->Close();
        }
        EXPECT_EQ(ConnectFailure.Code, FaultCode::Eof);
        if (Connection)
        {
            (void)Connection->Close();
        }
        (void)Case.Server->Close();
        const auto TaskFailure = co_await AwaitEager(std::move(Task));
        if (!Failure)
        {
            Failure = TaskFailure;
        }
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /** @brief 提供账户目录认证测试的服务端流、配置和绑定。 */
    struct DirectoryServerCase final
    {
        std::shared_ptr<MemStream> Server;
        SS2022::ServerConfig Config;
        std::shared_ptr<const Prism::Account::AcctBind> Record;
    };

    /** @brief 提供账户目录认证测试的客户端流和密钥。 */
    struct DirectoryClientCase final
    {
        MemStream ClientMemory;
        std::array<std::uint8_t, 16> Psk;
    };

    auto RunDirectoryServer(DirectoryServerCase Case)
        -> Net::awaitable<void>
    {
        auto Accepted = co_await SS2022::Accept(Case.Server, Case.Config);
        EXPECT_TRUE(Accepted);
        if (!Accepted)
        {
            co_return;
        }
        const auto& Request = Accepted->Request;
        auto Connection = std::move(Accepted->Connection);
        if (Connection)
        {
            auto Lease = Connection->TakeAuthLease();
            EXPECT_EQ(Connection->AccountId(), Prism::AccountId{7401});
            EXPECT_TRUE(Lease);
            EXPECT_EQ(Case.Record->Runtime()->ActiveConnections(), 1U);
            Lease.Release();
            Lease.Release();
            EXPECT_EQ(Case.Record->Runtime()->ActiveConnections(), 0U);
            (void)Connection->Close();
        }
        (void)Request;
    }

    auto RunDirectoryPskAuth(DirectoryServerCase ServerCase, DirectoryClientCase ClientCase)
        -> Net::awaitable<void>
    {
        auto Task = SpawnEager(ServerCase.Server->Executor(), RunDirectoryServer(ServerCase));
        std::exception_ptr Failure;
        SS2022::ClientConfig Config;
        Config.Psk = ClientCase.Psk;
        auto ClientTransport = std::make_shared<MemStream>(std::move(ClientCase.ClientMemory));
        SS2022::SharedConn Connection;
        TypedFailure ConnectFailure{};
        try
        {
            auto Result = co_await SS2022::Connect(
                ClientTransport, Config, MakeAddress(SS2022::AddressType::Domain, "account.test", 443));
            if (Result)
            {
                Connection = std::move(*Result);
            }
            else
            {
                ConnectFailure = Result.error();
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
            (void)ClientTransport->Close();
        }
        EXPECT_FALSE(ConnectFailure.Failed());
        if (Connection)
        {
            (void)Connection->Close();
        }
        (void)ServerCase.Server->Close();
        const auto TaskFailure = co_await AwaitEager(std::move(Task));
        if (!Failure)
        {
            Failure = TaskFailure;
        }
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /** @brief 持有分块边界测试的双方内存流。 */
    struct ChunkBoundaryStreams final
    {
        MemStream Client;
        MemStream Server;
    };

    auto RunChunkBoundaryServer(const std::shared_ptr<MemStream>& Server, std::array<std::uint8_t, 16> Psk)
        -> Net::awaitable<void>
    {
        SS2022::ServerConfig Config;
        Config.Psk = Psk;
        auto Accepted = co_await SS2022::Accept(Server, Config);
        EXPECT_TRUE(Accepted);
        if (!Accepted)
        {
            co_return;
        }
        const auto& Request = Accepted->Request;
        auto Connection = std::move(Accepted->Connection);
        if (Connection)
        {
            std::array<std::byte, 64> Buffer{};
            const auto Read = co_await Connection->ReadSome(Buffer);
            EXPECT_EQ(Read.Bytes, 0U);
            EXPECT_EQ(Read.Failure.Code, FaultCode::Eof);
            (void)Connection->Close();
        }
        (void)Request;
    }

    auto RunClientCloseAtChunkBoundary(ChunkBoundaryStreams Streams, std::array<std::uint8_t, 16> Psk)
        -> Net::awaitable<void>
    {
        auto Server = std::make_shared<MemStream>(std::move(Streams.Server));
        auto Task = SpawnEager(Server->Executor(), RunChunkBoundaryServer(Server, Psk));
        std::exception_ptr Failure;
        SS2022::ClientConfig Config;
        Config.Psk = Psk;
        auto ClientTransport = std::make_shared<MemStream>(std::move(Streams.Client));
        SS2022::SharedConn Connection;
        TypedFailure ConnectFailure{};
        try
        {
            auto Result = co_await SS2022::Connect(
                ClientTransport, Config, MakeAddress(SS2022::AddressType::Domain, "example.com", 443));
            if (Result)
            {
                Connection = std::move(*Result);
            }
            else
            {
                ConnectFailure = Result.error();
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
            ClientTransport->Close();
        }
        EXPECT_FALSE(ConnectFailure.Failed());
        EXPECT_NE(Connection, nullptr);
        if (Connection)
        {
            Connection->Close();
        }
        const auto TaskFailure = co_await AwaitEager(std::move(Task));
        (void)Server->Close();
        if (!Failure)
        {
            Failure = TaskFailure;
        }
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    [[nodiscard]] auto MakePsk(const std::uint8_t Value)
        -> std::array<std::uint8_t, 16>
    {
        std::array<std::uint8_t, 16> Psk{};
        Psk.fill(Value);
        return Psk;
    }

    [[nodiscard]] auto MakeIncompleteVariableRequest(const std::array<std::uint8_t, 16>& Psk)
        -> std::vector<std::uint8_t>
    {
        constexpr std::array<std::uint8_t, 16> Salt{0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
                                                    0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0};
        const std::vector<std::uint8_t> Variable{static_cast<std::uint8_t>(SS2022::AddressType::Ipv4)};
        const auto TimeSec =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                           std::chrono::system_clock::now().time_since_epoch())
                                           .count());
        const auto Key = SS2022::SessionKey(Psk, Salt, 16);
        SS2022::ChunkCodec Codec(Key);
        const auto FixedWire = Codec.SealRaw(SS2022::ParseFixedHeader(
            SS2022::HeaderTypeClient, TimeSec, static_cast<std::uint16_t>(Variable.size())));
        const auto VariableWire = Codec.SealRaw(Variable);

        std::vector<std::uint8_t> Wire;
        Wire.reserve(Salt.size() + FixedWire.size() + VariableWire.size());
        Wire.insert(Wire.end(), Salt.begin(), Salt.end());
        Wire.insert(Wire.end(), FixedWire.begin(), FixedWire.end());
        Wire.insert(Wire.end(), VariableWire.begin(), VariableWire.end());
        return Wire;
    }

    auto OpenMockServer(const std::shared_ptr<Prism::MockTrans>& Raw,
                        const std::array<std::uint8_t, 16>& Psk)
        -> Net::awaitable<SS2022::SharedConn>
    {
        const auto Wire = Prism::Testing::Ss2022Wire::Make(Psk);
        std::vector<std::uint8_t> Input;
        Input.reserve(Wire.size());
        for (const auto Byte : Wire)
            Input.push_back(std::to_integer<std::uint8_t>(Byte));
        Raw->InjectRead(std::move(Input));
        SS2022::ServerConfig Config;
        Config.Psk = Psk;
        auto Accepted = co_await SS2022::Accept(Raw, Config);
        EXPECT_TRUE(Accepted);
        if (!Accepted)
        {
            co_return SS2022::SharedConn{};
        }
        co_return std::move(Accepted->Connection);
    }

    auto RunNativeReadFailure(const std::shared_ptr<Prism::MockTrans>& Raw)
        -> Net::awaitable<void>
    {
        auto Connection = co_await OpenMockServer(Raw, MakePsk(0x68));
        if (!Connection)
        {
            ADD_FAILURE() << "有效 SS2022 握手没有建立服务端连接";
            co_return;
        }
        const auto Native = std::make_error_code(std::errc::connection_reset);
        Raw->InjectRead({0xAB});
        Raw->SetReadError(Native);
        Raw->ReadErrorBytes = 1;
        std::array<std::byte, 32> Buffer{};
        const auto Read = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(Read.Bytes, 0U);
        EXPECT_EQ(Read.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Read.Failure.Native, Native);
        const auto Reads = Raw->ReadsDone;
        const auto Retry = co_await Connection->ReadSome(Buffer);
        EXPECT_EQ(Retry.Failure.Code, Read.Failure.Code);
        EXPECT_EQ(Retry.Failure.Native, Native);
        EXPECT_EQ(Raw->ReadsDone, Reads);
        (void)Connection->Close();
    }

    auto RunNativeWriteFailure(const std::shared_ptr<Prism::MockTrans>& Raw)
        -> Net::awaitable<void>
    {
        auto Connection = co_await OpenMockServer(Raw, MakePsk(0x69));
        if (!Connection)
        {
            ADD_FAILURE() << "有效 SS2022 握手没有建立服务端连接";
            co_return;
        }
        const auto Native = std::make_error_code(std::errc::connection_reset);
        Raw->SetWriteError(Native);
        Raw->WriteErrorBytes = 1;
        const std::array<std::byte, 8> Payload{};
        const auto Write = co_await Connection->WriteSome(Payload);
        EXPECT_EQ(Write.Bytes, 0U);
        EXPECT_EQ(Write.Failure.Code, Prism::Fault::Code::ConnectionReset);
        EXPECT_EQ(Write.Failure.Native, Native);
        const auto Written = Raw->Written.size();
        const auto Retry = co_await Connection->WriteSome(Payload);
        EXPECT_EQ(Retry.Failure.Code, Write.Failure.Code);
        EXPECT_EQ(Retry.Failure.Native, Write.Failure.Native);
        EXPECT_EQ(Retry.Bytes, 0U);
        EXPECT_EQ(Raw->Written.size(), Written);
        (void)Connection->Close();
    }

    auto RunOverreportedRead(const std::shared_ptr<Prism::MockTrans>& Raw)
        -> Net::awaitable<void>
    {
        const auto Psk = MakePsk(0x63);
        auto Connection =
            std::make_shared<SS2022::Conn<>>(SS2022::ConnOpts{.Executor = Raw->Executor(), .Psk = Psk});
        const auto Handshake = co_await Connection->ReadHandshake(Raw);
        EXPECT_FALSE(Handshake);
        if (!Handshake)
        {
            EXPECT_EQ(Handshake.error().Code, FaultCode::InvalidArgument);
        }
        EXPECT_EQ(Raw->ReadsDone, 1U);
        EXPECT_TRUE(Connection->Close());
        const auto Activity = Connection->Activity();
        EXPECT_TRUE(co_await Activity->Drain());
        EXPECT_TRUE(Activity->IsRetired());
    }

    auto RunOverreportedWrite(const std::shared_ptr<Prism::MockTrans>& Raw)
        -> Net::awaitable<void>
    {
        const auto Psk = MakePsk(0x63);
        auto Connection =
            std::make_shared<SS2022::Conn<>>(SS2022::ConnOpts{.Executor = Raw->Executor(), .Psk = Psk});
        const auto HandshakeFailure = co_await Connection->WriteHandshake(
            Raw, MakeAddress(SS2022::AddressType::Domain, "example.com", 443));
        EXPECT_EQ(HandshakeFailure.Code, FaultCode::InvalidArgument);
        EXPECT_EQ(Raw->ReadsDone, 0U);
        EXPECT_TRUE(Connection->Close());
        const auto Activity = Connection->Activity();
        EXPECT_TRUE(co_await Activity->Drain());
        EXPECT_TRUE(Activity->IsRetired());
    }

    TEST(Ss2022ConnErrorMatrix, BadPassword)
    {
        Net::io_context IoContext;
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        auto Server = std::make_shared<MemStream>(std::move(ServerMemory));
        SS2022::ServerConfig Config;
        Config.Psk.fill(0x31);
        RunCoroutine(IoContext, RunBadPassword(BadPasswordCase{Server, Config, std::move(ClientMemory)}));
    }

    TEST(Ss2022ConnErrorMatrix, DirectoryPskAuthTransfersAccountLease)
    {
        Net::io_context IoContext;
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        const auto Psk = std::array<std::uint8_t, 16>{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                                                      0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30};
        const std::string PskBytes(reinterpret_cast<const char*>(Psk.data()), Psk.size());
        auto Directory = Prism::Testing::ProviderAccount(Prism::Account::Credential::Psk(PskBytes),
                                                         Prism::AccountId{7401}, {.MaxConnections = 1});
        const auto Record = Directory->Store->FindById(Prism::AccountId{7401});
        ASSERT_TRUE(Record);
        auto Authenticator = Directory->Authenticator;
        auto Server = std::make_shared<MemStream>(std::move(ServerMemory));
        SS2022::ServerConfig Config;
        Config.Psk = Psk;
        Config.Authenticator = Authenticator;
        RunCoroutine(IoContext,
                     RunDirectoryPskAuth(DirectoryServerCase{Server, Config, Record},
                                         DirectoryClientCase{std::move(ClientMemory), Psk}));
    }

    TEST(Ss2022ConnErrorMatrix, ClientCloseAtChunkBoundaryIsCleanEof)
    {
        Net::io_context IoContext;
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        RunCoroutine(
            IoContext,
            RunClientCloseAtChunkBoundary(
                ChunkBoundaryStreams{std::move(ClientMemory), std::move(ServerMemory)}, MakePsk(0x51)));
    }

    TEST(Ss2022ConnErrorMatrix, TruncatedHeader)
    {
        {
            Net::io_context IoContext;
            auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
            RunCoroutine(
                IoContext,
                RunServerError(ServerErrorStreams{std::move(ServerMemory),
                                                  std::make_shared<MemStream>(std::move(ClientMemory))},
                               ServerErrorCase{MakePsk(0x62), {0x01, 0x02, 0x03, 0x04}, FaultCode::Eof}));
        }
        {
            Net::io_context IoContext;
            auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
            const auto Psk = MakePsk(0x64);
            RunCoroutine(
                IoContext,
                RunServerError(
                    ServerErrorStreams{std::move(ServerMemory),
                                       std::make_shared<MemStream>(std::move(ClientMemory))},
                    ServerErrorCase{Psk, MakeIncompleteVariableRequest(Psk), FaultCode::BadMessage}));
        }
    }

    TEST(Ss2022ConnErrorMatrix, RejectsRequestWithoutPayloadOrPadding)
    {
        Net::io_context IoContext;
        auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
        const auto Psk = MakePsk(0x65);
        SS2022::Message Request;
        Request.dst = SS2022::Address{SS2022::AddressType::Domain, "empty.example", 443};
        std::array<std::uint8_t, 16> Salt{};
        Salt.fill(0x53);
        const auto Now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                                        std::chrono::system_clock::now().time_since_epoch())
                                                        .count());
        auto Wire = Prism::Testing::Ss2022Wire::Build(Psk, Request, {Salt, Now, 0});
        ASSERT_FALSE(Wire.empty());
        RunCoroutine(IoContext,
                     RunServerError(ServerErrorStreams{std::move(ServerMemory),
                                                       std::make_shared<MemStream>(std::move(ClientMemory))},
                                    ServerErrorCase{Psk, std::move(Wire), FaultCode::BadMessage}));
    }

    TEST(Ss2022ConnErrorMatrix, RejectsTimestampsBeyondThirtySeconds)
    {
        const auto Now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                                        std::chrono::system_clock::now().time_since_epoch())
                                                        .count());
        const std::array<std::uint64_t, 2> Timestamps{Now - 60U, Now + 60U};
        for (const auto Timestamp : Timestamps)
        {
            Net::io_context IoContext;
            const auto Psk = MakePsk(0x66);
            SS2022::Message Request;
            Request.dst = SS2022::Address{SS2022::AddressType::Domain, "time.example", 443};
            Request.InitialPayload = "payload";
            std::array<std::uint8_t, 16> Salt{};
            Salt.fill(static_cast<std::uint8_t>(Timestamp & 0xFFU));
            auto Wire = Prism::Testing::Ss2022Wire::Build(Psk, Request, {Salt, Timestamp, 0});
            ASSERT_FALSE(Wire.empty());
            auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
            Raw->InjectRead(std::move(Wire));
            SS2022::ServerConfig Config;
            Config.Psk = Psk;
            RunCoroutine(IoContext, RunExpectedServer(Raw, Config, FaultCode::AuthFailed));
        }
    }

    TEST(Ss2022ConnErrorMatrix, EnforcesNarrowAndMaximumTimestampWindows)
    {
        const auto Now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                                        std::chrono::system_clock::now().time_since_epoch())
                                                        .count());
        const std::array Cases{
            std::pair{Now - 60U, std::uint64_t{90U}},
            std::pair{Now + 60U, std::uint64_t{90U}},
            std::pair{Now - 20U, std::uint64_t{10U}},
        };
        for (const auto& [Timestamp, Window] : Cases)
        {
            Net::io_context IoContext;
            const auto Psk = MakePsk(0x67);
            SS2022::Message Request;
            Request.dst = SS2022::Address{SS2022::AddressType::Domain, "time.example", 443};
            Request.InitialPayload = "payload";
            std::array<std::uint8_t, 16> Salt{};
            Salt.fill(static_cast<std::uint8_t>(Timestamp & 0xFFU));
            auto Wire = Prism::Testing::Ss2022Wire::Build(Psk, Request, {Salt, Timestamp, 0});
            ASSERT_FALSE(Wire.empty());
            auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
            Raw->InjectRead(std::move(Wire));
            SS2022::ServerConfig Config;
            Config.Psk = Psk;
            Config.TimeWindow = Window;
            RunCoroutine(IoContext, RunExpectedServer(Raw, Config, FaultCode::AuthFailed));
        }
    }

    TEST(Ss2022ConnErrorMatrix, RejectsOverreportedRead)
    {
        Net::io_context IoContext;
        auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        Raw->OverreportRead = true;
        RunCoroutine(IoContext, RunOverreportedRead(Raw));
    }

    TEST(Ss2022ConnErrorMatrix, RejectsOverreportedWrite)
    {
        Net::io_context IoContext;
        auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        Raw->OverreportWrite = true;
        Raw->EofOnDrain = true;
        RunCoroutine(IoContext, RunOverreportedWrite(Raw));
    }

    TEST(Ss2022ConnErrorMatrix, ReadPreservesNativeFailure)
    {
        Net::io_context IoContext;
        auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        RunCoroutine(IoContext, RunNativeReadFailure(Raw));
    }

    TEST(Ss2022ConnErrorMatrix, WritePreservesNativeFailureAndPoisonsCipherDirection)
    {
        Net::io_context IoContext;
        auto Raw = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        RunCoroutine(IoContext, RunNativeWriteFailure(Raw));
    }
} // namespace
