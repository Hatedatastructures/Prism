/** @file AcctIdTest.cpp @brief 真实账户数据报观察与失败隔离。 */
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Protocols/Proxy/Vless/Admission.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <expected>
#include <fstream>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Ingress/DiagEnv.hpp>
#include <TestSupport/Prism/Ingress/ProtocolIngress.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;
    using DatagramRunResult = std::expected<void, Prism::Fault::Failure>;
    using Done = Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure)>;

    template <typename Outcome>
    auto ErrorCodeOrZero(const Outcome& Value)
        -> int
    {
        if (Value)
        {
            return 0;
        }
        return static_cast<int>(Value.error().Code);
    }

    /**
     * @brief 用真实有界字节池组装协议接入输入。
     * @param Inbound 由测试协程移交的入站传输 owner。
     * @param Metadata 本用例的请求元数据快照。
     * @return 按值移交的完整接入输入。
     */
    [[nodiscard]] auto MakeStreamAcceptInput(Prism::SharedIoTransport Inbound,
        Prism::Contract::RequestMetadata Metadata)
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), std::move(Metadata),
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8})};
    }

    /** @brief 记录流量事件，并按测试配置标记观察失败。 */
    class Traffic final : public Prism::Foundation::FlowSink
    {
    public:
        /**
         * @brief 创建记录流量事件的测试接收器。
         * @param Throw 是否设置观察失败标志；此测试桩不会抛出异常。
         */
        explicit Traffic(bool Throw) : Throw_(Throw)
        {
        }

        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            ++Calls;
            if (EventCount < Events.size())
            {
                Events[EventCount++] = Event;
            }
            if (Event.Kind == Prism::Foundation::TrafficEventKind::Bytes)
            {
                ++ByteEvents;
                Uploaded += Event.Up;
                Downloaded += Event.Down;
            }
            else if (Event.Kind == Prism::Foundation::TrafficEventKind::Completed)
            {
                ++CompletedEvents;
            }
            if (Throw_)
            {
                ObservationFailure = true;
            }
        }

        auto Retire(Prism::Foundation::TrafficRetirement Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            (void)Owner;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        int Calls{0};
        int ByteEvents{0};
        int CompletedEvents{0};
        std::array<Prism::Foundation::TrafficEvent, 3> Events{};
        std::size_t EventCount{0};
        std::size_t Uploaded{0};
        std::size_t Downloaded{0};
        bool ObservationFailure{false};

    private:
        bool Throw_;
    };

    /** @brief 保存账户数据报用例的接入状态和完成通道。 */
    struct AccountRun final
    {
        std::shared_ptr<Prism::Vless::Ingress> Factory;
        std::shared_ptr<Prism::Contract::DatagramSession> Owner;
        Prism::SharedIoTransport Inbound;
        std::shared_ptr<const Prism::Account::AccountBinding> Record;
        std::shared_ptr<Done> Completion;
        Prism::AccountId Account{};
        std::size_t ConnectionsDuringRun{0};
    };

    /**
     * @brief 接入认证载体并运行数据报会话。
     * @param State 共享持有的账户测试状态。
     * @param Carrier 移交的入站载体。
     * @return 等待接入和会话运行结束，返回结果。
     */
    auto RunOwner(std::shared_ptr<AccountRun> State, Prism::SharedIoTransport Carrier)
        -> Net::awaitable<DatagramRunResult>
    {
        Prism::Contract::RequestMetadata Metadata;
        Metadata.SourceIp = "127.0.0.1";
        auto Input = MakeStreamAcceptInput(std::move(Carrier), std::move(Metadata));
        auto Accepted = co_await State->Factory->Accept(std::move(Input));
        if (!Accepted)
            co_return std::unexpected(Accepted.error());
        State->Inbound = Accepted->Transport();
        State->Account = Accepted->AccountId;
        State->ConnectionsDuringRun = State->Record->Runtime()->ActiveConnections();
        if (!Accepted->Datagram())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        State->Owner = Accepted->Datagram()->Session;
        co_return co_await State->Owner->Run();
    }

    /**
     * @brief 接收并回送一个数据报。
     * @param Socket 借用的回环 socket 句柄，须保持至协程结束。
     * @return 等待接收和回送结束。
     */
    auto EchoOnce(const std::shared_ptr<Udp::socket>& Socket)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 16> Buffer{};
        Udp::endpoint Peer;
        const auto Size = co_await Socket->async_receive_from(Net::buffer(Buffer), Peer, Net::use_awaitable);
        co_await Socket->async_send_to(Net::buffer(Buffer.data(), Size), Peer, Net::use_awaitable);
    }

    [[nodiscard]] auto CompletionFailure(std::exception_ptr Exception, const DatagramRunResult& Result)
        -> Prism::Fault::Failure
    {
        if (Exception)
        {
            return Prism::Fault::Failure{Prism::Fault::Code::IoError};
        }
        if (!Result)
        {
            return Result.error();
        }
        return {};
    }

    /** @brief 组装真实账户、回环数据报服务和流量观察。 */
    class AccountScenario final
    {
    public:
        /**
         * @brief 创建账户数据报测试场景。
         * @param ThrowObservation 是否在观察事件时设置测试失败标志。
         */
        explicit AccountScenario(bool ThrowObservation)
            : Environment("account-datagram"), Sink(std::make_shared<Traffic>(ThrowObservation)),
              ThrowObservation_(ThrowObservation)
        {
            Prepare();
        }

        /**
         * @brief 安装测试诊断环境。
         * @return 安装成功时返回 true，否则返回 false。
         */
        auto Install()
            -> bool
        {
            return Environment.Install().has_value();
        }

        /**
         * @brief 运行认证接入、数据报往返和资源排空。
         * @return 等待场景操作结束。
         */
        auto Run()
            -> Net::awaitable<void>
        {
            Net::co_spawn(Io, EchoOnce(Echo), [](std::exception_ptr Error) { EXPECT_FALSE(Error); });
            Net::co_spawn(Io, RunOwner(State, std::move(Server)),
                [Value = State](std::exception_ptr Exception, DatagramRunResult Result)
                {
                    const auto Failure = CompletionFailure(Exception, Result);
                    (void)Value->Completion->try_send(boost::system::error_code{}, Failure);
                });
            Prism::Vless::ClientConfig ClientConfig;
            ClientConfig.uuid = Config.uuid;
            auto ConnectResult = co_await Prism::Vless::Connect(Prism::Vless::ConnectParameters{Client,
                ClientConfig, {Prism::Vless::AddressType::Domain, "x", 53}, Prism::Vless::Command::Udp});
            EXPECT_TRUE(ConnectResult);
            if (ConnectResult)
                EXPECT_TRUE(*ConnectResult);
            if (!ConnectResult || !*ConnectResult)
            {
                ADD_FAILURE() << "authenticated association was not created";
                State->Factory->Close();
                const auto Retired = co_await State->Factory->Drain();
                EXPECT_TRUE(Retired);
                EXPECT_TRUE(State->Factory->IsRetired());
                co_return;
            }
            auto Connection = std::move(*ConnectResult);
            const std::array<std::uint8_t, 6> Wire{0, 4, 'a', 'c', 'c', 't'};
            const auto WriteResult = co_await Connection->WriteExact(std::as_bytes(std::span(Wire)));
            EXPECT_FALSE(WriteResult.Failure.Failed());
            EXPECT_EQ(WriteResult.Bytes, Wire.size());
            const auto HalfClose = co_await Connection->WriteShutdown();
            EXPECT_TRUE(HalfClose);
            std::array<std::uint8_t, 32> Response{};
            const auto ReadFailed = co_await Connection->ReadExact(std::span(Response).first(6));
            EXPECT_FALSE(ReadFailed);
            EXPECT_EQ(std::string(Response.begin() + 2, Response.begin() + 6), "acct");
            const auto Result = co_await State->Completion->async_receive(Net::use_awaitable);
            EXPECT_EQ(Result.Code, Prism::Fault::Code::Success);

            State->Owner->Close();
            const auto OwnerRetired = co_await State->Owner->Activity()->Drain();
            EXPECT_TRUE(OwnerRetired) << ErrorCodeOrZero(OwnerRetired);
            State->Factory->Close();
            const auto Retired = co_await State->Factory->Drain();
            EXPECT_TRUE(Retired) << ErrorCodeOrZero(Retired);
            EXPECT_TRUE(State->Factory->IsRetired());
            EXPECT_FALSE(State->Inbound->NextLayer()->IsOpen());
            Client->Close();
            Echo->close();
        }

        /** @brief 检查账户、流量事件、租约和诊断记录。 */
        auto Check()
            -> void
        {
            EXPECT_EQ(State->Account, Prism::AccountId{901});
            EXPECT_EQ(State->ConnectionsDuringRun, 1U);
            EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
            ASSERT_EQ(Sink->Calls, 3);
            ASSERT_EQ(Sink->EventCount, 3U);
            EXPECT_EQ(Sink->ByteEvents, 2);
            EXPECT_EQ(Sink->CompletedEvents, 1);
            EXPECT_EQ(Sink->Uploaded, 4U);
            EXPECT_EQ(Sink->Downloaded, 4U);
            const auto& Identity = Sink->Events[0];
            std::size_t CompletedIndex = Sink->EventCount;
            for (std::size_t Index = 0; Index < Sink->EventCount; ++Index)
            {
                const auto& Event = Sink->Events[Index];
                EXPECT_EQ(Event.Account, Prism::AccountId{901});
                EXPECT_EQ(Event.Generation, Identity.Generation);
                EXPECT_EQ(Event.Worker, Identity.Worker);
                EXPECT_EQ(Event.Session, Identity.Session);
                EXPECT_EQ(Event.Stream, Identity.Stream);
                EXPECT_EQ(Event.Task, Identity.Task);
                if (Event.Kind == Prism::Foundation::TrafficEventKind::Completed)
                {
                    CompletedIndex = Index;
                }
            }
            ASSERT_LT(CompletedIndex, Sink->EventCount);
            EXPECT_EQ(Sink->Events[CompletedIndex].Up, 0U);
            EXPECT_EQ(Sink->Events[CompletedIndex].Down, 0U);
            EXPECT_EQ(Sink->ObservationFailure, ThrowObservation_);
            EXPECT_EQ(Environment.Runtime().Shutdown().Status, Prism::Diagnose::SubmissionStatus::Closed);
            std::ifstream Input(Environment.Configuration().Logging.Directory /
                    Environment.Configuration().Logging.FileName,
                std::ios::binary);
            const std::string Contents{std::istreambuf_iterator<char>{Input},
                std::istreambuf_iterator<char>{}};
            const auto Request = Contents.find("Request SourceIp=127.0.0.1 Target=x:53 User=901");
            EXPECT_NE(Request, std::string::npos) << Contents;
            auto SearchStart = std::size_t{0};
            if (Request != std::string::npos)
            {
                SearchStart = Request + 1U;
            }
            EXPECT_EQ(Contents.find("Request SourceIp=", SearchStart), std::string::npos);
            EXPECT_EQ(Contents.find("000102030405060708090a0b0c0d0e0f"), std::string::npos);
        }

        Net::io_context Io;

    private:
        auto Prepare()
            -> void
        {
            Environment.Configuration().Mode = Prism::Diagnose::RenderMode::Structured;
            Environment.Configuration().Logging.Level = Prism::Diagnose::LogLevel::Info;
            Directory = Prism::Testing::ProviderAccount(
                Prism::Account::Credential::Uuid(
                    {std::byte{0}, std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5},
                        std::byte{6}, std::byte{7}, std::byte{8}, std::byte{9}, std::byte{10}, std::byte{11},
                        std::byte{12}, std::byte{13}, std::byte{14}, std::byte{15}}),
                Prism::AccountId{901}, {.MaxConnections = 1});
            Record = Directory->Store->FindById(Prism::AccountId{901});
            ASSERT_TRUE(Record);
            Echo = std::make_shared<Udp::socket>(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
            Prism::Contract::DatagramServices Services;
            Services.IdleTimeout = std::chrono::milliseconds(20);
            Services.Traffic = Sink;
            Services.Resolve = [Endpoint = Echo->local_endpoint()](Prism::Network::Target)
                -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>>
            { co_return Endpoint; };
            Config.uuid = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
            Config.EnableUdp = true;
            Config.AuthenticatorOwner =
                std::make_shared<Prism::DirectoryAuthenticator>(Directory->Credentials);
            State = std::make_shared<AccountRun>();
            State->Record = Record;
            State->Factory = Prism::Testing::MakeVlessIngress(Config,
                Prism::Testing::ProtocolIngressResources{Services,
                    Prism::Testing::MakeProtocolIngressUseState(), Io.get_executor()},
                Prism::Vless::IngressRoute{});
            State->Completion = std::make_shared<Done>(Io, 1);
            auto [ClientValue, ServerValue] = Prism::MakeMemoryPair(Io.get_executor());
            Client = std::make_shared<Prism::MemStream>(std::move(ClientValue));
            Server = std::make_shared<Prism::MemStream>(std::move(ServerValue));
        }

        Prism::TestSupport::DiagEnv Environment;
        std::shared_ptr<const Prism::Account::AccountBinding> Record;
        std::shared_ptr<Prism::Testing::ProvAcct> Directory;
        std::shared_ptr<Udp::socket> Echo;
        std::shared_ptr<Traffic> Sink;
        Prism::Vless::ServerConfig Config;
        std::shared_ptr<AccountRun> State;
        std::shared_ptr<Prism::MemStream> Client;
        std::shared_ptr<Prism::MemStream> Server;
        bool ThrowObservation_{false};
    };

    /**
     * @brief 驱动账户和流量观察测试。
     * @param ThrowObservation 是否设置测试观察失败标志。
     */
    auto CheckAccountObservation(bool ThrowObservation)
        -> void
    {
        AccountScenario Scenario(ThrowObservation);
        ASSERT_TRUE(Scenario.Install());
        Prism::Testing::RunCoro(Scenario.Io,
            [&Scenario]() -> Net::awaitable<void> { co_await Scenario.Run(); });
        Scenario.Check();
    }

    TEST(CanonicalAccountDatagram, EmptyDisplayIdentityUsesActualAccountId)
    {
        CheckAccountObservation(false);
    }

    TEST(CanonicalAccountDatagram, ThrowingObservationPreservesPayloadAndLeaseRelease)
    {
        CheckAccountObservation(true);
    }
} // namespace
