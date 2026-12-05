/**
 * @file StartLife.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include "../Startup/StartHelp.hpp"
#include "../Storage/StorageFix.hpp"

#include <Prism/Application/Startup/Detail/BoundSvc.hpp>
#include <Prism/Application/Startup/Detail/Operations.hpp>
#include <Prism/Application/Storage/Detail/Lifecycle.hpp>
#include <Prism/Operations/Routes/BootJson.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <system_error>
#include <utility>

namespace
{
    /** @brief 为启动测试创建 Web 目录，并在销毁时尝试清理已创建的目录。 */
    class TemporaryWebDirectory final
    {
    public:
        explicit TemporaryWebDirectory(const std::filesystem::path& ConfigurationPath)
            : Path_(ConfigurationPath.parent_path() / (ConfigurationPath.stem().string() + "-web"))
        {
        }

        ~TemporaryWebDirectory()
        {
            if (Created_)
            {
                std::error_code Error;
                std::filesystem::remove_all(Path_, Error);
            }
        }

        TemporaryWebDirectory(const TemporaryWebDirectory&) = delete;

        auto operator=(const TemporaryWebDirectory&)
            -> TemporaryWebDirectory& = delete;

        [[nodiscard]] auto Path() const
            -> const std::filesystem::path&
        {
            return Path_;
        }

        [[nodiscard]] auto RelativeEmptyChild() const
            -> std::filesystem::path
        {
            return Path_.filename() / "empty";
        }

        [[nodiscard]] auto CreateInvalidCatalog() const
            -> bool
        {
            std::error_code Error;
            Created_ = std::filesystem::create_directory(Path_, Error);
            if (Error || !Created_)
            {
                return false;
            }
            std::ofstream File(Path_ / "catalog.json", std::ios::binary);
            File << "invalid catalog";
            File.flush();
            return static_cast<bool>(File);
        }

        [[nodiscard]] auto CreateEmptyChild() const
            -> bool
        {
            if (!Created_)
            {
                return false;
            }
            std::error_code Error;
            return std::filesystem::create_directory(Path_ / "empty", Error) && !Error;
        }

    private:
        std::filesystem::path Path_;
        mutable bool Created_{false};
    };

    /**
     * @brief 轮询应用运行线程，直到其返回或达到次数上限。
     * @param Io 借用的事件循环，须保持有效至等待结束。
     * @param RunReturned 运行线程返回标志，须保持有效至等待结束。
     * @param[out] WaitFinished 循环正常结束时置为 true；须保持有效至等待结束。
     * @return 等待运行线程返回或最多一百次轮询结束。
     * @details 每次未观察到返回时设置两毫秒定时器。
     */
    auto WaitForApplicationRun(Net::io_context& Io, const std::atomic<bool>& RunReturned, bool& WaitFinished)
        -> Net::awaitable<void>
    {
        for (std::size_t Attempt = 0; Attempt < 100 && !RunReturned.load(std::memory_order_acquire);
             ++Attempt)
        {
            Net::steady_timer Timer(Io);
            Timer.expires_after(std::chrono::milliseconds(2));
            co_await Timer.async_wait(Net::use_awaitable);
        }
        WaitFinished = true;
    }
    /** @brief 保存启动接口返回的实例标识和进程代次。 */
    struct ObservedBootstrap final
    {
        std::string InstanceKey;
        std::string Incarnation;
    };

    [[nodiscard]] auto ReadApplicationBootstrap(const std::filesystem::path& Path)
        -> std::optional<ObservedBootstrap>
    {
        Prism::Application::App Application(MakeOptions(Path));
        const auto Started = Application.Start();
        if (!Started)
            return std::nullopt;
        if (Started->OperationsPort == 0U)
        {
            Application.Stop();
            (void)Application.Run();
            return std::nullopt;
        }
        Net::io_context Io;
        Tcp::socket Socket(Io);
        boost::system::error_code Error;
        Socket.connect(Tcp::endpoint(Net::ip::address_v4::loopback(), Started->OperationsPort), Error);
        std::string Response;
        const bool RequestSent = !Error &&
            WriteBytes(Socket,
                       "GET /Operations/Bootstrap HTTP/1.1\r\nHost: 127.0.0.1:" +
                           std::to_string(Started->OperationsPort) + "\r\nConnection: close\r\n\r\n");
        if (RequestSent)
            Response = ReadHttpResponse(Socket);
        Socket.close(Error);
        Application.Stop();
        if (Application.Run() != 0)
            return std::nullopt;
        if (!Response.starts_with("HTTP/1.1 200"))
            return std::nullopt;
        const auto Body = Response.find("\r\n\r\n");
        if (Body == std::string::npos)
            return std::nullopt;
        glz::generic Document;
        if (glz::read_json(Document, Response.substr(Body + 4U)))
            return std::nullopt;
        const auto Instance = FindStructuredString(Document, "instance_key");
        const auto Incarnation = FindStructuredString(Document, "process_incarnation");
        const bool HasValidFields = !Instance.empty() && Incarnation.size() == 32U &&
            FindStructuredString(Document, "command_token").size() == 64U;
        if (!HasValidFields)
            return std::nullopt;
        return ObservedBootstrap{std::string(Instance), std::string(Incarnation)};
    }

    [[nodiscard]] auto SeedInstanceKey(const std::filesystem::path& Directory)
        -> std::optional<std::string>
    {
        auto Opened = Prism::Application::StorageLifecycle::Detail::RunBlocking(
            Prism::Application::Storage::StoreRun::Open({Directory, {}}));
        if (!Opened)
            return std::nullopt;
        const auto Key = (*Opened)->InstanceKey();
        if (!Prism::Application::StorageLifecycle::Detail::ShutdownAndJoin(*Opened))
            return std::nullopt;
        return Key;
    }

    [[nodiscard]] auto RemoveStorageField(const std::filesystem::path& Path)
        -> bool
    {
        std::ifstream Input(Path, std::ios::binary);
        std::string Text((std::istreambuf_iterator<char>(Input)), std::istreambuf_iterator<char>());
        Input.close();
        constexpr std::string_view Field = R"("Storage": {"Directory": "", "HistoryMaxBytes": 4194304},)";
        const auto Position = Text.find(Field);
        if (Position == std::string::npos)
            return false;
        Text.erase(Position, Field.size());
        std::ofstream Output(Path, std::ios::binary | std::ios::trunc);
        return static_cast<bool>(Output << Text);
    }
}

TEST(PrismApplication, WebDirectoryIsOptionalAndConfigurableAtStartup)
{
    {
        TemporaryConfiguration Configuration(
            FindFreePort(),
            ConfigurationShape{.OperationsPort = FindFreePort(), .OperationsWebDirectoryJson = "null"});
        TemporaryWebDirectory WebDirectory(Configuration.Path());
        auto Options = MakeOptions(Configuration.Path());
        Options.OperationsWebDirectory = WebDirectory.Path() / "missing";
        Prism::Application::App Application(std::move(Options));

        const auto Started = Application.Start();

        ASSERT_TRUE(Started.has_value()) << "missing optional web directory blocked startup";
        Application.Stop();
        EXPECT_EQ(Application.Run(), 0);
    }
    {
        TemporaryConfiguration Configuration(
            FindFreePort(),
            ConfigurationShape{.OperationsPort = FindFreePort(), .OperationsWebDirectoryJson = "null"});
        TemporaryWebDirectory WebDirectory(Configuration.Path());
        ASSERT_TRUE(WebDirectory.CreateInvalidCatalog());
        auto Options = MakeOptions(Configuration.Path());
        Options.OperationsWebDirectory = WebDirectory.Path();
        Prism::Application::App Application(std::move(Options));

        const auto Started = Application.Start();

        ASSERT_FALSE(Started.has_value());
        EXPECT_EQ(Started.error().Code, Prism::Application::StartupErrorCode::Runtime);
        EXPECT_EQ(Started.error().Path, "Operations.Web");
    }
    {
        TemporaryConfiguration Configuration(
            FindFreePort(),
            ConfigurationShape{.OperationsPort = FindFreePort(), .OperationsWebDirectoryJson = "\"\""});
        TemporaryWebDirectory WebDirectory(Configuration.Path());
        ASSERT_TRUE(WebDirectory.CreateInvalidCatalog());
        auto Options = MakeOptions(Configuration.Path());
        Options.OperationsWebDirectory = WebDirectory.Path();
        Prism::Application::App Application(std::move(Options));

        const auto Started = Application.Start();

        ASSERT_TRUE(Started.has_value()) << "empty web directory enabled host fallback";
        Application.Stop();
        EXPECT_EQ(Application.Run(), 0);
    }
    {
        TemporaryWebDirectory WebDirectory(
            std::filesystem::temp_directory_path() /
            ("PrismApplication-" +
             std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".json"));
        ASSERT_TRUE(WebDirectory.CreateInvalidCatalog());
        ASSERT_TRUE(WebDirectory.CreateEmptyChild());
        const auto RelativeDirectory = WebDirectory.RelativeEmptyChild().generic_string();
        const auto WebDirectoryJson = std::string("\"") + RelativeDirectory + "\"";
        TemporaryConfiguration Configuration(
            FindFreePort(),
            ConfigurationShape{.OperationsPort = FindFreePort(),
                               .OperationsWebDirectoryJson = WebDirectoryJson});
        auto Options = MakeOptions(Configuration.Path());
        Options.OperationsWebDirectory = WebDirectory.Path();
        Prism::Application::App Application(std::move(Options));

        const auto Started = Application.Start();

        ASSERT_TRUE(Started.has_value()) << "missing catalog in configured directory blocked startup";
        Application.Stop();
        EXPECT_EQ(Application.Run(), 0);
    }
}
/** @brief 为启动身份测试提供隔离存储夹具。 */
class BootstrapIdentityStorage : public Prism::StorageTests::StorageFix
{
};

TEST_F(BootstrapIdentityStorage, BootstrapUsesStorageIdentity)
{
    Open("");
    const auto First =
        Prism::Application::Startup::OperationsPhase::CreateIdentity(Prism::ProcessId{7}, *Owner);
    const auto Second =
        Prism::Application::Startup::OperationsPhase::CreateIdentity(Prism::ProcessId{7}, *Owner);

    ASSERT_TRUE(First.has_value());
    ASSERT_TRUE(Second.has_value());
    EXPECT_EQ((*First)->ProcessIncarnation(), (*Second)->ProcessIncarnation());
    EXPECT_TRUE((*First)->Token() != (*Second)->Token());
    const auto Wire = Prism::Operations::HttpDetail::SerializeBootstrap(**First);
    ASSERT_TRUE(Wire);
    glz::generic Document;
    ASSERT_FALSE(glz::read_json(Document, *Wire));
    EXPECT_EQ(FindStructuredString(Document, "instance_key"), Owner->InstanceKey());
    const auto Incarnation = FindStructuredString(Document, "process_incarnation");
    EXPECT_EQ(Incarnation, Owner->Incarnation());
    ASSERT_EQ(Incarnation.size(), 32U);
    EXPECT_EQ(FindStructuredString(Document, "command_token").size(), 64U);

}

TEST_F(BootstrapIdentityStorage, RejectsStorageIncarnationThatCannotRoundTripExactly)
{
    Open("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    const auto Result =
        Prism::Application::Startup::OperationsPhase::CreateIdentity(Prism::ProcessId{7}, *Owner);
    ASSERT_FALSE(Result);
    EXPECT_EQ(Result.error().Code, Prism::Fault::Code::InvalidArgument);
}

[[nodiscard]] auto SelectStorageDirectory(const bool Explicit, const std::filesystem::path& ExplicitDirectory,
                                          const TemporaryConfiguration& Configuration)
    -> std::filesystem::path
{
    if (Explicit)
    {
        return ExplicitDirectory;
    }
    const auto& ConfigurationPath = Configuration.Path();
    return ConfigurationPath.parent_path() / "data" / ConfigurationPath.stem();
}

TEST(PrismApplication, BootstrapUsesStorageForExplicitAndDefaultConfiguration)
{
    for (const bool Explicit : {false, true})
    {
        const auto Directory = std::filesystem::temp_directory_path() /
            ("PrismBootstrapStorage-" +
             std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        const auto ExplicitDirectory = Directory.generic_string();
        ConfigurationShape Shape;
        if (Explicit)
            Shape.StorageDirectory = ExplicitDirectory;
        TemporaryConfiguration Configuration(FindFreePort(), Shape);
        if (!Explicit)
            ASSERT_TRUE(RemoveStorageField(Configuration.Path()));
        const auto StorageDirectory = SelectStorageDirectory(Explicit, Directory, Configuration);
        const auto ExpectedKey = SeedInstanceKey(StorageDirectory);
        ASSERT_TRUE(ExpectedKey);
        const auto Bootstrap = ReadApplicationBootstrap(Configuration.Path());
        ASSERT_TRUE(Bootstrap);
        EXPECT_EQ(Bootstrap->InstanceKey, *ExpectedKey);
        const auto Next = ReadApplicationBootstrap(Configuration.Path());
        ASSERT_TRUE(Next);
        EXPECT_EQ(Next->InstanceKey, Bootstrap->InstanceKey);
        EXPECT_NE(Next->Incarnation, Bootstrap->Incarnation);
    }
}

TEST(PrismApplication, SuccessfulStopReleasesBackendBeforeApplicationDestruction)
{
    TemporaryConfiguration FirstConfig(FindFreePort(), ConfigurationShape{.OperationsPort = FindFreePort()});
    Prism::Application::App First(MakeOptions(FirstConfig.Path()));
    ASSERT_TRUE(First.Start().has_value());
    First.Stop();
    ASSERT_EQ(First.Run(), 0);
    TemporaryConfiguration NextConfig(FindFreePort(), ConfigurationShape{.OperationsPort = FindFreePort()});
    Prism::Application::App Next(MakeOptions(NextConfig.Path()));
    const auto Started = Next.Start();
    ASSERT_TRUE(Started.has_value()) << Started.error().Message;
    Next.Stop();
    EXPECT_EQ(Next.Run(), 0);
}

TEST(PrismApplication, StartsAndStopsMultipleConfiguredTcpListeners)
{
    const auto FirstPort = FindFreePort();
    auto SecondPort = FindFreePort();
    while (SecondPort == FirstPort)
    {
        SecondPort = FindFreePort();
    }
    auto OperationsPort = FindFreePort();
    while (OperationsPort == FirstPort || OperationsPort == SecondPort)
    {
        OperationsPort = FindFreePort();
    }
    const auto TcpListeners = std::string("[{") +
        "\"Id\":\"tcp-socks\",\"Address\":\"127.0.0.1\",\"Port\":" + std::to_string(FirstPort) +
        ",\"Timeout\":5000},{" +
        "\"Id\":\"tcp-socks-secondary\",\"Address\":\"127.0.0.1\",\"Port\":" + std::to_string(SecondPort) +
        ",\"Timeout\":5000}]";
    TemporaryConfiguration Configuration(
        FirstPort, ConfigurationShape{.TcpListeners = TcpListeners, .OperationsPort = OperationsPort});
    Prism::Application::App Application(MakeOptions(Configuration.Path()));

    const auto Started = Application.Start();

    ASSERT_TRUE(Started.has_value()) << Started.error().Message;
    EXPECT_EQ(Started->TcpPorts, (std::vector<std::uint16_t>{FirstPort, SecondPort}));
    Application.Stop();
    EXPECT_EQ(Application.Run(), 0);
}

TEST(PrismApplication, OperationsBindFailureReleasesListenerAndBackendWhileApplicationLives)
{
    Net::io_context Io;
    Tcp::acceptor Occupied(Io);
    Occupied.open(Tcp::v4());
#if defined(_WIN32)
    const BOOL Exclusive = TRUE;
    ASSERT_EQ(::setsockopt(Occupied.native_handle(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                           reinterpret_cast<const char*>(&Exclusive), sizeof(Exclusive)),
              0);
#endif
    Occupied.bind(Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
    Occupied.listen();
    const auto TcpPort = FindFreePort();
    TemporaryConfiguration Invalid(TcpPort,
                                   ConfigurationShape{.OperationsPort = Occupied.local_endpoint().port()});
    std::ostringstream Output;
    Prism::Application::App Failed(MakeOptions(Invalid.Path(), &Output));
    const auto Rejected = Failed.Start();
    ASSERT_FALSE(Rejected.has_value());
    EXPECT_EQ(Rejected.error().Code, Prism::Application::StartupErrorCode::Bind);
    EXPECT_TRUE(Output.str().empty());
    EXPECT_FALSE(Failed.IsReady());
    TemporaryConfiguration Valid(TcpPort, ConfigurationShape{.OperationsPort = FindFreePort()});
    Prism::Application::App Next(MakeOptions(Valid.Path()));
    const auto Started = Next.Start();
    ASSERT_TRUE(Started.has_value()) << Started.error().Message;
    Next.Stop();
    EXPECT_EQ(Next.Run(), 0);
}

TEST(PrismApplication, NativeTlsConstructionFailureReleasesBackendWhileApplicationLives)
{
    TemporaryConfiguration Invalid(
        FindFreePort(),
        ConfigurationShape{
            .NativeTls =
                R"({"Enabled":true,"CertificateFile":"MissingTask2Certificate.pem","PrivateKeyFile":"MissingTask2Key.pem"})",
            .OperationsPort = FindFreePort()});
    std::ostringstream Output;
    Prism::Application::App Failed(MakeOptions(Invalid.Path(), &Output));
    const auto Rejected = Failed.Start();
    ASSERT_FALSE(Rejected.has_value());
    EXPECT_TRUE(Rejected.error().Path.starts_with("NativeTls"));
    EXPECT_TRUE(Output.str().empty());
    EXPECT_FALSE(Failed.IsReady());
    TemporaryConfiguration Valid(FindFreePort(), ConfigurationShape{.OperationsPort = FindFreePort()});
    Prism::Application::App Next(MakeOptions(Valid.Path()));
    const auto Started = Next.Start();
    ASSERT_TRUE(Started.has_value()) << Started.error().Message;
    Next.Stop();
    EXPECT_EQ(Next.Run(), 0);
}

TEST(PrismApplication, DatagramBindFailureReleasesTcpAndBackendWhileApplicationLives)
{
    Net::io_context Io;
    Net::ip::udp::socket Occupied(Io, Net::ip::udp::v4());
#if defined(_WIN32)
    const BOOL Exclusive = TRUE;
    ASSERT_EQ(::setsockopt(Occupied.native_handle(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                           reinterpret_cast<const char*>(&Exclusive), sizeof(Exclusive)),
              0);
#endif
    Occupied.bind(Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
    const auto Udp = std::string(R"([{"Id":"udp-task2","Address":"127.0.0.1","Port":)") +
        std::to_string(Occupied.local_endpoint().port()) + R"(,"Timeout":5000}])";
    const auto TcpPort = FindFreePort();
    TemporaryConfiguration Invalid(TcpPort, ConfigurationShape{.Udp = Udp, .OperationsPort = FindFreePort()});
    std::ostringstream Output;
    Prism::Application::App Failed(MakeOptions(Invalid.Path(), &Output));
    const auto Rejected = Failed.Start();
    ASSERT_FALSE(Rejected.has_value());
    EXPECT_EQ(Rejected.error().Code, Prism::Application::StartupErrorCode::Bind);
    EXPECT_EQ(Rejected.error().Path, "Listeners.Udp[0]");
    EXPECT_TRUE(Output.str().empty());
    EXPECT_FALSE(Failed.IsReady());
    Occupied.close();
    TemporaryConfiguration Valid(TcpPort, ConfigurationShape{.Udp = Udp, .OperationsPort = FindFreePort()});
    Prism::Application::App Next(MakeOptions(Valid.Path()));
    const auto Started = Next.Start();
    ASSERT_TRUE(Started.has_value()) << Started.error().Message;
    EXPECT_TRUE(Started->UdpReady);
    Next.Stop();
    EXPECT_EQ(Next.Run(), 0);
}

TEST(PrismApplication, ReadinessOutputExceptionRollsBackBoundRuntime)
{
    /** @brief 拒绝写入以触发就绪输出失败的测试流缓冲。 */
    class RejectOutput final : public std::streambuf
    {
        auto overflow(const int_type)
            -> int_type override
        {
            return traits_type::eof();
        }
    } Buffer;

    std::ostream Output(&Buffer);
    Output.exceptions(std::ios::badbit | std::ios::failbit);
    const auto TcpPort = FindFreePort();
    const auto OperationsPort = FindFreePort();
    TemporaryConfiguration Invalid(TcpPort, ConfigurationShape{.OperationsPort = OperationsPort});
    Prism::Application::App Failed(MakeOptions(Invalid.Path(), &Output));
    const auto Rejected = Failed.Start();
    ASSERT_FALSE(Rejected.has_value());
    EXPECT_EQ(Rejected.error().Code, Prism::Application::StartupErrorCode::Runtime);
    EXPECT_FALSE(Failed.IsReady());
    TemporaryConfiguration Valid(TcpPort, ConfigurationShape{.OperationsPort = OperationsPort});
    Prism::Application::App Next(MakeOptions(Valid.Path()));
    const auto Started = Next.Start();
    ASSERT_TRUE(Started.has_value()) << Started.error().Message;
    Next.Stop();
    EXPECT_EQ(Next.Run(), 0);
}

TEST(PrismApplication, RejectsInvalidConfiguration)
{
    const auto Path = std::filesystem::temp_directory_path() / "Prism-invalid.json";
    {
        std::ofstream File(Path, std::ios::binary);
        File << R"({"SchemaVersion":1})";
    }

    Prism::Application::App Application(MakeOptions(Path));
    const auto Result = Application.Start();

    EXPECT_FALSE(Result);
    ASSERT_FALSE(Application.IsReady());
    if (!Result)
    {
        EXPECT_EQ(Result.error().Code, Prism::Application::StartupErrorCode::InvalidConfiguration);
    }

    std::error_code Error;
    std::filesystem::remove(Path, Error);
}

TEST(PrismApplication, InjectsAccountSecretIntoGeneration)
{
    TemporaryConfiguration Configuration(FindFreePort(),
                                         ConfigurationShape{.Protocols = ValidVlessProtocol,
                                                            .Credential = "not-a-uuid",
                                                            .SecretRef = "application-account-secret"});

    Prism::Application::App WithoutResolver(MakeOptions(Configuration.Path()));
    const auto Missing = WithoutResolver.Start();

    ASSERT_FALSE(Missing);
    EXPECT_EQ(Missing.error().Code, Prism::Application::StartupErrorCode::InvalidConfiguration);
    EXPECT_EQ(Missing.error().Path, "Accounts[0].SecretRef");

    auto Options = MakeOptions(Configuration.Path());
    Options.SecretResolver = [](const std::string_view Reference) -> std::optional<std::string>
    {
        if (Reference == "application-account-secret")
        {
            return std::string(VmessUuid);
        }
        return std::nullopt;
    };
    Prism::Application::App WithResolver(Options);
    const auto Started = WithResolver.Start();

    ASSERT_TRUE(Started) << FormatStartupErrorMessage(Started);
    EXPECT_TRUE(WithResolver.IsReady());
    WithResolver.Stop();
    EXPECT_EQ(WithResolver.Run(), 0);
    EXPECT_TRUE(WithResolver.IsStopped());
}

TEST(PrismApplication, RejectsMissingConfiguration)
{
    const auto Path = std::filesystem::temp_directory_path() / "Prism-missing.json";
    std::error_code Error;
    std::filesystem::remove(Path, Error);

    Prism::Application::App Application(MakeOptions(Path));
    const auto Result = Application.Start();

    EXPECT_FALSE(Result);
    ASSERT_FALSE(Application.IsReady());
    if (!Result)
    {
        EXPECT_EQ(Result.error().Code, Prism::Application::StartupErrorCode::MissingConfiguration);
    }
}

TEST(PrismApplication, BindsLoopbackAndPublishesReadiness)
{
    const auto TcpPort = FindFreePort();
    TemporaryConfiguration Configuration(TcpPort);
    std::ostringstream Output;
    Prism::Application::App Application(MakeOptions(Configuration.Path(), &Output));

    const auto Result = Application.Start();

    ASSERT_TRUE(Result);
    EXPECT_TRUE(Application.IsReady());
    ASSERT_EQ(Result->TcpPorts.size(), 1U);
    EXPECT_NE(Output.str().find("Prism READY tcp_ports=" + std::to_string(TcpPort) +
                                " udp_port=0 udp_ready=false quic_ready=false generation=1"),
              std::string::npos);

    boost::asio::io_context Io;
    boost::asio::ip::tcp::socket Socket(Io);
    boost::system::error_code Error;
    const boost::asio::ip::tcp::endpoint Endpoint{boost::asio::ip::make_address("127.0.0.1"),
                                                  Result->TcpPorts.front()};
    Socket.connect(Endpoint, Error);
    EXPECT_FALSE(Error);
    Socket.close(Error);

    Application.Stop();
    EXPECT_EQ(Application.Run(), 0);
    EXPECT_TRUE(Application.IsStopped());
}

TEST(PrismApplication, ServesOperationsHealthOverLoopback)
{
    ConfigurationShape Shape;
    Shape.OperationsPort = FindFreePort();
    TemporaryConfiguration Configuration(FindFreePort(), Shape);
    Prism::Application::App Application(MakeOptions(Configuration.Path()));

    const auto Result = Application.Start();

    ASSERT_TRUE(Result) << FormatStartupErrorMessage(Result);
    ASSERT_NE(Result->OperationsPort, 0U);
    int ExitCode = 0;
    std::thread Thread([&] { ExitCode = Application.Run(); });
    Net::io_context Io;
    Tcp::socket Socket(Io);
    boost::system::error_code Error;
    Socket.connect(Tcp::endpoint(Net::ip::address_v4::loopback(), Result->OperationsPort), Error);
    ASSERT_FALSE(Error);
    ASSERT_TRUE(WriteBytes(Socket,
                           "GET /Operations/Health HTTP/1.1\r\nHost: 127.0.0.1:" +
                               std::to_string(Result->OperationsPort) + "\r\n\r\n"));
    const auto Response = ReadHttpResponse(Socket);
    EXPECT_NE(Response.find("HTTP/1.1 200"), std::string::npos);
    EXPECT_NE(Response.find("\"ready\":true"), std::string::npos);

    Application.Stop();
    Thread.join();
    EXPECT_EQ(ExitCode, 0);
}

TEST(PrismApplication, StopIsIdempotent)
{
    TemporaryConfiguration Configuration(FindFreePort());
    Prism::Application::App Application(MakeOptions(Configuration.Path()));
    ASSERT_TRUE(Application.Start());

    Application.Stop();
    Application.Stop();

    EXPECT_EQ(Application.Run(), 0);
    EXPECT_TRUE(Application.IsStopped());
    Application.Stop();
    EXPECT_EQ(Application.Run(), 0);
}

TEST(PrismApplication, RejectsStartAfterStop)
{
    TemporaryConfiguration Configuration(FindFreePort());
    Prism::Application::App Application(MakeOptions(Configuration.Path()));
    ASSERT_TRUE(Application.Start());

    Application.Stop();

    const auto Restart = Application.Start();

    EXPECT_FALSE(Restart);
    EXPECT_FALSE(Application.IsReady());
}

TEST(PrismApplication, EnforcesShutdownTimeoutForStalledOperationsConnection)
{
    ConfigurationShape Shape;
    Shape.OperationsPort = FindFreePort();
    Shape.ShutdownTimeout = 50;
    TemporaryConfiguration Configuration(FindFreePort(), Shape);
    Prism::Application::App Application(MakeOptions(Configuration.Path()));

    const auto Started = Application.Start();
    ASSERT_TRUE(Started);
    ASSERT_NE(Started->OperationsPort, 0U);

    std::atomic<bool> RunReturned{false};
    std::thread Thread(
        [&]
        {
            (void)Application.Run();
            RunReturned.store(true, std::memory_order_release);
        });

    Net::io_context Io;
    Tcp::socket Socket(Io);
    boost::system::error_code Error;
    Socket.connect(Tcp::endpoint(Net::ip::address_v4::loopback(), Started->OperationsPort), Error);
    ASSERT_FALSE(Error);

    Application.Stop();

    bool WaitFinished = false;
    Net::co_spawn(Io, WaitForApplicationRun(Io, RunReturned, WaitFinished), Net::detached);
    Io.run();

    EXPECT_TRUE(WaitFinished);
    EXPECT_TRUE(RunReturned.load(std::memory_order_acquire));

    boost::system::error_code CloseError;
    Socket.close(CloseError);
    if (Thread.joinable())
    {
        Thread.join();
    }
}

TEST(PrismApplication, HandlesSigintAndStopsIdempotently)
{
    TemporaryConfiguration Configuration(FindFreePort());
    Prism::Application::App Application(MakeOptions(Configuration.Path()));
    ASSERT_TRUE(Application.Start());

    EXPECT_EQ(std::raise(SIGINT), 0);
    EXPECT_EQ(Application.Run(), 0);
    EXPECT_TRUE(Application.IsStopped());
    Application.Stop();
}

TEST(PrismApplication, RejectsFailedBindWithoutReadiness)
{
    TemporaryConfiguration Configuration(FindFreePort(),
                                         ConfigurationShape{.Address = "invalid-bind-address"});

    std::ostringstream Output;
    Prism::Application::App Second(MakeOptions(Configuration.Path(), &Output));
    const auto Result = Second.Start();

    EXPECT_FALSE(Result);
    EXPECT_FALSE(Second.IsReady());
    EXPECT_TRUE(Output.str().empty());
    if (!Result)
    {
        EXPECT_EQ(Result.error().Code, Prism::Application::StartupErrorCode::Bind);
    }
}

TEST(PrismApplication, BindPreflightAllowsRecentlyClosedListenerPort)
{
    Net::io_context Io;
    Tcp::acceptor Listener(Io);
    boost::system::error_code Error;
    Listener.open(Tcp::v4(), Error);
    ASSERT_FALSE(Error);
    Listener.set_option(Tcp::acceptor::reuse_address(true), Error);
    ASSERT_FALSE(Error);
    Listener.bind(Tcp::endpoint(Net::ip::address_v4::loopback(), 0), Error);
    ASSERT_FALSE(Error);
    Listener.listen(Net::socket_base::max_listen_connections, Error);
    ASSERT_FALSE(Error);
    const auto Endpoint = Listener.local_endpoint(Error);
    ASSERT_FALSE(Error);

    const auto Occupied = Prism::Application::BoundaryStartup::CheckBindAvailable(Endpoint, 0U);
    ASSERT_FALSE(Occupied.has_value()) << "preflight accepted a listener that is still bound";

    Tcp::socket Client(Io);
    Client.connect(Endpoint, Error);
    ASSERT_FALSE(Error);
    Tcp::socket Accepted(Io);
    Listener.accept(Accepted, Error);
    ASSERT_FALSE(Error);

    const std::array<char, 1> Payload{'x'};
    ASSERT_EQ(Accepted.write_some(Net::buffer(Payload), Error), Payload.size());
    ASSERT_FALSE(Error);
    Accepted.shutdown(Tcp::socket::shutdown_send, Error);
    ASSERT_FALSE(Error);

    std::array<char, 1> Received{};
    EXPECT_EQ(Client.read_some(Net::buffer(Received), Error), Payload.size());
    EXPECT_FALSE(Error);
    Error.clear();
    EXPECT_EQ(Client.read_some(Net::buffer(Received), Error), 0U);
    EXPECT_EQ(Error, Net::error::eof);

    Client.close(Error);
    ASSERT_FALSE(Error);
    Error.clear();
    EXPECT_EQ(Accepted.read_some(Net::buffer(Received), Error), 0U);
    EXPECT_EQ(Error, Net::error::eof);

    Accepted.close(Error);
    ASSERT_FALSE(Error);
    Listener.close(Error);
    ASSERT_FALSE(Error);

    const auto Available = Prism::Application::BoundaryStartup::CheckBindAvailable(Endpoint, 0U);
    ASSERT_TRUE(Available.has_value()) << Available.error().Message;

    TemporaryConfiguration Config(Endpoint.port(), ConfigurationShape{.OperationsPort = FindFreePort()});
    Prism::Application::App Application(MakeOptions(Config.Path()));
    const auto Started = Application.Start();
    ASSERT_TRUE(Started.has_value()) << Started.error().Message;
    Application.Stop();
    EXPECT_EQ(Application.Run(), 0);
}
