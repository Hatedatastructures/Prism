/**
 * @file TuicStart.cpp
 * @brief TUIC QUIC admission runtime 接线启动测试。
 */

#include <Prism/Application/App.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/PortLease.hpp>

namespace
{

    /** @brief 管理 TUIC 启动测试的临时配置和目录。 */
    class TemporaryConfiguration final
    {
    public:
        /** @brief 在临时目录写入启动测试配置。 */
        TemporaryConfiguration()
            : Root_(std::filesystem::temp_directory_path() /
                  ("PrismTuicStartup-" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))),
              ConfigurationPath_(Root_ / "configuration.json")
        {
            std::filesystem::create_directories(Root_);
            const auto TcpPort = Prism::Testing::PortReservation::ReserveTcpPort();
            const auto QuicPort = Prism::Testing::PortReservation::ReserveUdpPort();
            const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
            const auto Certificate = (Repository / "cert.pem").generic_string();
            const auto PrivateKey = (Repository / "key.pem").generic_string();

            std::ofstream File(ConfigurationPath_, std::ios::binary);
            File << R"json({
    "SchemaVersion": 1,
    "Runtime": {"WorkerCount": 1, "RequiredCapabilities": [], "SessionTimeout": 30000},
    "Listeners": {
        "Tcp": [{"Id":"tcp-main","Address":"127.0.0.1","Port":)json"
                 << TcpPort << R"json(,"Timeout":5000}],
        "Udp": [],
        "Quic": [{"Id":"quic-main","Address":"127.0.0.1","Port":)json"
                 << QuicPort << R"json(,"Timeout":5000}],
        "Timeout": 5000
    },
    "NativeTls": {"Enabled": true, "CertificateFile": ")json"
                 << Certificate << R"json(", "PrivateKeyFile": ")json" << PrivateKey << R"json("},
    "Builtins": [],
    "Protocols": [
        {"Id":"protocol-socks5","Name":"socks5","Builtin":"socks5","Requires":[]},
        {"Id":"protocol-tuic","Name":"tuic","Builtin":"tuic","Requires":[],"Quic":{
            "Alpn":"h3","ServerName":"quic.example","CredentialSecretRef":"secret/quic/password",
            "MaxStreams":32,"MaxDatagrams":64,"Uuid":"123e4567-e89b-12d3-a456-426614174000"}}
    ],
    "Carriers": [],
    "ProtocolBindings": [{"Id":"binding-socks5","ProtocolId":"protocol-socks5","TcpEnabled":true,"UdpEnabled":false,"MuxModes":[]}],
    "Accounts": [{"Id":"local","SecretRef":"secret/quic/password","Credential":"quic-password"}],
    "Routes": [],
    "Dns": {"Servers":["1.1.1.1"],"Timeout":1000},
    "Logging": {"Level":"Info","Directory":")json"
                 << Root_.generic_string() << R"json(","FileName":"tuic-startup.log","Console":false},
    "Statistics": {"Enabled":false,"Interval":1000},
    "Operations": {"Enabled":false,"Endpoint":"127.0.0.1:0","Timeout":1000},
    "HotReload": {"Enabled":false,"AckTimeout":5000},
    "Shutdown": {"Timeout":5000}
})json";
        }

        /** @brief 尝试删除临时目录及内容，忽略清理错误。 */
        ~TemporaryConfiguration()
        {
            std::error_code Error;
            std::filesystem::remove_all(Root_, Error);
        }

        /**
         * @brief 获取应用使用的配置路径。
         * @return 借用的路径引用，在对象存活期间有效。
         */
        [[nodiscard]] auto Path() const
            -> const std::filesystem::path&
        {
            return ConfigurationPath_;
        }

    private:
        /** @brief 测试配置和日志所在目录。 */
        std::filesystem::path Root_;
        /** @brief 应用读取的临时配置路径。 */
        std::filesystem::path ConfigurationPath_;
    };

} // namespace

TEST(PrismApplication, StartsConfiguredTuicQuicAdmission)
{
    TemporaryConfiguration Configuration;
    Prism::Application::Options Options;
    Options.ConfigurationPath = Configuration.Path();
    Options.SecretResolver = [](const std::string_view Reference) -> std::optional<std::string>
    {
        if (Reference == "secret/quic/password")
        {
            return std::string("quic-password");
        }
        return std::nullopt;
    };

    Prism::Application::App Application(std::move(Options));
    const auto Result = Application.Start();

    ASSERT_TRUE(Result) << Result.error().Message;
    EXPECT_TRUE(Application.IsReady());
    EXPECT_TRUE(Result->QuicReady);
    EXPECT_TRUE(Result->QuicSocketReady);
    Application.Stop();
    EXPECT_EQ(Application.Run(), 0);
}

TEST(PrismApplication, ResolvesTuicSecretOncePerStartedGeneration)
{
    TemporaryConfiguration Configuration;
    std::size_t ResolverCalls = 0;
    Prism::Application::Options Options;
    Options.ConfigurationPath = Configuration.Path();
    Options.SecretResolver = [&ResolverCalls](const std::string_view Reference) -> std::optional<std::string>
    {
        ++ResolverCalls;
        if (Reference == "secret/quic/password")
        {
            return std::string("quic-password");
        }
        return std::nullopt;
    };

    Prism::Application::App Application(std::move(Options));
    const auto Result = Application.Start();
    const bool Ready = Result.has_value() && Application.IsReady();
    const bool QuicReady = Result.has_value() && Result->QuicReady;
    Application.Stop();
    const auto RunResult = Application.Run();

    ASSERT_TRUE(Result) << Result.error().Message;
    EXPECT_TRUE(Ready);
    EXPECT_TRUE(QuicReady);
    EXPECT_EQ(RunResult, 0);
    EXPECT_EQ(ResolverCalls, 1U);
}
