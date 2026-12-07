/**
 * @file TrustStart.cpp
 * @brief TrustTunnel 协议接入启动测试。
 */

#include <Prism/Application/App.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/PortLease.hpp>

namespace
{

    /** @brief 管理 TrustTunnel 启动测试的临时配置和目录。 */
    class TemporaryConfiguration final
    {
    public:
        /** @brief 在临时目录写入启动测试配置。 */
        TemporaryConfiguration()
            : Root_(std::filesystem::temp_directory_path() /
                  ("PrismTrustTunnelStartup-" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))),
              ConfigurationPath_(Root_ / "configuration.json")
        {
            std::filesystem::create_directories(Root_);
            const auto Port = Prism::Testing::PortReservation::ReserveTcpPort();
            const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
            const auto Certificate = (Repository / "cert.pem").generic_string();
            const auto PrivateKey = (Repository / "key.pem").generic_string();

            std::ofstream File(ConfigurationPath_, std::ios::binary);
            File << R"json({
    "SchemaVersion": 1,
    "Runtime": {"WorkerCount": 1, "RequiredCapabilities": [], "SessionTimeout": 30000},
    "Listeners": {
        "Tcp": [{"Id": "tcp-main", "Address": "127.0.0.1", "Port": )json"
                 << Port << R"json(, "Timeout": 5000}],
        "Udp": [], "Quic": [], "Timeout": 5000
    },
    "NativeTls": {"Enabled": true, "CertificateFile": ")json"
                 << Certificate << R"json(", "PrivateKeyFile": ")json" << PrivateKey << R"json("},
    "Builtins": [],
    "Protocols": [{"Id": "protocol-trusttunnel", "Name": "trusttunnel", "Builtin": "trusttunnel", "Requires": []}],
    "Carriers": [], "ProtocolBindings": [],
    "Accounts": [{"Id": "local", "SecretRef": "", "Credential": "local:trust-password"}],
    "Routes": [],
    "Dns": {"Servers": ["1.1.1.1"], "Timeout": 1000},
    "Logging": {"Level": "Info", "Directory": ")json"
                 << Root_.generic_string()
                 << R"json(", "FileName": "trusttunnel-startup.log", "Console": false},
    "Statistics": {"Enabled": false, "Interval": 1000},
    "Operations": {"Enabled": false, "Endpoint": "127.0.0.1:0", "Timeout": 1000},
    "HotReload": {"Enabled": false, "AckTimeout": 5000},
    "Shutdown": {"Timeout": 5000}
})json";
        }

        /** @brief 尝试删除临时目录及内容，忽略清理错误。 */
        ~TemporaryConfiguration()
        {
            std::error_code Error;
            std::filesystem::remove_all(Root_, Error);
        }

        /**
         * @brief 获取临时配置文件路径。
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

TEST(PrismApplication, StartsConfiguredTrustTunnelProtocol)
{
    TemporaryConfiguration Configuration;
    Prism::Application::App Application(Configuration.Path());
    const auto Result = Application.Start();

    ASSERT_TRUE(Result) << Result.error().Message;
    EXPECT_TRUE(Application.IsReady());
    Application.Stop();
    EXPECT_EQ(Application.Run(), 0);
}
