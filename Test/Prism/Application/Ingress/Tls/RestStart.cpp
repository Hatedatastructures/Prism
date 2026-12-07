/**
 * @file RestStart.cpp
 * @brief Restls carrier 运行时注册启动测试。
 */

#include <Prism/Application/App.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/PortLease.hpp>

namespace
{

    /** @brief 持有 Restls 启动测试的配置文件与临时目录。 */
    class TemporaryConfiguration final
    {
    public:
        /** @brief 创建临时目录并写入启动配置。 */
        TemporaryConfiguration()
            : Root_(std::filesystem::temp_directory_path() /
                  ("PrismRestlsStartup-" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))),
              ConfigurationPath_(Root_ / "configuration.json")
        {
            std::filesystem::create_directories(Root_);
            const auto Port = Prism::Testing::PortReservation::ReserveTcpPort();

            std::ofstream File(ConfigurationPath_, std::ios::binary);
            File << R"json({
    "SchemaVersion": 1,
    "Runtime": {"WorkerCount": 1, "RequiredCapabilities": [], "SessionTimeout": 30000},
    "Listeners": {
        "Tcp": [{"Id":"tcp-main","Address":"127.0.0.1","Port":)json"
                 << Port << R"json(,"Timeout":5000}],
        "Udp": [], "Quic": [], "Timeout": 5000
    },
    "NativeTls": {"Enabled": false, "CertificateFile": "", "PrivateKeyFile": ""},
    "Builtins": [],
    "Protocols": [{"Id":"protocol-vless","Name":"vless","Builtin":"vless","Requires":[]}],
    "Carriers": [{
        "Id":"carrier-restls", "Name":"restls", "Builtin":"restls", "Requires":[],
        "Match":{"ServerNames":["www.example.com"],"Alpn":[],"Priority":10,"Fallback":false},
        "Options":{
            "Type":"Restls", "ServerNames":["www.example.com"],
            "Host":"www.example.com:443", "PasswordSecretRef":"secret/restls/password",
            "VersionHint":"tls13", "RestlsScript":"300?100<1", "HandshakeTimeoutMs":5000
        }
    }],
    "ProtocolBindings": [{
        "Id":"binding-vless-restls", "ProtocolId":"protocol-vless",
        "CarrierId":"carrier-restls", "TcpEnabled":true, "UdpEnabled":false,
        "MuxModes":[], "Priority":10, "Recognition":{}
    }],
    "Accounts": [{"Id":"local","SecretRef":"","Credential":"123e4567-e89b-12d3-a456-426614174000"}],
    "Routes": [],
    "Dns": {"Servers":["1.1.1.1"],"Timeout":1000},
    "Logging": {"Level":"Info","Directory":")json"
                 << Root_.generic_string() << R"json(","FileName":"restls-startup.log","Console":false},
    "Statistics": {"Enabled":false,"Interval":1000},
    "Operations": {"Enabled":false,"Endpoint":"127.0.0.1:0","Timeout":1000},
    "HotReload": {"Enabled":false,"AckTimeout":5000},
    "Shutdown": {"Timeout":5000}
})json";
        }

        /** @brief 尝试移除测试目录。 */
        ~TemporaryConfiguration()
        {
            std::error_code Error;
            std::filesystem::remove_all(Root_, Error);
        }

        /**
         * @brief 获取配置文件路径。
         * @return 借用的路径引用，在本对象销毁时失效。
         */
        [[nodiscard]] auto Path() const
            -> const std::filesystem::path&
        {
            return ConfigurationPath_;
        }

    private:
        /** @brief 测试目录。 */
        std::filesystem::path Root_;
        /** @brief 测试配置文件路径。 */
        std::filesystem::path ConfigurationPath_;
    };

} // namespace

TEST(PrismApplication, StartsConfiguredRestlsCarrier)
{
    TemporaryConfiguration Configuration;
    Prism::Application::Options Options;
    Options.ConfigurationPath = Configuration.Path();
    Options.SecretResolver = [](const std::string_view Reference) -> std::optional<std::string>
    {
        if (Reference == "secret/restls/password")
        {
            return std::string("restls_password");
        }
        return std::nullopt;
    };

    Prism::Application::App Application(std::move(Options));
    const auto Result = Application.Start();

    ASSERT_TRUE(Result) << Result.error().Message;
    EXPECT_TRUE(Application.IsReady());
    Application.Stop();
    EXPECT_EQ(Application.Run(), 0);
}
