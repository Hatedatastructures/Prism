/**
 * @file OrderTest.cpp
 * @brief Prism 配置多错误首错顺序合同测试。
 */

#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include <Prism/Application/Configuration/Config.hpp>
#include <Prism/Application/Configuration/Validation/Detail/RefValOwn.hpp>
#include <Prism/Composition/Builtin/ProtoBuilt.hpp>
#include <Prism/Composition/Builtin/Registry.hpp>

namespace
{

    using Prism::Application::Configuration::ConfigurationErrorCode;
    using Prism::Application::Configuration::CfgParser;
    using Prism::Application::Configuration::CfgValid;
    using Prism::Application::Configuration::PrismCfg;
    using Prism::Contract::ProtocolBindingConfiguration;
    using Prism::Application::Configuration::ValidationOptions;
    using Prism::Application::Configuration::ValidationRequest;

    constexpr std::string_view ValidJson = R"json(
{
  "SchemaVersion": 1,
  "Runtime": {"WorkerCount": 2, "RequiredCapabilities": [], "SessionTimeout": 30000},
  "Listeners": {
    "Tcp": [{"Id": "tcp-main", "Address": "127.0.0.1", "Port": 1080, "Timeout": 5000}],
    "Udp": [],
    "Quic": [],
    "Timeout": 5000
  },
  "Builtins": [],
  "Protocols": [],
  "Carriers": [],
  "ProtocolBindings": [],
  "Accounts": [{"Id": "local", "SecretRef": "", "Credential": "local-token"}],
  "Routes": [],
  "Dns": {"Servers": ["1.1.1.1"], "Timeout": 1000},
  "Statistics": {"Enabled": true, "Interval": 1000},
  "Operations": {"Enabled": true, "Endpoint": "127.0.0.1:9090", "Timeout": 1000},
  "HotReload": {"Enabled": true, "AckTimeout": 5000},
  "Shutdown": {"Timeout": 5000}
}
)json";

    /**
     * @brief 替换文本中的首个匹配项。
     * @param Value 按值接收的原文本。
     * @param From 借用至调用返回的查找文本。
     * @param To 借用至调用返回的替换文本。
     * @return 替换后的文本；未找到时返回原文本。
     */
    auto ReplaceFirst(std::string Value, const std::string_view From, const std::string_view To)
        -> std::string
    {
        const auto Position = Value.find(From);
        if (Position != std::string::npos)
        {
            Value.replace(Position, From.size(), To);
        }
        return Value;
    }

    /**
     * @brief 注册静态内建项并冻结测试快照。
     * @return 注册和冻结成功时返回快照，否则返回空指针。
     */
    auto MakeStaticBuiltinSnapshot()
        -> std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap>
    {
        auto RegistryValue = Prism::Composition::Builtin::MakeStaticBuiltinRegistry();
        if (!Prism::Composition::Builtin::RegisterStaticBuiltins(RegistryValue, {}))
        {
            return nullptr;
        }
        const auto Frozen = RegistryValue.Freeze(Prism::Composition::Builtin::FreezeRequest{});
        if (Frozen)
        {
            return *Frozen;
        }
        return nullptr;
    }

    /**
     * @brief 将协议、承载和绑定片段插入基础配置文本。
     * @param Protocols 借用的协议数组内容片段。
     * @param Carriers 借用的承载数组内容片段。
     * @param Bindings 借用的绑定数组内容片段。
     * @return 替换基础模板得到的配置文本。
     * @note 片段原样插入，不进行 JSON 转义或校验。
     */
    auto MakeConfigurationJson(const std::string_view Protocols, const std::string_view Carriers,
                               const std::string_view Bindings)
        -> std::string
    {
        auto Json = ReplaceFirst(std::string(ValidJson), "\"Protocols\": [],",
                                 "\"Protocols\": [" + std::string(Protocols) + "],");
        Json = ReplaceFirst(std::move(Json), "\"Carriers\": [],\n  \"ProtocolBindings\": [],",
                            "\"Carriers\": [" + std::string(Carriers) + "],\n  \"ProtocolBindings\": [" +
                                std::string(Bindings) + "],");
        return Json;
    }

    constexpr std::string_view NativeCarrier = R"json(
{
  "Id": "carrier-native",
  "Name": "native-tls",
  "Builtin": "native",
  "Requires": [],
  "Match": {
    "ServerNames": ["example.com"],
    "Alpn": ["h2", "http/1.1"],
    "Priority": 7,
    "Fallback": true
  },
  "Options": {
    "Type": "NativeTls",
    "CertificateFile": "cert.pem",
    "PrivateKeyFile": "key.pem"
  }
}
)json";

    constexpr std::string_view AnyTlsProtocol = R"json(
{
  "Id": "protocol-anytls",
  "Name": "anytls",
  "Builtin": "anytls",
  "Requires": []
}
)json";

    constexpr std::string_view NativeProtocol = R"json(
{
  "Id": "protocol-socks5",
  "Name": "socks5",
  "Builtin": "socks5",
  "Requires": []
}
)json";

    constexpr std::string_view NativeBinding = R"json(
{
  "Id": "binding-socks5",
  "ProtocolId": "protocol-socks5",
  "CarrierId": "carrier-native",
  "TcpEnabled": true,
  "UdpEnabled": true,
  "MuxModes": ["Smux", "Yamux"],
  "Priority": 9,
  "Recognition": {
    "Pattern": "example.com",
    "Fallback": true
  }
}
)json";

    constexpr std::string_view RealityCarrier = R"json(
{
  "Id": "carrier-reality",
  "Name": "reality",
  "Builtin": "reality",
  "Requires": [],
  "Match": {"ServerNames": ["www.microsoft.com"], "Alpn": ["h2"], "Priority": 7},
  "Options": {
    "Type": "Reality",
    "HandshakeTarget": "www.microsoft.com:443",
    "ServerNames": ["www.microsoft.com"],
    "PrivateKeyRef": "secret/reality/private-key",
    "ShortIds": ["45587ac66ce007e4"]
  }
}
)json";

    /** @brief 保存测试期望的配置错误码和路径。 */
    struct ExpectedConfigurationError final
    {
        ConfigurationErrorCode Code;
        std::string_view Path;
    };

    /**
     * @brief 断言配置结果的错误码和路径。
     * @tparam Result 提供 has_value 和 error 的结果类型。
     * @param Value 借用的配置结果。
     * @param Expected 期望的错误码和路径。
     */
    template <typename Result>
    auto ExpectConfigurationError(const Result& Value, const ExpectedConfigurationError Expected)
        -> void
    {
        ASSERT_FALSE(Value.has_value());
        if (Value.has_value())
        {
            return;
        }
        EXPECT_EQ(Value.error().Code, Expected.Code);
        EXPECT_EQ(Value.error().Path, Expected.Path);
    }

    /**
     * @brief 关闭密钥解析并解析配置。
     * @param Json 借用至调用返回的配置文本。
     * @return 解析结果或配置错误。
     */
    auto ParseWithoutSecrets(const std::string_view Json)
        -> CfgParser::Result
    {
        // 公开 v1 解析使用无快照选项，仅关闭 SecretRef 解析。
        return CfgParser::Parse({.Json = Json, .Options = {.CheckSecrets = false}});
    }

    /**
     * @brief 构造使用静态内建快照的校验选项。
     * @return 启用能力检查和快照要求、关闭密钥检查的选项。
     * @note 快照创建失败时 Builtins 为空。
     */
    auto MakeStaticValidationOptions()
        -> ValidationOptions
    {
        // 冻结校验解析配置名称并检查 descriptor 能力声明。
        ValidationOptions Options;
        Options.Builtins = MakeStaticBuiltinSnapshot();
        Options.CheckSecrets = false;
        Options.CheckCapabilities = true;
        Options.RequireBuiltinSnapshot = true;
        return Options;
    }

    /**
     * @brief 使用静态内建快照解析配置。
     * @param Json 借用至调用返回的配置文本。
     * @return 解析结果或配置错误。
     */
    auto ParseWithStaticSnapshot(const std::string_view Json)
        -> CfgParser::Result
    {
        return CfgParser::Parse({.Json = Json, .Options = MakeStaticValidationOptions()});
    }

    /**
     * @brief 使用静态内建快照校验配置。
     * @param Configuration 借用至调用返回的配置。
     * @return 校验结果或配置错误。
     */
    auto ValidateWithStaticSnapshot(const PrismCfg& Configuration)
        -> CfgValid::Result
    {
        return CfgValid::Validate(
            ValidationRequest{Configuration, MakeStaticValidationOptions()});
    }

    /** @brief 构造带内建项、协议及绑定的配置文本。 @return 拼接后的 JSON 文本。 */
    auto MakeFullConfigurationJson()
        -> std::string
    {
        return ReplaceFirst(MakeConfigurationJson(NativeProtocol, NativeCarrier, NativeBinding),
                            "\"Builtins\": [],",
                            "\"Builtins\": [{\"Id\": \"builtin-socks5\", \"Kind\": \"protocol\", "
                            "\"Name\": \"socks5\", \"Requires\": [], \"Provides\": []}],");
    }

    /** @brief 解析完整测试配置。 @return 解析结果或配置错误。 */
    auto MakeFullConfiguration()
        -> CfgParser::Result
    {
        return ParseWithoutSecrets(MakeFullConfigurationJson());
    }

    /** @brief 构造使用 HTTP 协议及绑定的测试配置。 @return 拼接后的 JSON 文本。 */
    auto MakeHttpConfigurationJson()
        -> std::string
    {
        auto HttpProtocol = ReplaceFirst(std::string(NativeProtocol), "\"Id\": \"protocol-socks5\"",
                                         "\"Id\": \"protocol-http\"");
        HttpProtocol = ReplaceFirst(std::move(HttpProtocol), "\"Name\": \"socks5\"", "\"Name\": \"http\"");
        HttpProtocol =
            ReplaceFirst(std::move(HttpProtocol), "\"Builtin\": \"socks5\"", "\"Builtin\": \"http\"");

        auto HttpBinding = ReplaceFirst(std::string(NativeBinding), "\"ProtocolId\": \"protocol-socks5\"",
                                        "\"ProtocolId\": \"protocol-http\"");
        HttpBinding = ReplaceFirst(std::move(HttpBinding), "\"UdpEnabled\": true", "\"UdpEnabled\": false");
        HttpBinding =
            ReplaceFirst(std::move(HttpBinding), "\"MuxModes\": [\"Smux\", \"Yamux\"]", "\"MuxModes\": []");
        return MakeConfigurationJson(HttpProtocol, NativeCarrier, HttpBinding);
    }

    /** @brief 构造带两个候选承载绑定的测试配置。 @return 拼接后的 JSON 文本。 */
    auto MakeCarrierAmbiguityJson()
        -> std::string
    {
        auto SecondaryCarrier = ReplaceFirst(std::string(NativeCarrier), "\"Id\": \"carrier-native\"",
                                             "\"Id\": \"carrier-secondary\"");
        auto PrimaryBinding = ReplaceFirst(std::string(NativeBinding), "\"Priority\": 9", "\"Priority\": 0");
        auto SecondaryBinding = ReplaceFirst(std::string(NativeBinding), "\"Id\": \"binding-socks5\"",
                                             "\"Id\": \"binding-secondary\"");
        SecondaryBinding = ReplaceFirst(std::move(SecondaryBinding), "carrier-native", "carrier-secondary");
        SecondaryBinding = ReplaceFirst(std::move(SecondaryBinding), "\"Priority\": 9", "\"Priority\": 0");
        SecondaryBinding = ReplaceFirst(std::move(SecondaryBinding), "\"Pattern\": \"example.com\"",
                                        "\"Pattern\": \"other.example.com\"");
        return MakeConfigurationJson(NativeProtocol, std::string(NativeCarrier) + "," + SecondaryCarrier,
                                     PrimaryBinding + "," + SecondaryBinding);
    }

    TEST(PrismTaskC11aConfigurationOrder, KeepsListenerErrorsAheadOfLaterSections)
    {
        auto Json = ReplaceFirst(MakeFullConfigurationJson(), "\"Port\": 1080", "\"Port\": 0");
        Json = ReplaceFirst(std::move(Json), "\"ProtocolId\": \"protocol-socks5\"",
                            "\"ProtocolId\": \"missing-protocol\"");
        Json = ReplaceFirst(std::move(Json), "\"Credential\": \"local-token\"", "\"Credential\": \"\"");

        ExpectConfigurationError(ParseWithoutSecrets(Json),
                                 {ConfigurationErrorCode::InvalidValue, "Listeners.Tcp[0].Port"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        Configuration.Listeners.Tcp.front().Port = 0;
        Configuration.ProtocolBindings.front().ProtocolId = "missing-protocol";
        Configuration.Accounts.front().Credential.clear();
        ExpectConfigurationError(ValidateWithStaticSnapshot(Configuration),
                                 {ConfigurationErrorCode::InvalidValue, "Listeners.Tcp[0].Port"});
    }

    TEST(PrismTaskC11aConfigurationOrder, KeepsBuiltinErrorsAheadOfProtocols)
    {
        auto Json =
            ReplaceFirst(MakeFullConfigurationJson(), "\"Provides\": []", "\"Provides\": [\"Unknown\"]");
        Json = ReplaceFirst(std::move(Json), "\"Name\": \"socks5\",\n  \"Builtin\": \"socks5\"",
                            "\"Name\": \"\",\n  \"Builtin\": \"socks5\"");
        Json = ReplaceFirst(std::move(Json), "\"Credential\": \"local-token\"", "\"Credential\": \"\"");

        ExpectConfigurationError(ParseWithoutSecrets(Json),
                                 {ConfigurationErrorCode::InvalidValue, "Builtins[0].Provides[0]"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        Configuration.Builtins.front().Provides = {"Unknown"};
        Configuration.Protocols.front().Name.clear();
        Configuration.Accounts.front().Credential.clear();
        ExpectConfigurationError(ValidateWithStaticSnapshot(Configuration),
                                 {ConfigurationErrorCode::InvalidValue, "Builtins[0].Provides[0]"});
    }

    TEST(PrismTaskC11aConfigurationOrder, KeepsProtocolErrorsAheadOfCarriers)
    {
        auto Json =
            ReplaceFirst(MakeFullConfigurationJson(), "\"Builtin\": \"socks5\"", "\"Builtin\": \"native\"");
        Json = ReplaceFirst(std::move(Json), "\"ServerNames\": [\"example.com\"]",
                            "\"ServerNames\": [\"bad..example.com\"]");
        Json = ReplaceFirst(std::move(Json), "\"Credential\": \"local-token\"", "\"Credential\": \"\"");

        ExpectConfigurationError(ParseWithoutSecrets(Json),
                                 {ConfigurationErrorCode::InvalidValue, "Protocols[0].Builtin"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        Configuration.Protocols.front().Builtin = "native";
        Configuration.Carriers.front().Match.ServerNames = {"bad..example.com"};
        Configuration.Accounts.front().Credential.clear();
        ExpectConfigurationError(ValidateWithStaticSnapshot(Configuration),
                                 {ConfigurationErrorCode::InvalidValue, "Protocols[0].Builtin"});
    }

    TEST(PrismTaskC11aConfigurationOrder, KeepsCarrierErrorsAheadOfBindings)
    {
        auto Json = ReplaceFirst(MakeFullConfigurationJson(), "\"ServerNames\": [\"example.com\"]",
                                 "\"ServerNames\": [\"bad..example.com\"]");
        Json = ReplaceFirst(std::move(Json), "\"ProtocolId\": \"protocol-socks5\"",
                            "\"ProtocolId\": \"missing-protocol\"");
        Json = ReplaceFirst(std::move(Json), "\"Credential\": \"local-token\"", "\"Credential\": \"\"");

        ExpectConfigurationError(ParseWithoutSecrets(Json),
                                 {ConfigurationErrorCode::InvalidValue, "Carriers[0].Match.ServerNames[0]"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        Configuration.Carriers.front().Match.ServerNames = {"bad..example.com"};
        Configuration.ProtocolBindings.front().ProtocolId = "missing-protocol";
        Configuration.Accounts.front().Credential.clear();
        ExpectConfigurationError(ValidateWithStaticSnapshot(Configuration),
                                 {ConfigurationErrorCode::InvalidValue, "Carriers[0].Match.ServerNames[0]"});
    }

    TEST(PrismTaskC11aConfigurationOrder, KeepsBindingReferencesAheadOfAccounts)
    {
        auto Json = ReplaceFirst(MakeFullConfigurationJson(), "\"ProtocolId\": \"protocol-socks5\"",
                                 "\"ProtocolId\": \"missing-protocol\"");
        Json = ReplaceFirst(std::move(Json), "\"Credential\": \"local-token\"", "\"Credential\": \"\"");

        ExpectConfigurationError(
            ParseWithoutSecrets(Json),
            {ConfigurationErrorCode::MissingReference, "ProtocolBindings[0].ProtocolId"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        Configuration.ProtocolBindings.front().ProtocolId = "missing-protocol";
        Configuration.Accounts.front().Credential.clear();
        ExpectConfigurationError(
            ValidateWithStaticSnapshot(Configuration),
            {ConfigurationErrorCode::MissingReference, "ProtocolBindings[0].ProtocolId"});

        auto OwnerOptions = MakeStaticValidationOptions();
        Prism::Application::Configuration::Validation::RefValOwn Owner(Configuration,
                                                                                      OwnerOptions);
        ExpectConfigurationError(
            Owner.Validate(), {ConfigurationErrorCode::MissingReference, "ProtocolBindings[0].ProtocolId"});
    }

    TEST(PrismTaskC11aConfigurationOrder, KeepsAccountErrorsAheadOfRoutes)
    {
        auto Json = ReplaceFirst(MakeFullConfigurationJson(), "\"Credential\": \"local-token\"",
                                 "\"Credential\": \"\"");
        Json = ReplaceFirst(std::move(Json), "  \"Routes\": [],",
                            "  \"Routes\": [{\"Id\":\"route-empty\",\"Match\":\"\",\"Target\":\"\"}],");

        ExpectConfigurationError(ParseWithoutSecrets(Json),
                                 {ConfigurationErrorCode::InvalidValue, "Accounts[0]"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        Configuration.Accounts.front().Credential.clear();
        Configuration.Routes.push_back({"route-empty", "", ""});
        ExpectConfigurationError(ValidateWithStaticSnapshot(Configuration),
                                 {ConfigurationErrorCode::InvalidValue, "Accounts[0]"});
    }

    TEST(PrismTaskC11aBindingOrder, KeepsProtocolReferencesAheadOfNestedRules)
    {
        auto Json = ReplaceFirst(MakeFullConfigurationJson(), "\"ProtocolId\": \"protocol-socks5\"",
                                 "\"ProtocolId\": \"missing-protocol\"");
        Json = ReplaceFirst(std::move(Json), "\"Pattern\": \"example.com\"",
                            "\"Pattern\": \"bad..example.com\"");
        Json = ReplaceFirst(std::move(Json), "\"MuxModes\": [\"Smux\", \"Yamux\"]",
                            "\"MuxModes\": [\"Unknown\"]");

        ExpectConfigurationError(
            ParseWithoutSecrets(Json),
            {ConfigurationErrorCode::MissingReference, "ProtocolBindings[0].ProtocolId"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        auto& Binding = Configuration.ProtocolBindings.front();
        Binding.ProtocolId = "missing-protocol";
        Binding.Recognition.Pattern = "bad..example.com";
        Binding.MuxModes = {"Unknown"};
        ExpectConfigurationError(
            ValidateWithStaticSnapshot(Configuration),
            {ConfigurationErrorCode::MissingReference, "ProtocolBindings[0].ProtocolId"});
    }

    TEST(PrismTaskC11aBindingOrder, KeepsCarrierCompatibilityAheadOfNestedRules)
    {
        auto Binding = ReplaceFirst(std::string(NativeBinding), "protocol-socks5", "protocol-anytls");
        Binding = ReplaceFirst(std::move(Binding), "carrier-native", "carrier-reality");
        Binding = ReplaceFirst(std::move(Binding), "\"Pattern\": \"example.com\"",
                               "\"Pattern\": \"bad..example.com\"");
        Binding = ReplaceFirst(std::move(Binding), "\"MuxModes\": [\"Smux\", \"Yamux\"]",
                               "\"MuxModes\": [\"Unknown\"]");
        const auto Json = MakeConfigurationJson(AnyTlsProtocol, RealityCarrier, Binding);

        ExpectConfigurationError(ParseWithoutSecrets(Json),
                                 {ConfigurationErrorCode::InvalidValue, "ProtocolBindings[0].CarrierId"});

        const auto Base = ParseWithoutSecrets(MakeConfigurationJson(AnyTlsProtocol, RealityCarrier, {}));
        ASSERT_TRUE(Base.has_value());
        if (!Base)
        {
            return;
        }
        auto Configuration = *Base;
        Prism::Contract::ProtocolBindingConfiguration InvalidBinding;
        InvalidBinding.Id = "binding-anytls";
        InvalidBinding.ProtocolId = "protocol-anytls";
        InvalidBinding.CarrierId = "carrier-reality";
        InvalidBinding.MuxModes = {"Unknown"};
        InvalidBinding.Recognition.Pattern = "bad..example.com";
        Configuration.ProtocolBindings.push_back(std::move(InvalidBinding));
        ExpectConfigurationError(ValidateWithStaticSnapshot(Configuration),
                                 {ConfigurationErrorCode::InvalidValue, "ProtocolBindings[0].CarrierId"});
    }

    TEST(PrismTaskC11aBindingOrder, KeepsRecognitionMuxAndCapabilityOrder)
    {
        const auto BaseJson = MakeHttpConfigurationJson();
        auto RecognitionJson =
            ReplaceFirst(BaseJson, "\"Pattern\": \"example.com\"", "\"Pattern\": \"bad..example.com\"");
        RecognitionJson =
            ReplaceFirst(std::move(RecognitionJson), "\"MuxModes\": []", "\"MuxModes\": [\"Smux\"]");
        auto MuxJson = ReplaceFirst(BaseJson, "\"MuxModes\": []", "\"MuxModes\": [\"Unknown\"]");
        auto CapabilityJson = ReplaceFirst(BaseJson, "\"MuxModes\": []", "\"MuxModes\": [\"Smux\"]");
        CapabilityJson = ReplaceFirst(std::move(CapabilityJson), "\"Credential\": \"local-token\"",
                                      "\"Credential\": \"\"");

        ExpectConfigurationError(
            ParseWithStaticSnapshot(RecognitionJson),
            {ConfigurationErrorCode::InvalidValue, "ProtocolBindings[0].Recognition.Pattern"});
        ExpectConfigurationError(ParseWithStaticSnapshot(MuxJson),
                                 {ConfigurationErrorCode::UnknownMuxMode, "ProtocolBindings[0].MuxModes[0]"});
        ExpectConfigurationError(ParseWithStaticSnapshot(CapabilityJson),
                                 {ConfigurationErrorCode::MissingCapability, "ProtocolBindings[0].MuxModes"});

        const auto Base = ParseWithoutSecrets(BaseJson);
        ASSERT_TRUE(Base.has_value());
        if (!Base)
        {
            return;
        }

        auto RecognitionConfiguration = *Base;
        RecognitionConfiguration.ProtocolBindings.front().Recognition.Pattern = "bad..example.com";
        RecognitionConfiguration.ProtocolBindings.front().MuxModes = {"Smux"};
        ExpectConfigurationError(
            ValidateWithStaticSnapshot(RecognitionConfiguration),
            {ConfigurationErrorCode::InvalidValue, "ProtocolBindings[0].Recognition.Pattern"});

        auto MuxConfiguration = *Base;
        MuxConfiguration.ProtocolBindings.front().MuxModes = {"Unknown"};
        ExpectConfigurationError(ValidateWithStaticSnapshot(MuxConfiguration),
                                 {ConfigurationErrorCode::UnknownMuxMode, "ProtocolBindings[0].MuxModes[0]"});

        auto CapabilityConfiguration = *Base;
        CapabilityConfiguration.ProtocolBindings.front().MuxModes = {"Smux"};
        CapabilityConfiguration.Accounts.front().Credential.clear();
        ExpectConfigurationError(ValidateWithStaticSnapshot(CapabilityConfiguration),
                                 {ConfigurationErrorCode::MissingCapability, "ProtocolBindings[0].MuxModes"});
    }

    TEST(PrismTaskC11cReferenceGraphOrder, KeepsMissingBindingReferenceAheadOfLaterDuplicateId)
    {
        auto Json = ReplaceFirst(MakeFullConfigurationJson(), "\"ProtocolId\": \"protocol-socks5\"",
                                 "\"ProtocolId\": \"missing-protocol\"");
        Json = ReplaceFirst(std::move(Json), "\"Id\": \"local\"", "\"Id\": \"tcp-main\"");

        ExpectConfigurationError(
            ParseWithoutSecrets(Json),
            {ConfigurationErrorCode::MissingReference, "ProtocolBindings[0].ProtocolId"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        Configuration.ProtocolBindings.front().ProtocolId = "missing-protocol";
        Configuration.Accounts.front().Id = "tcp-main";
        ExpectConfigurationError(
            ValidateWithStaticSnapshot(Configuration),
            {ConfigurationErrorCode::MissingReference, "ProtocolBindings[0].ProtocolId"});
    }

    TEST(PrismTaskC11cReferenceGraphOrder, KeepsDuplicateBindingIdAheadOfLaterMissingReference)
    {
        auto Json =
            ReplaceFirst(MakeFullConfigurationJson(), "\"Id\": \"binding-socks5\"", "\"Id\": \"tcp-main\"");
        Json = ReplaceFirst(std::move(Json), "\"ProtocolId\": \"protocol-socks5\"",
                            "\"ProtocolId\": \"missing-protocol\"");

        ExpectConfigurationError(ParseWithoutSecrets(Json),
                                 {ConfigurationErrorCode::DuplicateId, "ProtocolBindings[0].Id"});

        const auto ParsedConfiguration = MakeFullConfiguration();
        ASSERT_TRUE(ParsedConfiguration.has_value());
        if (!ParsedConfiguration)
        {
            return;
        }
        auto Configuration = *ParsedConfiguration;
        Configuration.ProtocolBindings.front().Id = "tcp-main";
        Configuration.ProtocolBindings.front().ProtocolId = "missing-protocol";
        ExpectConfigurationError(ValidateWithStaticSnapshot(Configuration),
                                 {ConfigurationErrorCode::DuplicateId, "ProtocolBindings[0].Id"});
    }

    TEST(PrismTaskC11cReferenceGraphOrder, KeepsCarrierAmbiguityAheadOfLaterAccountErrors)
    {
        auto Json = ReplaceFirst(MakeCarrierAmbiguityJson(), "\"Credential\": \"local-token\"",
                                 "\"Credential\": \"\"");
        Json = ReplaceFirst(std::move(Json), "\"Id\": \"local\"", "\"Id\": \"tcp-main\"");

        ExpectConfigurationError(ParseWithoutSecrets(Json),
                                 {ConfigurationErrorCode::InvalidValue, "Carriers[1].Match"});

        const auto Base = MakeFullConfiguration();
        ASSERT_TRUE(Base.has_value());
        if (!Base)
        {
            return;
        }
        auto Configuration = *Base;
        auto SecondaryCarrier = Configuration.Carriers.front();
        SecondaryCarrier.Id = "carrier-secondary";
        Configuration.Carriers.push_back(std::move(SecondaryCarrier));
        Configuration.ProtocolBindings.front().Priority = 0;
        auto SecondaryBinding = Configuration.ProtocolBindings.front();
        SecondaryBinding.Id = "binding-secondary";
        SecondaryBinding.CarrierId = "carrier-secondary";
        SecondaryBinding.Recognition.Pattern = "other.example.com";
        Configuration.ProtocolBindings.push_back(std::move(SecondaryBinding));
        Configuration.Accounts.front().Id = "tcp-main";
        Configuration.Accounts.front().Credential.clear();
        ExpectConfigurationError(ValidateWithStaticSnapshot(Configuration),
                                 {ConfigurationErrorCode::InvalidValue, "Carriers[1].Match"});
    }

} // namespace
