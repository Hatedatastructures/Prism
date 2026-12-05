/**
 * @file CfgHelp.hpp
 * @brief 配置测试共享的夹具与构造辅助。
 */
#pragma once

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <Prism/Application/Configuration/Config.hpp>
#include <Prism/Composition/Builtin/Registry.hpp>
#include <Prism/Composition/Builtin/ProtoBuilt.hpp>
#include <Prism/Runtime/GenPublish.hpp>
#include <Prism/Runtime/Worker.hpp>

namespace
{

    /** @brief 配置测试使用的基础内建配置类型。 */
    using Prism::Application::Configuration::BuiltinConfiguration;
    /** @brief 配置测试使用的载体配置类型。 */
    using Prism::Contract::CarrConfig;
    /** @brief 配置测试检查的错误分类类型。 */
    using Prism::Application::Configuration::ConfigurationErrorCode;
    /** @brief 配置测试检查的配置代次类型。 */
    using Prism::Application::Configuration::ConfigGen;
    /** @brief 配置测试使用的代次构造选项类型。 */
    using Prism::Application::Configuration::GenerationBuildOptions;
    /** @brief 配置测试驱动的代次构造器类型。 */
    using Prism::Application::Configuration::GenBuilder;
    /** @brief 配置测试使用的原生 TLS 选项类型。 */
    using Prism::Contract::NativeTlsOptions;
    /** @brief 配置测试使用的协议配置类型。 */
    using Prism::Contract::ProtConfig;
    /** @brief 配置测试使用的协议绑定配置类型。 */
    using Prism::Contract::ProtocolBindingConfiguration;
    /** @brief 配置测试读写的基础配置类型。 */
    using Prism::Application::Configuration::PrismCfg;
    /** @brief 配置测试使用的 REALITY 选项类型。 */
    using Prism::Contract::RealityOptions;
    /** @brief 配置测试使用的 Restls 选项类型。 */
    using Prism::Contract::RestlsOptions;
    /** @brief 配置测试使用的 ShadowTLS 选项类型。 */
    using Prism::Contract::ShadowTlsOptions;
    /** @brief 配置测试驱动的 JSON 解析器类型。 */
    using Prism::Application::Configuration::CfgParser;
    /** @brief 配置测试驱动的完整校验器类型。 */
    using Prism::Application::Configuration::CfgValid;
    /** @brief 配置测试驱动的热重载控制器类型。 */
    using Prism::Application::Configuration::ReloadCtrl;
    /** @brief 配置测试发送的热重载请求类型。 */
    using Prism::Application::Configuration::ReloadRequest;
    /** @brief 代次发布准备结果的确认类型。 */
    using Prism::Runtime::GenerationPrepareAck;
    /** @brief 代次发布准备结果的状态类型。 */
    using Prism::Runtime::GenerationPrepareStatus;
    /** @brief 配置测试使用的代次发布器类型。 */
    using Prism::Runtime::GenPublish;
    /** @brief 内建描述符使用的单项能力类型。 */
    using Prism::Composition::Builtin::Capability;
    /** @brief 内建描述符使用的能力集合类型。 */
    using Prism::Composition::Builtin::CapSet;
    /** @brief 配置测试注册的内建描述符类型。 */
    using Prism::Composition::Builtin::BuiltinDescriptor;
    /** @brief 冻结内建注册表使用的请求类型。 */
    using Prism::Composition::Builtin::FreezeRequest;
    /** @brief 配置测试使用的内建注册表类型。 */
    using Prism::Composition::Builtin::Registry;
    /** @brief 注册静态内建集合使用的选项类型。 */
    using Prism::Composition::Builtin::StaticBuiltinOptions;

    /** @brief 配置测试使用的最小合法 JSON 文本。 */
    constexpr std::string_view ValidJson = R"json(
{
  "SchemaVersion": 1,
  "Runtime": {
    "WorkerCount": 2,
    "RequiredCapabilities": [],
    "SessionTimeout": 30000
  },
  "Listeners": {
    "Tcp": [{"Id": "tcp-main", "Address": "127.0.0.1", "Port": 1080, "Timeout": 5000}],
    "Udp": [{"Id": "udp-main", "Address": "127.0.0.1", "Port": 1081, "Timeout": 5000}],
    "Quic": [{"Id": "quic-main", "Address": "127.0.0.1", "Port": 1081, "Timeout": 5000}],
    "Timeout": 5000
  },
  "Builtins": [],
  "Protocols": [],
  "Carriers": [],
  "ProtocolBindings": [],
  "Accounts": [{"Id": "local", "SecretRef": "", "Credential": "local-token"}],
  "Routes": [],
  "Dns": {"Servers": ["1.1.1.1"], "Timeout": 1000},
  "Logging": {
    "Level": "Info",
    "Directory": "logs",
    "FileName": "prism.log",
    "Console": false,
    "RotateBytes": 67108864,
    "RotateFiles": 8,
    "FlushIntervalMs": 250
  },
  "Trace": {
    "IncludeCorrelation": true,
    "IncludeWorker": true,
    "IncludeSession": true,
    "IncludeStream": false
  },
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
    auto ReplaceFirst(std::string Value, std::string_view From, std::string_view To)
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
     * @brief 以给定初始能力冻结一个空注册表。
     * @param Capabilities 注册表的初始能力集合。
     * @return 冻结成功时返回共享快照，失败时返回空指针。
     */
    auto MakeBuiltinSnapshot(const CapSet Capabilities)
        -> std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap>
    {
        Registry RegistryValue({.InitialCapabilities = Capabilities});
        auto Frozen = RegistryValue.Freeze(FreezeRequest{});
        if (Frozen)
        {
            return *Frozen;
        }
        return nullptr;
    }

    /**
     * @brief 注册静态内建项并冻结测试快照。
     * @param Options 借用至调用返回的注册选项。
     * @return 注册和冻结成功时返回快照，否则返回空指针。
     */
    auto MakeStaticBuiltinSnapshot(const StaticBuiltinOptions& Options = {})
        -> std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap>
    {
        auto RegistryValue = Prism::Composition::Builtin::MakeStaticBuiltinRegistry();
        if (!Prism::Composition::Builtin::RegisterStaticBuiltins(RegistryValue, Options))
        {
            return nullptr;
        }
        const auto Frozen = RegistryValue.Freeze(FreezeRequest{});
        if (Frozen)
        {
            return *Frozen;
        }
        return nullptr;
    }

    /**
     * @brief 构造使用指定内建名称的协议配置。
     * @param Builtin 按值接收的内建名称。
     * @return 填入名称、内建项及 protocol- 前缀标识的配置。
     */
    auto MakeProtocolConfiguration(std::string Builtin)
        -> Prism::Contract::ProtConfig
    {
        Prism::Contract::ProtConfig Protocol;
        Protocol.Id = "protocol-" + Builtin;
        Protocol.Name = Builtin;
        Protocol.Builtin = std::move(Builtin);
        return Protocol;
    }

    /**
     * @brief 构造带固定 TLS 匹配选项的承载配置。
     * @param Builtin 按值接收的内建名称。
     * @return 填入测试名称、匹配条件及证书路径的配置。
     */
    auto MakeNativeCarrierConfiguration(std::string Builtin)
        -> CarrConfig
    {
        CarrConfig Carrier;
        Carrier.Id = "carrier-" + Builtin;
        Carrier.Name = Builtin;
        Carrier.Builtin = std::move(Builtin);
        Carrier.Match.ServerNames = {"example.com"};
        Carrier.Match.Alpn = {"h2"};
        Carrier.Match.Priority = 7;
        Carrier.Match.Fallback = true;
        Carrier.Options = NativeTlsOptions{"cert.pem", "key.pem"};
        return Carrier;
    }

    /** @brief 保存内建描述符测试使用的类型、名称及能力。 */
    struct BuiltinDescriptorFixture final
    {
        /** @brief 内建项的 kind 标识。 */
        std::string_view Kind;
        /** @brief 内建项的显示名称。 */
        std::string_view Name;
        /** @brief 内建项向注册表提供的核心能力。 */
        CapSet Provides{};
        /** @brief 测试注册表的初始核心能力。 */
        CapSet InitialCapabilities{};
    };

    /**
     * @brief 注册测试描述符并冻结快照。
     * @param Fixture 借用至调用返回的描述符和初始能力。
     * @return 注册和冻结成功时返回快照，否则返回空指针。
     */
    auto MakeDescriptorSnapshot(const BuiltinDescriptorFixture& Fixture)
        -> std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap>
    {
        Registry RegistryValue({.InitialCapabilities = Fixture.InitialCapabilities});
        BuiltinDescriptor Descriptor;
        Descriptor.Kind = Prism::KindId::From(Fixture.Kind);
        Descriptor.Name = Prism::NameId::From(Fixture.Name);
        Descriptor.Provides = Fixture.Provides;
        Descriptor.Callback =
            [](const Prism::Composition::Builtin::BuiltinRequest&) -> Prism::Foundation::Expected<void>
        { return {}; };
        if (!RegistryValue.Register(std::move(Descriptor)))
        {
            return nullptr;
        }
        const auto Frozen = RegistryValue.Freeze(FreezeRequest{});
        if (Frozen)
        {
            return *Frozen;
        }
        return nullptr;
    }

    /** @brief 保存协议绑定测试的内建标识、传输开关与复用模式。 */
    struct ProtocolBindingFixture final
    {
        /** @brief 协议引用内建项的标准化名称。 */
        std::string_view Builtin;
        /** @brief 是否启用 TCP 绑定。 */
        bool TcpEnabled{true};
        /** @brief 是否启用 UDP 绑定。 */
        bool UdpEnabled{false};
        /** @brief 绑定接受的多路复用模式。 */
        std::vector<std::string> MuxModes;
    };

    /**
     * @brief 解析内置的基础测试配置。
     * @return 解析后的配置值。
     * @note 假定解析成功；失败时先记录断言，随后仍无条件解引用结果。
     */
    auto ParseValid()
        -> PrismCfg;

    /**
     * @brief 基于内置配置添加一个协议和绑定。
     * @param Fixture 借用至调用返回的内建名称及绑定选项。
     * @return 添加测试协议及其绑定后的配置。
     */
    auto MakeBoundProtocolConfiguration(const ProtocolBindingFixture& Fixture)
        -> PrismCfg
    {
        auto Configuration = ParseValid();
        Configuration.Protocols.push_back(Prism::Contract::ProtConfig{"protocol-test",
                                                                                 std::string(Fixture.Builtin),
                                                                                 std::string(Fixture.Builtin),
                                                                                 {}});

        Prism::Contract::ProtocolBindingConfiguration Binding;
        Binding.Id = "binding-test";
        Binding.ProtocolId = "protocol-test";
        Binding.TcpEnabled = Fixture.TcpEnabled;
        Binding.UdpEnabled = Fixture.UdpEnabled;
        Binding.MuxModes = Fixture.MuxModes;
        Configuration.ProtocolBindings.push_back(std::move(Binding));
        return Configuration;
    }

    /**
     * @brief 解析已知有效的配置文本并断言成功。
     * @return 解析得到的配置副本。
     */
    auto ParseValid()
        -> Prism::Application::Configuration::PrismCfg
    {
        const auto Parsed = CfgParser::ParseJson(ValidJson);
        EXPECT_TRUE(Parsed.has_value()) << Parsed.error().Message;
        return *Parsed;
    }

    /**
     * @brief 将协议、承载和绑定片段插入基础配置文本。
     * @param Protocols 借用的协议数组内容片段。
     * @param Carriers 借用的承载数组内容片段。
     * @param Bindings 借用的绑定数组内容片段。
     * @return 替换基础模板得到的配置文本。
     * @note 片段原样插入，不进行 JSON 转义或校验。
     */
    auto MakeConfigurationJson(std::string_view Protocols, std::string_view Carriers,
                               std::string_view Bindings)
        -> std::string
    {
        auto Json = ReplaceFirst(std::string(ValidJson), "\"Protocols\": [],",
                                 "\"Protocols\": [" + std::string(Protocols) + "],");
        Json = ReplaceFirst(std::move(Json), "\"Carriers\": [],\n  \"ProtocolBindings\": [],",
                            "\"Carriers\": [" + std::string(Carriers) + "],\n  \"ProtocolBindings\": [" +
                                std::string(Bindings) + "],");
        return Json;
    }

    /** @brief 使用本地证书文件的 Native TLS 承载片段。 */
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

    /** @brief AnyTLS 协议配置片段。 */
    constexpr std::string_view AnyTlsProtocol = R"json(
{
  "Id": "protocol-anytls",
  "Name": "anytls",
  "Builtin": "anytls",
  "Requires": []
}
)json";

    /** @brief SOCKS5 协议配置片段。 */
    constexpr std::string_view NativeProtocol = R"json(
{
  "Id": "protocol-socks5",
  "Name": "socks5",
  "Builtin": "socks5",
  "Requires": []
}
)json";

    /** @brief SOCKS5 到 Native TLS 的完整绑定片段。 */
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

    /** @brief 保存载体绑定测试的标识、优先级和传输开关。 */
    struct CarrierBindingFixture final
    {
        /** @brief 待生成绑定的标识。 */
        std::string Id;
        /** @brief 绑定引用的承载标识。 */
        std::string CarrierId;
        /** @brief 承载绑定选择优先级。 */
        std::int32_t Priority{0};
        /** @brief 是否启用 TCP 绑定。 */
        bool TcpEnabled{true};
        /** @brief 是否启用 UDP 绑定。 */
        bool UdpEnabled{false};
    };

    /** @brief 用于生成载体绑定 JSON 的占位文本。 */
    constexpr std::string_view CarrierBindingTemplate = R"json(
{
  "Id": "@BindingId@",
  "ProtocolId": "protocol-socks5",
  "CarrierId": "@CarrierId@",
  "TcpEnabled": @TcpEnabled@,
  "UdpEnabled": @UdpEnabled@,
  "MuxModes": [],
  "Priority": @Priority@,
  "Recognition": {}
}
)json";

    /**
     * @brief 将绑定参数填入测试 JSON 模板。
     * @param Fixture 借用至调用返回的绑定参数。
     * @return 填入标识、传输开关和优先级的文本。
     * @note 标识原样嵌入 JSON 字符串，不进行转义。
     */
    auto MakeCarrierBindingJson(const CarrierBindingFixture& Fixture)
        -> std::string
    {
        auto Json = ReplaceFirst(std::string(CarrierBindingTemplate), "@BindingId@", Fixture.Id);
        Json = ReplaceFirst(std::move(Json), "@CarrierId@", Fixture.CarrierId);
        const char* TcpEnabled = "false";
        if (Fixture.TcpEnabled)
        {
            TcpEnabled = "true";
        }
        const char* UdpEnabled = "false";
        if (Fixture.UdpEnabled)
        {
            UdpEnabled = "true";
        }
        Json = ReplaceFirst(std::move(Json), "@TcpEnabled@", TcpEnabled);
        Json = ReplaceFirst(std::move(Json), "@UdpEnabled@", UdpEnabled);
        return ReplaceFirst(std::move(Json), "@Priority@", std::to_string(Fixture.Priority));
    }

    /** @brief REALITY 承载配置片段。 */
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

    /** @brief ShadowTLS 承载配置片段。 */
    constexpr std::string_view ShadowTlsCarrier = R"json(
{
  "Id": "carrier-shadowtls",
  "Name": "shadowtls",
  "Builtin": "shadowtls",
  "Requires": [],
  "Match": {"ServerNames": ["www.apple.com"]},
  "Options": {
    "Type": "ShadowTls",
    "Version": 3,
    "PasswordSecretRef": "secret/shadowtls/password",
    "HandshakeDest": "www.apple.com:443",
    "ServerNames": ["www.apple.com"],
    "StrictMode": true,
    "HandshakeTimeoutMs": 5000
  }
}
)json";

    /** @brief TrustTunnel 承载配置片段。 */
    constexpr std::string_view TrustTunnelCarrier = R"json(
{
  "Id": "carrier-trusttunnel",
  "Name": "trusttunnel",
  "Builtin": "trusttunnel",
  "Requires": [],
  "Options": {
    "Type": "NativeTls",
    "CertificateFile": "cert.pem",
    "PrivateKeyFile": "key.pem"
  }
}
)json";

    /** @brief Restls 承载配置片段。 */
    constexpr std::string_view RestlsCarrier = R"json(
{
  "Id": "carrier-restls",
  "Name": "restls",
  "Builtin": "restls",
  "Requires": [],
  "Options": {
    "Type": "Restls",
    "ServerNames": ["www.example.com"],
    "Host": "www.example.com:443",
    "PasswordSecretRef": "secret/restls/password",
    "VersionHint": "tls13",
    "RestlsScript": "300?100<1",
    "HandshakeTimeoutMs": 5000
  }
}
)json";

    /** @brief WebSocket 承载配置片段。 */
    constexpr std::string_view WebSocketCarrier = R"json(
{
  "Id": "carrier-websocket",
  "Name": "websocket",
  "Builtin": "ws",
  "Requires": [],
  "Options": {"Type": "WebSocket", "Path": "/ws", "Host": "www.example.com"}
}
)json";

} // namespace
