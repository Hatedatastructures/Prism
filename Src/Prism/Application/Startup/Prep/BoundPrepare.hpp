/**
 * @file BoundPrepare.hpp
 * @brief 启动监听器前解析地址和准备 TLS。
 */
#pragma once

#include <Prism/Application/App.hpp>
#include <Prism/Application/Assembly/Account.hpp>
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Application/Configuration/Model/Config.hpp>
#include <Prism/Application/RunSnapshot.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Diagnostic.hpp>
#include <Prism/Application/Startup/Tasks/Errors.hpp>
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Text/Redaction.hpp>
#include <Prism/Network/Boundary/PacketDispatch.hpp>
#include <Prism/Network/Boundary/QuicGateway.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/Packet/Classifier.hpp>
#include <Prism/Network/Packet/Listener.hpp>
#include <Prism/Protocols/Tls/EchPrepare.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Services.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/ssl.h>

#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Application::BoundaryStartup
{
    /**
     * @brief 按 h3、tuic、h2、HTTP/1.1 顺序选择客户端提供的 ALPN。
     * @param 1 OpenSSL 服务端会话；当前未使用。
     * @param[out] Out 接收指向所选协议字节的指针。
     * @param[out] OutLength 接收所选协议字节数的指针。
     * @param In 客户端提供的 ALPN 线格式列表。
     * @param InLength 客户端 ALPN 列表的字节数。
     * @param 6 OpenSSL 回调参数；当前未使用。
     * @return 找到协议时返回 SSL_TLSEXT_ERR_OK，否则返回 SSL_TLSEXT_ERR_NOACK。
     */
    inline auto SelectNativeTlsAlpn(SSL* Ssl, const unsigned char** Out, unsigned char* OutLength,
        const unsigned char* In, const unsigned int InLength, void*)
        -> int
    {
        static constexpr unsigned char H3[] = {0x02, 'h', '3'};
        static constexpr unsigned char Tuic[] = {0x04, 't', 'u', 'i', 'c'};
        static constexpr unsigned char H2[] = {0x02, 'h', '2'};
        static constexpr unsigned char Http11[] = {0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'};
        if (Ssl != nullptr && SSL_is_quic(Ssl) != 0)
        {
            const std::array<std::span<const unsigned char>, 2> QuicProtocols{H3, Tuic};
            for (const auto Protocol : QuicProtocols)
            {
                if (SSL_select_next_proto(const_cast<unsigned char**>(Out), OutLength, Protocol.data(),
                        static_cast<unsigned int>(Protocol.size()), In, InLength) == OPENSSL_NPN_NEGOTIATED)
                {
                    return SSL_TLSEXT_ERR_OK;
                }
            }
            return SSL_TLSEXT_ERR_NOACK;
        }
        const std::array<std::span<const unsigned char>, 2> TcpProtocols{H2, Http11};
        for (const auto Protocol : TcpProtocols)
        {
            if (SSL_select_next_proto(const_cast<unsigned char**>(Out), OutLength, Protocol.data(),
                    static_cast<unsigned int>(Protocol.size()), In, InLength) == OPENSSL_NPN_NEGOTIATED)
            {
                return SSL_TLSEXT_ERR_OK;
            }
        }
        return SSL_TLSEXT_ERR_NOACK;
    }

    /** @brief 边界启动使用的应用运行时状态。 */
    using RuntimeState = Prism::Application::App::AppState;

    /**
     * @brief 将 localhost 或数值地址文本解析为 IP 地址。
     * @param Text 要解析的地址文本。
     * @param Path 失败结果中的配置路径。
     * @return 成功时返回 IP 地址，文本无效时返回绑定错误。
     */
    [[nodiscard]] inline auto MakeAddress(const std::string& Text, std::string Path)
        -> std::expected<Net::ip::address, StartupError>
    {
        if (Text == "localhost")
        {
            return Net::ip::address_v4::loopback();
        }
        boost::system::error_code Error;
        const auto Address = Net::ip::make_address(Text, Error);
        if (Error)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Bind, std::move(Path),
                "invalid listen address: " + Text));
        }
        return Address;
    }

    /**
     * @brief 将 TCP listener 配置转换为端点。
     * @param Configured TCP listener 的地址和端口配置。
     * @param Index 从零开始的 listener 索引。
     * @return 成功时返回 TCP 端点，地址无效时返回绑定错误。
     */
    [[nodiscard]] inline auto MakeEndpoint(const Configuration::ListenerEndpoint& Configured,
        const std::size_t Index)
        -> std::expected<Net::ip::tcp::endpoint, StartupError>
    {
        const auto Address =
            MakeAddress(Configured.Address, "Listeners.Tcp[" + std::to_string(Index) + "].Address");
        if (!Address)
        {
            return std::unexpected(Address.error());
        }
        return Net::ip::tcp::endpoint(*Address, Configured.Port);
    }

    /**
     * @brief 将 UDP listener 配置转换为端点。
     * @param Configured UDP listener 的地址和端口配置。
     * @return 成功时返回 UDP 端点，地址无效时返回绑定错误。
     */
    [[nodiscard]] inline auto MakeUdpEndpoint(const Configuration::ListenerEndpoint& Configured)
        -> std::expected<Net::ip::udp::endpoint, StartupError>
    {
        const auto Address = MakeAddress(Configured.Address, "Listeners.Udp[0].Address");
        if (!Address)
        {
            auto Error = Address.error();
            Error.Path = "Listeners.Udp[0].Address";
            Error.Message = "invalid UDP listen address: " + Configured.Address;
            return std::unexpected(std::move(Error));
        }
        return Net::ip::udp::endpoint(*Address, Configured.Port);
    }

    /**
     * @brief 相对于配置文件目录解析配置内的路径。
     * @param ConfigurationPath 当前配置文件的路径。
     * @param ConfiguredPath 配置中保存的路径。
     * @return 绝对路径原样返回，相对路径按配置文件目录解析。
     */
    [[nodiscard]] inline auto ResolveConfigurationPath(const std::filesystem::path& ConfigurationPath,
        const std::string& ConfiguredPath)
        -> std::filesystem::path
    {
        const std::filesystem::path Path(ConfiguredPath);
        if (Path.is_absolute() || ConfigurationPath.parent_path().empty())
        {
            return Path;
        }
        return ConfigurationPath.parent_path() / Path;
    }

    /**
     * @brief 按配置准备可共享的服务端原生 TLS 上下文。
     * @param ConfigurationValue 提供 TLS、实例和 ECH 设置的配置。
     * @param ConfigurationPath 用于解析证书和密钥相对路径的配置文件。
     * @return 没有原生 TLS 配置时为空上下文，成功时返回已配置上下文，失败时返回配置错误。
     */
    [[nodiscard]] inline auto MakeNativeTlsContext(const Configuration::PrismConfig& ConfigurationValue,
        const std::filesystem::path& ConfigurationPath)
        -> std::expected<std::shared_ptr<Net::ssl::context>, StartupError>
    {
        std::string CertificateFile = ConfigurationValue.NativeTls.CertificateFile;
        std::string PrivateKeyFile = ConfigurationValue.NativeTls.PrivateKeyFile;
        bool Enabled = ConfigurationValue.NativeTls.Enabled;
        if (!Enabled)
        {
            for (const auto& Carrier : ConfigurationValue.Carriers)
            {
                if (Carrier.Builtin != "native" ||
                    !std::holds_alternative<Prism::Contract::NativeTlsOptions>(Carrier.Options))
                {
                    continue;
                }
                const auto& Options = std::get<Prism::Contract::NativeTlsOptions>(Carrier.Options);
                CertificateFile = Options.CertificateFile;
                PrivateKeyFile = Options.PrivateKeyFile;
                Enabled = true;
                break;
            }
        }
        if (!Enabled)
        {
            if (ConfigurationValue.NativeTls.Ech.Enabled)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                    "NativeTls.Ech", "ECH server keys require a Native TLS context"));
            }
            return std::shared_ptr<Net::ssl::context>{};
        }
        const auto Certificate = ResolveConfigurationPath(ConfigurationPath, CertificateFile);
        const auto PrivateKey = ResolveConfigurationPath(ConfigurationPath, PrivateKeyFile);
        try
        {
            auto Context = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
            auto ContextOptions = Net::ssl::context::default_workarounds | Net::ssl::context::no_sslv2 |
                Net::ssl::context::no_sslv3 | Net::ssl::context::no_tlsv1 |
                Net::ssl::context::no_tlsv1_1 | Net::ssl::context::single_dh_use;
            std::uint16_t MinProtoVersion = TLS1_2_VERSION;
            if (ConfigurationValue.NativeTls.MinVersion == "TLS1.3")
            {
                ContextOptions |= Net::ssl::context::no_tlsv1_2;
                MinProtoVersion = TLS1_3_VERSION;
            }
            Context->set_options(ContextOptions);
            if (!SSL_CTX_set_min_proto_version(Context->native_handle(), MinProtoVersion))
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                    "NativeTls.MinVersion", "failed to apply minimum TLS protocol version"));
            }
            (void)SSL_CTX_set_options(Context->native_handle(),
                SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
            (void)SSL_CTX_set_mode(Context->native_handle(),
                SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                    SSL_MODE_RELEASE_BUFFERS);
            (void)SSL_CTX_set_session_cache_mode(Context->native_handle(), SSL_SESS_CACHE_SERVER);
            (void)SSL_CTX_sess_set_cache_size(Context->native_handle(), 16384U);
            (void)SSL_CTX_set_timeout(Context->native_handle(), 3600U);
            (void)SSL_CTX_set_num_tickets(Context->native_handle(), 2U);
            Context->use_certificate_chain_file(Certificate.string());
            Context->use_private_key_file(PrivateKey.string(), Net::ssl::context::pem);
            if (!SSL_CTX_check_private_key(Context->native_handle()))
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                    "NativeTls.PrivateKeyFile", "NativeTls certificate and private key do not match"));
            }
            if (ConfigurationValue.NativeTls.Ech.Enabled)
            {
                const auto& Ech = ConfigurationValue.NativeTls.Ech;
                auto Prepared = Prism::Ech::PrepareServerKeys(Prism::Ech::ServerKeyFiles{
                    ResolveConfigurationPath(ConfigurationPath, Ech.PrivateKeyFile),
                    ResolveConfigurationPath(ConfigurationPath, Ech.EchConfigFile)});
                if (!Prepared)
                {
                    return std::unexpected(
                        Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration, "NativeTls.Ech",
                            "ECH server key preparation failed (fault=" +
                                std::to_string(static_cast<std::int32_t>(Prepared.error().Code)) + ")"));
                }
                auto Installed =
                    Prism::Ech::InstallServerKeys(Context->native_handle(), std::move(*Prepared));
                if (!Installed)
                {
                    return std::unexpected(
                        Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration, "NativeTls.Ech",
                            "ECH server keys could not be installed (fault=" +
                                std::to_string(static_cast<std::int32_t>(Installed.error().Code)) + ")"));
                }
            }
            // QUIC requires a server-side ALPN selection callback; keep the same
            // context usable by native TCP carriers by selecting only protocols
            // actually offered by the client.
            SSL_CTX_set_alpn_select_cb(Context->native_handle(), SelectNativeTlsAlpn, nullptr);
            return Context;
        }
        catch (const std::exception& Error)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                "NativeTls", "NativeTls context failed: " + std::string(Error.what())));
        }
    }

    /**
     * @brief 解析仅允许回环地址的 Operations 端点。
     * @param Configured address:port 形式的端点文本。
     * @return 地址为回环且端口有效时返回端点，否则返回配置错误。
     */
    [[nodiscard]] inline auto MakeOperationsEndpoint(const std::string_view Configured)
        -> std::expected<Net::ip::tcp::endpoint, StartupError>
    {
        if (Configured.empty())
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                "Operations.Endpoint", "operations Endpoint is required"));
        }

        std::string_view AddressText;
        std::string_view PortText;
        if (Configured.front() == '[')
        {
            const auto Close = Configured.find(']');
            if (Close == std::string_view::npos || Close + 2U > Configured.size() ||
                Configured[Close + 1U] != ':')
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                    "Operations.Endpoint", "operations Endpoint must be address:port"));
            }
            AddressText = Configured.substr(1U, Close - 1U);
            PortText = Configured.substr(Close + 2U);
        }
        else
        {
            const auto Separator = Configured.rfind(':');
            if (Separator == std::string_view::npos || Configured.find(':') != Separator)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                    "Operations.Endpoint", "operations IPv6 endpoints must use brackets"));
            }
            AddressText = Configured.substr(0, Separator);
            PortText = Configured.substr(Separator + 1U);
        }

        const auto Address = MakeAddress(std::string(AddressText), "Operations.Endpoint");
        if (!Address)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                "Operations.Endpoint", Address.error().Message));
        }
        if (!Address->is_loopback())
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                "Operations.Endpoint", "operations listener must use a loopback address"));
        }

        std::uint32_t Port{};
        const auto [End, Error] =
            std::from_chars(PortText.data(), PortText.data() + PortText.size(), Port, 10);
        if (Error != std::errc{} || End != PortText.data() + PortText.size() || Port > 65535U)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                "Operations.Endpoint", "operations port must be between 0 and 65535"));
        }
        return Net::ip::tcp::endpoint(*Address, static_cast<std::uint16_t>(Port));
    }

    /**
     * @brief 用临时 TCP acceptor 检查端点当前能否绑定并监听。
     * @param Endpoint 待检查的 TCP 端点。
     * @param Index 错误路径中从零开始的 listener 索引。
     * @return 预检成功时返回空成功，否则返回绑定错误。
     */
    [[nodiscard]] inline auto CheckBindAvailable(const Net::ip::tcp::endpoint& Endpoint,
        const std::size_t Index)
        -> std::expected<void, StartupError>
    {
        Net::io_context ProbeIo;
        Net::ip::tcp::acceptor Probe(ProbeIo);
        boost::system::error_code Error;
        Probe.open(Endpoint.protocol(), Error);
#if defined(_WIN32)
        // Windows 上 reuse_address 可能允许探测 socket 与已占用 listener 共享端口。
#else
        // Linux 需要复用 recently-closed/TIME_WAIT 端口，且与真实 listener 保持一致。
        if (!Error)
        {
            Probe.set_option(Net::ip::tcp::acceptor::reuse_address(true), Error);
        }
#endif
        if (!Error)
        {
            Probe.bind(Endpoint, Error);
        }
        if (!Error)
        {
            Probe.listen(Net::socket_base::max_listen_connections, Error);
        }
        if (Error)
        {
            boost::system::error_code CloseError;
            Probe.close(CloseError);
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Bind,
                "Listeners.Tcp[" + std::to_string(Index) + "]",
                "TCP listen endpoint is unavailable: " + Error.message()));
        }
        return {};
    }

} // namespace Prism::Application::BoundaryStartup
