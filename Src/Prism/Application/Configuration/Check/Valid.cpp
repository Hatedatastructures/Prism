/**
 * @file Valid.cpp
 * @brief 调度内部校验流水线并返回 typed 结果。
 */

#include <Prism/Application/Configuration/Check/Valid.hpp>
#include <Prism/Application/Configuration/Validation/Orchestrator.hpp>
#include <Prism/Application/Configuration/Validation/Schema.hpp>
#include <Prism/Application/Configuration/ValidationCheck/Capability.hpp>
#include <Prism/Network/DomainName.hpp>

#include <boost/asio/ip/address.hpp>

#include <array>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration::Validation
{
    namespace
    {
        /**
         * @brief 校验 DNS 上游端口文本是否为合法的 1 至 65535 数值。
         * @param PortText 调用期间借用的端口字符串。
         * @param Path 调用期间借用的配置路径。
         * @return 合法时返回空值，否则返回 InvalidValue 配置错误。
         */
        [[nodiscard]] auto ValidateDnsPort(const std::string_view PortText, const std::string& Path)
            -> Result
        {
            std::uint32_t Port = 0U;
            const auto Parsed = std::from_chars(PortText.data(), PortText.data() + PortText.size(), Port);
            if (PortText.empty() || Parsed.ec != std::errc{} ||
                Parsed.ptr != PortText.data() + PortText.size() || Port == 0U || Port > 65535U)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "DNS server port must be in 1..65535");
            }
            return {};
        }
    } // namespace

    auto ValidateDnsServerEntry(std::string_view Entry, const std::string& Path)
        -> Result
    {
        if (Entry.empty())
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path, "DNS server must not be empty");
        }
        for (const char Character : Entry)
        {
            const auto Byte = static_cast<unsigned char>(Character);
            if (Byte <= 0x20U || Byte >= 0x7FU)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "DNS server must not contain whitespace or control characters");
            }
        }
        bool IsHttps = false;
        constexpr std::array<std::string_view, 4> Schemes{"udp://", "tcp://", "tls://", "https://"};
        for (const auto Scheme : Schemes)
        {
            if (Entry.starts_with(Scheme))
            {
                IsHttps = (Scheme == "https://");
                Entry.remove_prefix(Scheme.size());
                break;
            }
        }
        if (Entry.find("://") != std::string_view::npos)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path, "unsupported DNS server scheme");
        }
        if (const auto Slash = Entry.find('/'); Slash != std::string_view::npos)
        {
            if (!IsHttps)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "only https:// DNS servers may include a URL path");
            }
            Entry = Entry.substr(0U, Slash);
        }
        if (Entry.empty())
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path, "DNS server host must not be empty");
        }
        std::string_view Host = Entry;
        if (Entry.starts_with('['))
        {
            const auto Close = Entry.find(']');
            if (Close == std::string_view::npos || Close == 1U)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "malformed bracketed IPv6 DNS server");
            }
            Host = Entry.substr(1U, Close - 1U);
            boost::system::error_code IpError;
            (void)boost::asio::ip::make_address_v6(Host, IpError);
            if (IpError)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "invalid IPv6 literal in DNS server");
            }
            if (Close + 1U < Entry.size())
            {
                if (Entry[Close + 1U] != ':')
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path,
                        "unexpected trailing characters after bracketed DNS server");
                }
                return ValidateDnsPort(Entry.substr(Close + 2U), Path);
            }
            return {};
        }
        if (Entry.find('[') != std::string_view::npos || Entry.find(']') != std::string_view::npos)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path,
                "unexpected bracket in DNS server");
        }
        const auto FirstColon = Entry.find(':');
        const auto LastColon = Entry.rfind(':');
        if (FirstColon != std::string_view::npos)
        {
            if (FirstColon != LastColon)
            {
                boost::system::error_code IpError;
                (void)boost::asio::ip::make_address_v6(Entry, IpError);
                if (IpError)
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path,
                        "invalid bare IPv6 DNS server");
                }
                return {};
            }
            Host = Entry.substr(0U, LastColon);
            if (const auto PortResult = ValidateDnsPort(Entry.substr(LastColon + 1U), Path); !PortResult)
            {
                return PortResult;
            }
        }
        if (Host.empty())
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path, "DNS server host must not be empty");
        }
        boost::system::error_code IpError;
        (void)boost::asio::ip::make_address(Host, IpError);
        if (!IpError || Prism::Network::DomainName::Parse(Host).has_value())
        {
            return {};
        }
        return Failure(ConfigurationErrorCode::InvalidValue, Path, "invalid DNS server host");
    }
} // namespace Prism::Application::Configuration::Validation

namespace Prism::Application::Configuration
{

    auto ConfigValidator::Validate(const PrismConfig& Configuration)
        -> Result
    {
        return Validate(ValidationRequest{Configuration,
            ValidationOptions{.CheckSecrets = true, .CheckCapabilities = true}});
    }

    auto ConfigValidator::Validate(ValidationRequest Request)
        -> Result
    {
        return Validation::ValidateConfiguration(Request);
    }

    auto ConfigValidator::CapabilityFromName(const std::string_view Name)
        -> std::optional<Prism::Composition::Builtin::Capability>
    {
        return Validation::CapabilityFromName(Name);
    }

} // namespace Prism::Application::Configuration
