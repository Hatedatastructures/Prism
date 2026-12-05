/** @file ProvBind.hpp @brief 现存协议测试直接建立正式 Prepared/Binding；测试材料不进入生产。 */
#pragma once
#include <Prism/Protocols/Socks5/Binding.hpp>
#include <Prism/Protocols/Shadowsocks2022/Binding.hpp>
#include <Prism/Protocols/Http1/Binding.hpp>
#include <TestSupport/Prism/ProvAcct.hpp>
#include <Prism/Account/Account.hpp>
#include <Prism/Runtime/GenPublish.hpp>
#include <boost/asio/system_executor.hpp>
#include <array>
#include <cstdint>
#include <expected>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Testing
{
    /** @brief SS2022 夹具使用的固定测试密钥。 */
    inline constexpr std::array<std::uint8_t, 16> Ss2022FixturePsk{
        0xE6, 0x7E, 0x44, 0x4A, 0xEF, 0x79, 0xDE, 0x2F, 0xE9, 0x8C, 0x8A, 0x74, 0xDA, 0x86, 0x6F, 0x1C};

    /**
     * @brief 用测试账户准备并绑定 SOCKS5 夹具。
     * @param Config 服务端配置；未提供认证器时使用测试账户的认证器。
     * @param Services 数据报服务；未提供解析器时使用字面 IP 解析器。
     * @return 创建的共享绑定。
     * @throws std::runtime_error 准备或绑定失败。
     */
    inline auto MakeSocks5Binding(Prism::Socks5::ServerConfig Config,
                                  Prism::Contract::DatagramServices Services = {})
        -> std::shared_ptr<Prism::Socks5::Binding>
    {
        auto Accounts = ProviderAccount(Prism::Account::Credential::Password("provider-fixture"));
        const auto Pin = Accounts->Generation;
        auto Auth = Config.Authenticator;
        if (!Auth)
            Auth = Accounts->Authenticator;
        if (!Services.Resolve)
            Services.Resolve = [](Prism::Network::Target Target)
                -> boost::asio::awaitable<
                    std::expected<boost::asio::ip::udp::endpoint, Prism::Fault::Failure>>
            {
                const auto Address = Prism::Network::IpAddress(Target.Host);
                if (!Address)
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::UnsupportedAddress});
                co_return boost::asio::ip::udp::endpoint(*Address, Target.Port);
            };
        auto Prepared = Prism::Socks5::Prepare(
            {"fixture", Pin, Config},
            {boost::asio::system_executor(), {Pin, Accounts->Credentials, Auth}, std::move(Services)});
        if (!Prepared)
            throw std::runtime_error("SOCKS5 fixture prepare failed");
        auto Bound = Prism::Socks5::Bind(std::move(*Prepared), {});
        if (!Bound)
            throw std::runtime_error("SOCKS5 fixture bind failed");
        return *Bound;
    }

    /**
     * @brief 用指定账户准备并绑定 SS2022 夹具。
     * @param Config 服务端配置；未提供认证器时使用账户夹具中的认证器。
     * @param Accounts 非空账户夹具。
     * @return 创建的共享 binding。
     * @throws std::runtime_error 准备或绑定失败。
     */
    inline auto MakeSs2022Binding(Prism::Shadowsocks2022::ServerConfig Config,
                                  std::shared_ptr<ProvAcct> Accounts)
        -> std::shared_ptr<Prism::Shadowsocks2022::Binding>
    {
        const auto Pin = Accounts->Generation;
        auto Auth = Config.Authenticator;
        if (!Auth)
            Auth = Accounts->Authenticator;
        auto Prepared = Prism::Shadowsocks2022::Prepare(
            {"fixture", Pin, {.TimeWindow = Config.TimeWindow}},
            {boost::asio::system_executor(), {Pin, Accounts->Credentials, Auth}, {}, {}, {}});
        if (!Prepared)
            throw std::runtime_error("SS2022 fixture prepare failed");
        auto Bound = Prism::Shadowsocks2022::Bind(std::move(*Prepared), {});
        if (!Bound)
            throw std::runtime_error("SS2022 fixture bind failed");
        return *Bound;
    }

    /**
     * @brief 使用配置中的密钥准备并绑定 SS2022 夹具。
     * @param Config 包含测试密钥的服务端配置。
     * @return 创建的共享绑定。
     * @throws std::runtime_error 准备或绑定失败。
     */
    inline auto MakeSs2022Binding(Prism::Shadowsocks2022::ServerConfig Config)
        -> std::shared_ptr<Prism::Shadowsocks2022::Binding>
    {
        const auto Key = Config.Psk;
        const std::string Bytes(reinterpret_cast<const char*>(Key.data()), Key.size());
        return MakeSs2022Binding(Config, ProviderAccount(Prism::Account::Credential::Psk(Bytes)));
    }

    /**
     * @brief 用指定账户创建 HTTP/1 绑定夹具。
     * @param Accounts 非空账户夹具。
     * @param Executor 用于准备绑定的执行器。
     * @return 创建的共享绑定。
     * @throws std::runtime_error 账户为空或准备失败。
     */
    inline auto MakeHttp1Binding(std::shared_ptr<ProvAcct> Accounts,
                                 boost::asio::any_io_executor Executor)
        -> std::shared_ptr<Prism::Http11::Binding>
    {
        if (!Accounts)
            throw std::runtime_error("HTTP1 fixture accounts are missing");
        auto Prepared = Prism::Http11::PrepareProviderBinding(
            "http-fixture", {Accounts->Generation, Accounts->Credentials, Accounts->Authenticator},
            std::move(Executor));
        if (!Prepared)
            throw std::runtime_error("HTTP1 fixture prepare failed");
        return Prism::Http11::BindProvider(std::move(*Prepared));
    }

    /**
     * @brief 用测试账户创建 HTTP/1 绑定夹具。
     * @param Instance 绑定实例名称。
     * @param Executor 用于准备绑定的执行器。
     * @return 创建的共享绑定。
     * @throws std::runtime_error 准备失败。
     */
    inline auto MakeHttp1Binding(std::string Instance = "http-fixture",
                                 boost::asio::any_io_executor Executor = boost::asio::system_executor())
        -> std::shared_ptr<Prism::Http11::Binding>
    {
        auto Accounts = ProviderAccount(Prism::Account::Credential::Password("provider-fixture"));
        const auto Pin = Accounts->Generation;
        auto Prepared = Prism::Http11::PrepareProviderBinding(
            std::move(Instance), {Pin, Accounts->Credentials, Accounts->Authenticator}, std::move(Executor));
        if (!Prepared)
            throw std::runtime_error("HTTP1 fixture prepare failed");
        return Prism::Http11::BindProvider(std::move(*Prepared));
    }
}
