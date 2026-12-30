/**
 * @file Restls.cpp
 * @brief Restls 传输 配置与接入适配实现。
 */

#include <Prism/Application/Composition/Recognition/Transport/Restls.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Text/Ascii.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Restls.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Composition::Recognition
{
    namespace Core = Prism::Recognition;

    namespace
    {

        /** @brief 持有 Restls 握手目标及拨号函数。 */
        struct RestlsDialTarget final
        {
            Prism::Network::DialStreamFn Dial;
            Prism::Network::Target Target;

            /** @brief 按值保存 Restls 目标拨号请求。 */
            struct Request final
            {
                Prism::Network::DialStreamFn Dial;
                Prism::Network::Target Target;
            };

            [[nodiscard]] static auto Run(Request Value)
                -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>;

            [[nodiscard]] auto operator()(std::span<const std::uint8_t>) const
                -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>;
        };

        /** @brief 持有 Restls 服务端会话及接纳配置。 */
        struct RestlsServerAccept final
        {
            std::shared_ptr<Prism::Restls::ServerSession> Session;
            Prism::Restls::ServerConfig Config;

            /** @brief 按值保存 Restls 服务端接纳请求及载体。 */
            struct Request final
            {
                std::shared_ptr<Prism::Restls::ServerSession> Session;
                Prism::Restls::ServerConfig Config;
                Prism::SharedIoTransport Inbound;
            };

            [[nodiscard]] static auto Run(Request Value)
                -> boost::asio::awaitable<Prism::Recognition::TransportAcceptResult>;

            [[nodiscard]] auto operator()(Core::CarrierAcceptInput Input) const
                -> boost::asio::awaitable<Prism::Recognition::TransportAcceptResult>;
        };

        auto RestlsDialTarget::Run(Request Value)
            -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
        {
            auto Dialed = co_await Value.Dial(Value.Target);
            if (!Dialed)
                co_return std::unexpected(Dialed.error());
            if (auto* Carrier = std::get_if<Prism::SharedIoTransport>(&*Dialed))
                co_return std::move(*Carrier);
            auto& Socket = std::get<boost::asio::ip::tcp::socket>(*Dialed);
            co_return Prism::SharedIoTransport{
                std::make_shared<Prism::Transport::Reliable>(std::move(Socket))};
        }

        auto RestlsDialTarget::operator()(std::span<const std::uint8_t>) const
            -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
        {
            return Run(Request{Dial, Target});
        }

        auto RestlsServerAccept::Run(Request Value)
            -> boost::asio::awaitable<Prism::Recognition::TransportAcceptResult>
        {
            auto ServerResult = co_await Value.Session->Run(std::move(Value.Inbound), Value.Config);
            Prism::Recognition::TransportAcceptResult Result;
            Result.Metadata.Carrier = "restls";
            if (!ServerResult)
            {
                const auto Failure = Prism::Restls::ToFaultFailure(ServerResult.error());
                Result.Code = Failure.Code;
                Result.NativeError = Failure.Native;
                co_return Result;
            }
            Result.Transport = std::move(*ServerResult);
            co_return Result;
        }

        auto RestlsServerAccept::operator()(Core::CarrierAcceptInput Input) const
            -> boost::asio::awaitable<Prism::Recognition::TransportAcceptResult>
        {
            return Run(Request{Session, Config, std::move(Input.Inbound)});
        }

    } // namespace

    auto MakeConfiguredRestlsServerAccept(RestlsCarrierOptions Options)
        -> std::expected<CarrierAcceptFn, RestlsCarrierBuildError>
    {
        if (Options.Password.empty())
        {
            return std::unexpected(RestlsCarrierBuildError::MissingPassword);
        }
        if (!Options.Dial)
        {
            return std::unexpected(RestlsCarrierBuildError::MissingDial);
        }
        const auto Destination = Prism::Text::ParseHostPort(Options.Host, 443U);
        if (!Destination)
        {
            return std::unexpected(RestlsCarrierBuildError::InvalidDestination);
        }

        auto Dial = std::move(Options.Dial);
        auto Host = Prism::Network::ParseHost(Destination->Host);
        if (!Host)
            return std::unexpected(RestlsCarrierBuildError::InvalidDestination);
        Prism::Network::Target Target{std::move(*Host), Destination->Port};
        Prism::Restls::ServerOptions ServerOptions;
        ServerOptions.DialTarget = RestlsDialTarget{std::move(Dial), std::move(Target)};

        auto Session = std::make_shared<Prism::Restls::ServerSession>(std::move(ServerOptions));
        Prism::Restls::ServerConfig Config;
        Config.password = std::move(Options.Password);
        Config.Tls13 = Options.Tls13;
        return CarrierAcceptFn(RestlsServerAccept{std::move(Session), std::move(Config)});
    }

} // namespace Prism::Composition::Recognition
