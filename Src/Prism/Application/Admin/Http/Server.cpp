/**
 * @file Server.cpp
 * @brief Operations HTTP listener 与排空实现。
 */
#include <Prism/Application/Admin/Http/Detail/Connection.hpp>
#include <Prism/Application/Admin/Http/Detail/Lifecycle.hpp>
#include <Prism/Application/Admin/Http/Server.hpp>
#include <Prism/Application/Admin/RequestAuth.hpp>
#include <Prism/Infra/Text/Hex.hpp>

#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/errc.hpp>
#include <openssl/crypto.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Operations
{
    HttpServer::HttpServer(const Options& OptionsValue) : State_(std::make_shared<State>(OptionsValue))
    {
    }

    HttpServer::~HttpServer() noexcept
    {
        ForceCloseOnDestruction();
    }

    auto HttpServer::Start()
        -> Net::awaitable<StartRes>
    {
        const auto StateValue = State_;
        if (!StateValue->Bootstrap || !StateValue->Sessions || !StateValue->Sessions->IsConfigured())
        {
            co_return std::unexpected(
                boost::system::errc::make_error_code(boost::system::errc::invalid_argument));
        }
        co_await Net::post(StateValue->StateStrand, Net::use_awaitable);
        co_return HttpConnection::StartOnStateStrand(StateValue);
    }

    auto HttpServer::CloseAdmission() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto StateValue = State_;
        try
        {
            Net::post(StateValue->StateStrand,
                [StateValue]
                {
                    StateValue->StopRequested.store(true, std::memory_order_release);
                    HttpConnection::CloseAdmissionOnStateStrand(StateValue);
                });
        }
        catch (...)
        {
            StateValue->StateOperationFailed.store(true, std::memory_order_release);
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        return {};
    }

    auto HttpServer::ForceCloseOnDestruction() noexcept
        -> void
    {
        const auto StateValue = State_;
        try
        {
            Net::post(StateValue->StateStrand,
                [StateValue]
                {
                    if (!StateValue->StopRequested.exchange(true, std::memory_order_acq_rel))
                        HttpConnection::CloseOnStateStrand(StateValue);
                });
        }
        catch (...)
        {
            StateValue->Started.store(false, std::memory_order_release);
            StateValue->Running.store(false, std::memory_order_release);
            StateValue->StopRequested.store(true, std::memory_order_release);
            StateValue->StateOperationFailed.store(true, std::memory_order_release);
        }
    }

    auto HttpServer::Drain(const Deadline Limit)
        -> Net::awaitable<DrainResult>
    {
        return DrainOnState(State_, Limit);
    }

    auto HttpServer::DrainOnState(std::shared_ptr<State> StateValue, const Deadline Limit)
        -> Net::awaitable<DrainResult>
    {
        co_await Net::post(StateValue->StateStrand, Net::use_awaitable);
        StateValue->StopRequested.store(true, std::memory_order_release);
        StateValue->Draining.store(true, std::memory_order_release);
        HttpConnection::CloseAdmissionOnStateStrand(StateValue);
        const auto ConfiguredDeadline = std::chrono::steady_clock::now() + StateValue->DrainTimeout;
        if (!StateValue->DrainDeadline)
        {
            StateValue->DrainDeadline = std::min(Limit, ConfiguredDeadline);
        }
        else
        {
            StateValue->DrainDeadline = std::min(*StateValue->DrainDeadline, Limit);
        }

        while (true)
        {
            const auto RemainingConnections =
                StateValue->ActiveConnectionCount.load(std::memory_order_acquire);
            if (StateValue->StateOperationFailed.load(std::memory_order_acquire))
            {
                HttpConnection::CloseConnectionsOnStateStrand(StateValue);
                co_return HttpConnection::MakeStateFailureDrainResult(StateValue, RemainingConnections);
            }
            if (RemainingConnections == 0U && StateValue->AcceptLoopCompleted)
            {
                StateValue->Drained.store(true, std::memory_order_release);
                co_return DrainResult{{}, 0U};
            }
            if (StateValue->DrainTimerExpired ||
                std::chrono::steady_clock::now() >= *StateValue->DrainDeadline)
            {
                StateValue->DrainTimerExpired = true;
                HttpConnection::CloseConnectionsOnStateStrand(StateValue);
                co_return DrainResult{Prism::Fault::Failure{Prism::Fault::Code::Timeout,
                                          std::make_error_code(std::errc::timed_out)},
                    RemainingConnections};
            }
            if (!StateValue->DrainTimerArmed)
            {
                StateValue->DrainTimer.expires_at(*StateValue->DrainDeadline);
                StateValue->DrainTimerArmed = true;
            }

            boost::system::error_code Error;
            co_await StateValue->DrainTimer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            StateValue->DrainTimerArmed = false;
            if (Error && Error != Net::error::operation_aborted)
            {
                const auto RemainingAfterWait =
                    StateValue->ActiveConnectionCount.load(std::memory_order_acquire);
                HttpConnection::CloseConnectionsOnStateStrand(StateValue);
                co_return DrainResult{Prism::Fault::FromNative(static_cast<std::error_code>(Error)),
                    RemainingAfterWait};
            }
            if (!Error)
                StateValue->DrainTimerExpired = true;
        }
    }

    auto HttpServer::LocalEndpoint() const
        -> Endpoint
    {
        return State_->LocalEndpoint;
    }
} // namespace Prism::Operations

namespace Prism::Operations::HttpDetail::RequestSecurity
{
    namespace
    {
        /** @brief 按实际 loopback endpoint 构造唯一 IP literal authority。 */
        [[nodiscard]] auto MakeAuthority(const HttpServer::Endpoint& Endpoint)
            -> std::optional<std::string>
        {
            const auto AddressValue = Endpoint.address();
            if (!AddressValue.is_loopback())
            {
                return std::nullopt;
            }
            auto Authority = AddressValue.to_string();
            if (AddressValue.is_v6())
            {
                Authority = "[" + Authority + "]";
            }
            Authority.append(":").append(std::to_string(Endpoint.port()));
            return Authority;
        }

        /** @brief 判断字符是否为合法小写十六进制字符。 */
        [[nodiscard]] auto IsLowerHexChar(const char Character) noexcept
            -> bool
        {
            const bool Digit = Character >= '0' && Character <= '9';
            const bool Lower = Character >= 'a' && Character <= 'f';
            return Digit || Lower;
        }
    } // namespace

    auto AuthorizeHostAndOrigin(const HttpReq& Request, const HttpServer::Endpoint& LocalEndpoint)
        -> AuthorizationStatus
    {
        const auto Authority = MakeAuthority(LocalEndpoint);
        if (!Authority || Request.Host != *Authority)
        {
            return AuthorizationStatus::InvalidHostOrOrigin;
        }
        if (!Request.Origin.empty() && Request.Origin != "http://" + *Authority)
        {
            return AuthorizationStatus::InvalidHostOrOrigin;
        }
        return AuthorizationStatus::Authorized;
    }

    auto ExtractBearerToken(const std::string_view Authorization) noexcept
        -> std::optional<std::string_view>
    {
        constexpr std::string_view Prefix{"Bearer "};
        constexpr std::size_t TokenHexLength = 64U;
        if (Authorization.size() != Prefix.size() + TokenHexLength || !Authorization.starts_with(Prefix))
        {
            return std::nullopt;
        }
        const auto Token = Authorization.substr(Prefix.size());
        for (const auto Character : Token)
        {
            if (!IsLowerHexChar(Character))
            {
                return std::nullopt;
            }
        }
        return Token;
    }

    auto MatchesIncarnation(const std::string_view Header,
        const BootstrapIdentity::Incarnation& Expected) noexcept
        -> bool
    {
        if (Header.size() != Expected.size() * 2U)
        {
            return false;
        }
        BootstrapIdentity::Incarnation Candidate{};
        bool ValidHex = true;
        for (std::size_t Index = 0U; Index < Candidate.size(); ++Index)
        {
            const char HighChar = Header[Index * 2U];
            const char LowChar = Header[Index * 2U + 1U];
            ValidHex = ValidHex && IsLowerHexChar(HighChar) && IsLowerHexChar(LowChar);
            const int High = Prism::Text::HexNibble(HighChar);
            const int Low = Prism::Text::HexNibble(LowChar);
            Candidate[Index] = static_cast<std::uint8_t>(((High & 0x0f) << 4) | (Low & 0x0f));
        }
        const bool Equal = CRYPTO_memcmp(Candidate.data(), Expected.data(), Candidate.size()) == 0;
        return ValidHex && Equal;
    }
} // namespace Prism::Operations::HttpDetail::RequestSecurity
