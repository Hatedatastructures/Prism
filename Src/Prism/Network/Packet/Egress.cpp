/**
 * @file Egress.cpp
 * @brief 一次拥有型 UDP 解析、交换与回包实现。
 */
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/DomainName.hpp>
#include <Prism/Network/Host.hpp>
#include <Prism/Network/Packet/Egress.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#ifdef _WIN32
#include <mstcpip.h>
#include <winsock2.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <memory>
#include <optional>
#include <system_error>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Network
{
    namespace
    {
        constexpr std::size_t MaxDatagramSize = 65535U;
    }

    /** @brief 跨交换与超时路径记录已上传字节数。 */
    struct UdpEgress::ExchangeProgress final
    {
        std::atomic<std::size_t> Uploaded{0};
    };

    UdpEgress::UdpEgress(std::shared_ptr<Prism::Network::Dns::Resolver> Resolver,
        const OutboundPolicy Policy)
        : Resolver_(std::move(Resolver)), Policy_(Policy)
    {
    }

    auto UdpEgress::Exchange(Prism::Contract::DatagramExchangeRequest Request)
        -> Net::awaitable<Prism::Contract::DatagramExchangeResult>
    {
        return ExchangeOwned(Resolver_, Policy_, std::move(Request));
    }

    auto UdpEgress::ExchangeOwned(std::shared_ptr<Prism::Network::Dns::Resolver> ResolverOwner,
        const OutboundPolicy Policy, Prism::Contract::DatagramExchangeRequest Request)
        -> Net::awaitable<Prism::Contract::DatagramExchangeResult>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Progress = std::make_shared<ExchangeProgress>();
        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(Request.Timeout);

        try
        {
            using Net::experimental::awaitable_operators::operator||;
            auto Outcome = co_await (
                ExchangeCore(Policy, std::pair{std::move(ResolverOwner), std::move(Request)}, Progress) ||
                Deadline.async_wait(Net::use_awaitable));
            if (Outcome.index() == 1U)
            {
                Prism::Contract::DatagramExchangeResult Result;
                Result.Failure = Prism::Fault::Failure{Prism::Fault::Code::Timeout, {}};
                Result.Uploaded = Progress->Uploaded.load(std::memory_order_acquire);
                co_return Result;
            }
            co_return std::move(std::get<0>(Outcome));
        }
        catch (const boost::system::system_error& Error)
        {
            Prism::Contract::DatagramExchangeResult Result;
            Result.Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            Result.Uploaded = Progress->Uploaded.load(std::memory_order_acquire);
            co_return Result;
        }
        catch (const std::system_error& Error)
        {
            Prism::Contract::DatagramExchangeResult Result;
            Result.Failure = Prism::Fault::FromNative(Error.code());
            Result.Uploaded = Progress->Uploaded.load(std::memory_order_acquire);
            co_return Result;
        }
    }

    auto UdpEgress::ExchangeCore(const OutboundPolicy Policy,
        std::pair<std::shared_ptr<Prism::Network::Dns::Resolver>, Prism::Contract::DatagramExchangeRequest> Input,
        const std::shared_ptr<ExchangeProgress>& Progress)
        -> Net::awaitable<Prism::Contract::DatagramExchangeResult>
    {
        auto& ResolverOwner = Input.first;
        auto& Request = Input.second;
        if (Request.Target.Host.Empty() || Request.Target.Port == 0U)
        {
            co_return Prism::Contract::DatagramExchangeResult{
                .Failure = Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, {}}};
        }

        const auto Literal = Prism::Network::IpAddress(Request.Target.Host);
        std::optional<Net::ip::address> Address;
        if (Literal)
        {
            if (!Prism::Network::IsAllowedOutboundAddress(*Literal, Policy))
            {
                co_return Prism::Contract::DatagramExchangeResult{
                    .Failure = Prism::Fault::Failure{Prism::Fault::Code::Forbidden, {}}};
            }
            Address = *Literal;
        }
        else if (ResolverOwner)
        {
            const auto* Domain = std::get_if<Prism::Network::DomainName>(&Request.Target.Host.Get());
            if (Domain == nullptr)
            {
                co_return Prism::Contract::DatagramExchangeResult{
                    .Failure = Prism::Fault::Failure{Prism::Fault::Code::UnsupportedAddress, {}}};
            }
            const auto Addresses = co_await ResolverOwner->AsyncResolve(Domain->View());
            if (!Addresses)
            {
                if (Policy != Prism::Network::OutboundPolicy::AllowAll &&
                    Addresses.error().Code == Prism::Fault::Code::Blocked)
                {
                    co_return Prism::Contract::DatagramExchangeResult{
                        .Failure = Prism::Fault::Failure{Prism::Fault::Code::Forbidden, {}}};
                }
                co_return Prism::Contract::DatagramExchangeResult{.Failure = Addresses.error()};
            }
            std::size_t BlockedCount = 0;
            for (const auto& Candidate : *Addresses)
            {
                if (!Prism::Network::IsAllowedOutboundAddress(Candidate, Policy))
                {
                    ++BlockedCount;
                    continue;
                }
                Address = Candidate;
                break;
            }
            if (!Address && BlockedCount > 0U)
            {
                co_return Prism::Contract::DatagramExchangeResult{
                    .Failure = Prism::Fault::Failure{Prism::Fault::Code::Forbidden, {}}};
            }
        }
        if (!Address)
        {
            co_return Prism::Contract::DatagramExchangeResult{
                .Failure = Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}}};
        }

        const Net::ip::udp::endpoint Target(*Address, Request.Target.Port);
        const auto Executor = co_await Net::this_coro::executor;
        Net::ip::udp::socket Socket(Executor);
        boost::system::error_code ErrorValue;
        Socket.open(Target.protocol(), ErrorValue);
        if (ErrorValue)
        {
            co_return Prism::Contract::DatagramExchangeResult{
                .Failure = Prism::Fault::FromNative(static_cast<std::error_code>(ErrorValue))};
        }
#ifdef _WIN32
        {
            BOOL ConnResetBehavior = FALSE;
            DWORD BytesReturned = 0;
            (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_UDP_CONNRESET,
                &ConnResetBehavior, sizeof(ConnResetBehavior), nullptr, 0, &BytesReturned, nullptr, nullptr);
        }
#endif

        Prism::Contract::DatagramExchangeResult Result;
        Result.Failure = {};
        Result.Uploaded = co_await Socket.async_send_to(Net::buffer(Request.Payload), Target,
            Net::redirect_error(Net::use_awaitable, ErrorValue));
        Progress->Uploaded.store(Result.Uploaded, std::memory_order_release);
        if (ErrorValue)
        {
            Result.Failure = Prism::Fault::FromNative(static_cast<std::error_code>(ErrorValue));
            co_return Result;
        }

        auto ReceiveBuffer = std::make_unique_for_overwrite<std::uint8_t[]>(MaxDatagramSize);
        for (;;)
        {
            const auto Received = co_await Socket.async_receive_from(
                Net::buffer(ReceiveBuffer.get(), MaxDatagramSize), Result.Source,
                Net::redirect_error(Net::use_awaitable, ErrorValue));
            if (ErrorValue)
            {
                Result.Failure = Prism::Fault::FromNative(static_cast<std::error_code>(ErrorValue));
                std::vector<std::uint8_t>().swap(Result.Payload);
                co_return Result;
            }
            if (Result.Source != Target)
            {
                std::vector<std::uint8_t>().swap(Result.Payload);
                continue;
            }
            Result.Payload.assign(ReceiveBuffer.get(), ReceiveBuffer.get() + Received);
            co_return Result;
        }
    }
} // namespace Prism::Network
