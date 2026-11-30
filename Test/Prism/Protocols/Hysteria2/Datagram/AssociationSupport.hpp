/** @file AssociationSupport.hpp @brief Hysteria2 会话测试使用的有界 association 服务。 */
#pragma once

#include <Prism/Contract/Services/Datagram/Association.hpp>

#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Testing::Hysteria2
{
    namespace Net = boost::asio;

    struct AssociationProbe final
    {
        std::function<void()> OnResolve;
        std::function<Net::awaitable<bool>(std::size_t, std::vector<std::uint8_t>)> BeforeSend;
        std::function<void()> OnSend;
        std::function<void()> OnDrained;
        std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t>)> Reply;
        std::size_t Opened{0};
        std::size_t Closed{0};
        std::size_t Drained{0};
        std::size_t Active{0};
        std::size_t CloseFailures{0};
        Prism::Fault::Failure CloseFailure{Prism::Fault::Code::IoError};
        Prism::Fault::Failure SendFailure{};
    };

    class Association final : public Prism::Contract::DatagramAssociation
    {
        struct ReplyValue final
        {
            Net::ip::udp::endpoint Source;
            std::vector<std::uint8_t> Payload;
        };
        struct Operation final
        {
            Operation(std::shared_ptr<AssociationProbe> Value, std::size_t& Count)
                : Probe(std::move(Value)), Active(Count)
            {
                ++Probe->Active;
                ++Active;
            }
            ~Operation()
            {
                --Probe->Active;
                --Active;
            }
            std::shared_ptr<AssociationProbe> Probe;
            std::size_t& Active;
        };
        using Queue = Net::experimental::channel<void(boost::system::error_code, ReplyValue)>;

    public:
        Association(Net::any_io_executor ExecutorValue, std::shared_ptr<AssociationProbe> ProbeValue,
            std::size_t IndexValue)
            : Executor_(std::move(ExecutorValue)), Probe_(std::move(ProbeValue)), Index_(IndexValue),
              V4_(Executor_, 16), V6_(Executor_, 16)
        {
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Send(Net::ip::udp::endpoint Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            Operation Active(Probe_, Active_);
            std::vector<std::uint8_t> Owned(Payload.begin(), Payload.end());
            if (Probe_->BeforeSend)
            {
                const auto Ready = co_await Probe_->BeforeSend(Index_, Owned);
                if (!Ready)
                    co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::Canceled}};
            }
            if (Closing_)
                co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::Canceled}};
            if (Probe_->OnSend)
                Probe_->OnSend();
            if (Probe_->SendFailure.Failed())
                co_return Prism::Contract::DatagramSendResult{0, Probe_->SendFailure};
            auto Reply = Probe_->Reply ? Probe_->Reply(Owned) : std::move(Owned);
            auto& QueueValue = Target.address().is_v6() ? V6_ : V4_;
            if (!QueueValue.try_send(boost::system::error_code{}, ReplyValue{Target, std::move(Reply)}))
                co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::ResourceUnavailable}};
            co_return Prism::Contract::DatagramSendResult{Payload.size(), {}};
        }

        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Buffer) -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            Operation Active(Probe_, Active_);
            auto& QueueValue = Family == Prism::Contract::DatagramAddressFamily::Ipv6 ? V6_ : V4_;
            boost::system::error_code Error;
            auto Reply = co_await QueueValue.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Contract::DatagramReceiveResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (Reply.Payload.size() > Buffer.size())
                co_return Prism::Contract::DatagramReceiveResult{
                    .Failure = {Prism::Fault::Code::OversizedMsg}};
            std::copy(Reply.Payload.begin(), Reply.Payload.end(), Buffer.begin());
            co_return Prism::Contract::DatagramReceiveResult{Reply.Payload.size(), Reply.Source, {}};
        }

        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Scratch) -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            Operation Active(Probe_, Active_);
            if (Scratch.size() < Prism::Contract::DatagramAssociation::ReceiveBufferBytes)
                co_return Prism::Contract::DatagramPacketResult{
                    .Failure = {Prism::Fault::Code::InvalidArgument}};
            auto& QueueValue = Family == Prism::Contract::DatagramAddressFamily::Ipv6 ? V6_ : V4_;
            boost::system::error_code Error;
            auto Reply = co_await QueueValue.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Contract::DatagramPacketResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (Reply.Payload.size() > Scratch.size())
                co_return Prism::Contract::DatagramPacketResult{
                    .Failure = {Prism::Fault::Code::OversizedMsg}};
            co_return Prism::Contract::DatagramPacketResult{std::move(Reply.Payload), std::move(Reply.Source),
                {}};
        }

        [[nodiscard]] auto Close() noexcept -> std::expected<void, Prism::Fault::Failure> override
        {
            if (Probe_->CloseFailures != 0)
            {
                --Probe_->CloseFailures;
                return std::unexpected(Probe_->CloseFailure);
            }
            if (!Closing_)
            {
                Closing_ = true;
                ++Probe_->Closed;
                V4_.close();
                V6_.close();
            }
            return {};
        }

        [[nodiscard]] auto Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (!Closing_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if (Active_ != 0)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            ++Probe_->Drained;
            if (Probe_->OnDrained)
                Probe_->OnDrained();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<AssociationProbe> Probe_;
        std::size_t Index_;
        Queue V4_;
        Queue V6_;
        std::size_t Active_{0};
        bool Closing_{false};
    };

    class AssociationFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        explicit AssociationFactory(std::shared_ptr<AssociationProbe> Value) : Probe_(std::move(Value))
        {
        }

        [[nodiscard]] auto Open(Net::any_io_executor Executor, Prism::Contract::DatagramAssociationLimits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssociation>,
                Prism::Fault::Failure> override
        {
            const auto Index = Probe_->Opened++;
            return std::unique_ptr<Prism::Contract::DatagramAssociation>(
                std::make_unique<Association>(std::move(Executor), Probe_, Index));
        }

        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>> override
        {
            if (Probe_->OnResolve)
                Probe_->OnResolve();
            co_return Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), Target.Port);
        }

    private:
        std::shared_ptr<AssociationProbe> Probe_;
    };
} // namespace Prism::Testing::Hysteria2
