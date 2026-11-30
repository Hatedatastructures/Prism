/** @file AssociationSupport.hpp @brief TUIC 测试使用的可观察持久 association。 */
#pragma once

#include <Prism/Contract/Services/Datagram/Association.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Testing::TuicAssociation
{
    namespace Net = boost::asio;

    struct Reply final
    {
        Net::ip::udp::endpoint Source;
        std::vector<std::uint8_t> Payload;
    };

    struct Probe final
    {
        std::function<Net::awaitable<bool>(std::vector<std::uint8_t>)> BeforeSend;
        std::function<void(Net::ip::udp::endpoint, std::span<const std::uint8_t>)> OnSend;
        std::function<void()> OnDrained;
        std::function<void()> OnReceive;
        std::function<std::vector<Reply>(Net::ip::udp::endpoint, std::span<const std::uint8_t>)> MakeReplies;
        Net::ip::address Resolved{Net::ip::make_address("203.0.113.7")};
        std::size_t Opened{0};
        std::size_t Closed{0};
        std::size_t Drained{0};
        std::size_t Active{0};
        std::size_t CloseFailures{0};
        bool IgnoreReceiveCancellation{false};
        Prism::Fault::Failure CloseFailure{Prism::Fault::Code::IoError};
        Prism::Fault::Failure ReceiveFailure{};
        std::vector<Net::any_io_executor> Executors;
    };

    class Association final : public Prism::Contract::DatagramAssociation
    {
        struct Operation final
        {
            Operation(std::shared_ptr<Probe> Value, std::size_t& Count)
                : Shared(std::move(Value)), Active(Count)
            {
                ++Shared->Active;
                ++Active;
            }
            ~Operation()
            {
                --Shared->Active;
                --Active;
            }
            std::shared_ptr<Probe> Shared;
            std::size_t& Active;
        };
        using Queue = Net::experimental::channel<void(boost::system::error_code, Reply)>;

    public:
        Association(Net::any_io_executor Executor, std::shared_ptr<Probe> Value)
            : Executor_(std::move(Executor)), Probe_(std::move(Value)), V4_(Executor_, 32), V6_(Executor_, 32)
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
            if (Probe_->BeforeSend && !(co_await Probe_->BeforeSend(Owned)))
                co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::Canceled}};
            if (Closing_)
                co_return Prism::Contract::DatagramSendResult{0, {Prism::Fault::Code::Canceled}};
            if (Probe_->OnSend)
                Probe_->OnSend(Target, Owned);
            auto Replies = Probe_->MakeReplies ? Probe_->MakeReplies(Target, Owned)
                                               : std::vector<Reply>{{Target, std::move(Owned)}};
            for (auto& Value : Replies)
            {
                auto& QueueValue = Value.Source.address().is_v6() ? V6_ : V4_;
                if (!QueueValue.try_send(boost::system::error_code{}, std::move(Value)))
                    co_return Prism::Contract::DatagramSendResult{0,
                        {Prism::Fault::Code::ResourceUnavailable}};
            }
            co_return Prism::Contract::DatagramSendResult{Payload.size(), {}};
        }

        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Buffer) -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            if (Probe_->IgnoreReceiveCancellation)
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            Operation Active(Probe_, Active_);
            if (Probe_->OnReceive)
                Probe_->OnReceive();
            if (Probe_->ReceiveFailure.Failed())
                co_return Prism::Contract::DatagramReceiveResult{.Failure = Probe_->ReceiveFailure};
            auto& QueueValue = Family == Prism::Contract::DatagramAddressFamily::Ipv6 ? V6_ : V4_;
            boost::system::error_code Error;
            auto Value = co_await QueueValue.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Contract::DatagramReceiveResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (Value.Payload.size() > Buffer.size())
                co_return Prism::Contract::DatagramReceiveResult{
                    .Failure = {Prism::Fault::Code::OversizedMsg}};
            std::copy(Value.Payload.begin(), Value.Payload.end(), Buffer.begin());
            co_return Prism::Contract::DatagramReceiveResult{Value.Payload.size(), Value.Source, {}};
        }

        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Scratch) -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            if (Probe_->IgnoreReceiveCancellation)
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            Operation Active(Probe_, Active_);
            if (Scratch.size() < Prism::Contract::DatagramAssociation::ReceiveBufferBytes)
                co_return Prism::Contract::DatagramPacketResult{
                    .Failure = {Prism::Fault::Code::InvalidArgument}};
            if (Probe_->OnReceive)
                Probe_->OnReceive();
            if (Probe_->ReceiveFailure.Failed())
                co_return Prism::Contract::DatagramPacketResult{.Failure = Probe_->ReceiveFailure};
            auto& QueueValue = Family == Prism::Contract::DatagramAddressFamily::Ipv6 ? V6_ : V4_;
            boost::system::error_code Error;
            auto Value = co_await QueueValue.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Contract::DatagramPacketResult{.Failure = {Prism::Fault::Code::Canceled}};
            if (Value.Payload.size() > Scratch.size())
                co_return Prism::Contract::DatagramPacketResult{
                    .Failure = {Prism::Fault::Code::OversizedMsg}};
            co_return Prism::Contract::DatagramPacketResult{std::move(Value.Payload), std::move(Value.Source),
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
            if (!Closing_ || Active_ != 0)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            ++Probe_->Drained;
            if (Probe_->OnDrained)
                Probe_->OnDrained();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<Probe> Probe_;
        Queue V4_;
        Queue V6_;
        std::size_t Active_{0};
        bool Closing_{false};
    };

    class Factory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        explicit Factory(std::shared_ptr<Probe> Value) : Probe_(std::move(Value))
        {
        }
        [[nodiscard]] auto Open(Net::any_io_executor Executor, Prism::Contract::DatagramAssociationLimits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssociation>,
                Prism::Fault::Failure> override
        {
            ++Probe_->Opened;
            Probe_->Executors.push_back(Executor);
            return std::unique_ptr<Prism::Contract::DatagramAssociation>(
                std::make_unique<Association>(std::move(Executor), Probe_));
        }
        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>> override
        {
            co_return Net::ip::udp::endpoint(Probe_->Resolved, Target.Port);
        }

    private:
        std::shared_ptr<Probe> Probe_;
    };
} // namespace Prism::Testing::TuicAssociation
