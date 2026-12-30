/**
 * @file QuicConnection.cpp
 * @brief QUIC owner lease 与代次预约实现。
 */
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Text/Ascii.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Contract
{
    auto QuicConnectionOwner::ReceivePacketBatch(const std::span<const QuicIngressPacketView> Packets)
        -> std::size_t
    {
        std::size_t Accepted = 0U;
        for (const auto& Packet : Packets)
        {
            if (!ReceivePacket(Packet.Payload, Packet.Peer))
                break;
            ++Accepted;
        }
        return Accepted;
    }

    QuicConnectionLease::QuicConnectionLease(std::shared_ptr<QuicConnectionOwner> Owner)
        : Owner_(std::move(Owner))
    {
    }

    QuicConnectionLease::QuicConnectionLease(QuicConnectionLease&& Other) noexcept
        : Owner_(std::move(Other.Owner_))
    {
    }

    auto QuicConnectionLease::operator=(QuicConnectionLease&& Other) noexcept -> QuicConnectionLease&
    {
        if (this != &Other)
        {
            (void)RequestClose();
            Owner_ = std::move(Other.Owner_);
        }
        return *this;
    }

    QuicConnectionLease::~QuicConnectionLease()
    {
        (void)RequestClose();
    }

    auto QuicConnectionLease::Start()
        -> void
    {
        if (Owner_)
        {
            Owner_->Start();
        }
    }

    auto QuicConnectionLease::ReceivePacket(std::span<const std::byte> Payload,
        const boost::asio::ip::udp::endpoint& Peer) const
        -> bool
    {
        return Owner_ && Owner_->ReceivePacket(Payload, Peer);
    }

    auto QuicConnectionLease::ReceivePacketBatch(const std::span<const QuicIngressPacketView> Packets) const
        -> std::size_t
    {
        if (!Owner_ || Packets.empty())
            return 0U;
        return Owner_->ReceivePacketBatch(Packets);
    }

    auto QuicConnectionLease::State() const noexcept
        -> QuicConnectionState
    {
        if (!Owner_)
        {
            return {false, true};
        }
        return Owner_->State();
    }

    auto QuicConnectionLease::RequestClose() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Owner_)
        {
            return {};
        }
        return Owner_->RequestClose();
    }

    auto QuicConnectionLease::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return DrainOwned(Owner_);
    }

    auto QuicConnectionLease::DrainOwned(std::shared_ptr<QuicConnectionOwner> Owner)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Owner)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        co_return co_await Owner->Drain();
    }

    namespace
    {
        [[nodiscard]] auto MatchesQuicServerName(const std::string_view Host,
            const std::string_view Pattern) noexcept
            -> bool
        {
            return Prism::Text::MatchesDomainPattern(Pattern, Host);
        }

        [[nodiscard]] auto ContainsAlpn(const std::span<const std::string_view> Offered,
            const std::string_view Expected) noexcept
            -> bool
        {
            for (const auto Value : Offered)
            {
                if (Value == Expected)
                {
                    return true;
                }
            }
            return false;
        }
    } // namespace

    auto QuicIngressBindingSnapshot::IsValid() const noexcept
        -> bool
    {
        if (!Generation_ || !UseState_ || !Metadata_.TaskIdentity.Generation ||
            Metadata_.TaskIdentity.Generation != Generation_->Id())
        {
            return false;
        }
        for (const auto& Entry : Listeners_)
        {
            if (Entry.Id.empty() || !Entry.Factory)
            {
                return false;
            }
        }
        return true;
    }

    auto QuicIngressBindingSnapshot::SelectBinding(const std::string_view ServerName,
        const std::span<const std::string_view> Alpns) const noexcept
        -> const Binding*
    {
        if (Listeners_.empty())
        {
            return nullptr;
        }
        if (Listeners_.size() == 1U)
        {
            return &Listeners_.front();
        }
        const Binding* Best = nullptr;
        int BestScore = 0;
        std::size_t BestCount = 0;
        for (const auto& Entry : Listeners_)
        {
            const bool HasSniRule = !Entry.Route.ServerName.empty();
            const bool HasAlpnRule = !Entry.Route.Alpn.empty();
            const bool SniOk = !HasSniRule || MatchesQuicServerName(ServerName, Entry.Route.ServerName);
            const bool AlpnOffered = !Alpns.empty();
            const bool AlpnOk = !HasAlpnRule || (AlpnOffered && ContainsAlpn(Alpns, Entry.Route.Alpn));
            int Score = 0;
            if (SniOk && AlpnOk)
            {
                if (HasSniRule && HasAlpnRule)
                {
                    Score = 4;
                }
                else if (HasSniRule)
                {
                    Score = 3;
                }
                else if (HasAlpnRule)
                {
                    Score = 2;
                }
                else if (Entry.Route.Fallback)
                {
                    Score = 1;
                }
            }
            else if (HasSniRule && SniOk && !AlpnOffered)
            {
                // 后量子 KeyShare（如 X25519MLKEM768）可能将 ALPN 挤入第 2 个 Initial 包；
                // 首包已精确命中唯一 SNI 且未见冲突 ALPN 时，按 SNI 规则放行。
                Score = 3;
            }
            else if (Entry.Route.Fallback)
            {
                Score = 1;
            }
            if (Score > BestScore)
            {
                BestScore = Score;
                Best = &Entry;
                BestCount = 1U;
            }
            else if (Score > 0 && Score == BestScore)
            {
                ++BestCount;
            }
        }
        if (BestScore == 0 || BestCount != 1U)
        {
            return nullptr;
        }
        return Best;
    }

    auto QuicIngressBindingSnapshot::AcquireUse() const
        -> std::expected<QuicConnectionGenerationLease, Prism::Fault::Failure>
    {
        if (!HasListener())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
        return AcquireUse(Listeners_.front().Id);
    }

    auto QuicIngressBindingSnapshot::AcquireUse(const std::string_view BindingId) const
        -> std::expected<QuicConnectionGenerationLease, Prism::Fault::Failure>
    {
        if (!IsValid() || !HasListener() || BindingId.empty())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
        auto Use = UseState_->Acquire();
        if (!Use)
        {
            return std::unexpected(Use.error());
        }
        return QuicConnectionGenerationLease{Generation(), std::string(BindingId), std::move(*Use)};
    }
} // namespace Prism::Contract
