/** @file GatewaySession.hpp @brief 认证后的 SS2022 UDP 会话与出站任务。 */
#pragma once

#include <Prism/Protocols/Shadowsocks2022/GatewayState.hpp>

#include <list>

namespace Prism::Shadowsocks2022
{
    /** @brief 持有一项已认证的发送及预算，直到发送、超时或丢弃。 */
    struct GatewayState::RelayRequest final
    {
        PacketReservation Activity;
        Prism::Network::Target Target;
        std::vector<std::uint8_t> Payload;
        Clock::time_point Deadline;
    };

    /** @brief 网关 strand 上的会话 owner。每个地址族最多一个读任务，整个会话一个写任务。 */
    struct GatewayState::Session final
    {
        Prism::Protocols::ScopedMaterial Credential;
        Prism::Account::AccountLease Lease;
        Prism::Foundation::GenerationUseLease GenerationUse;
        boost::asio::ip::udp::endpoint Client;
        std::array<std::uint8_t, SessionIdLen> ClientId{}, ServerId{};
        std::uint64_t NextPacket{0};
        Clock::time_point IdleDeadline;
        std::unique_ptr<Prism::Contract::DatagramAssociation> Link;
        std::optional<Prism::Lifecycle::DrainReservation> Activity;
        std::list<RelayRequest> Pending;
        Net::cancellation_signal WriteCancel;
        std::array<Net::cancellation_signal, 2> ReadCancel;
        std::array<bool, 2> Reading{};
        bool Writing{false};
        bool Stopping{false};
        bool Draining{false};
        /** @brief 每会话 AEAD 缓存：subkey 派生与 EVP key schedule 各一次；仅 strand 串行使用。 */
        std::vector<std::uint8_t> CryptoSubkey;
        std::optional<Prism::Crypto::AeadContext> CryptoAead;
        bool CryptoReady{false};
        /** @brief 入站方向（客户端会话身份派生）复用 AEAD：与回包 ServerId 派生缓存相互独立。 */
        std::optional<Prism::Crypto::AeadContext> InboundAead;
        std::vector<std::uint8_t> InboundSubkey;
    };
} // namespace Prism::Shadowsocks2022
