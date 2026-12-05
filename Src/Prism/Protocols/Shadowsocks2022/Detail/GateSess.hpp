/**
 * @file GateSess.hpp
 * @brief 认证后的 SS2022 UDP 会话与出站任务。
 */
#pragma once

#include <Prism/Protocols/Shadowsocks2022/GateState.hpp>
#include <openssl/evp.h>

#include <list>

namespace Prism::Shadowsocks2022
{
    /** @brief 持有一项已认证的发送及预算，直到发送、超时或丢弃。 */
    struct GateState::RelayRequest final
    {
        /** @brief 该数据报持有的活动预约和预算。 */
        PacketReservation Activity;
        /** @brief 认证后要转发到的目标。 */
        Prism::Network::Target Target;
        /** @brief 等待发送的拥有型载荷。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 该转发请求的到期时刻。 */
        Clock::time_point Deadline;
    };

    /** @brief 网关 strand 上的会话 owner。每个地址族最多一个读任务，整个会话一个写任务。 */
    struct GateState::Session final
    {
        /** @brief 本会话认证使用的凭据绑定。 */
        Prism::Protocols::CredPin Credential;
        /** @brief 本会话持有的账户租约。 */
        Prism::Account::AccountLease Lease;
        /** @brief 本会话持有的配置代次使用租约。 */
        Prism::Foundation::GenerationUseLease GenerationUse;
        /** @brief 最近一次认证数据报的客户端端点。 */
        boost::asio::ip::udp::endpoint Client;
        /** @brief 客户端提供的会话标识。 */
        std::array<std::uint8_t, SessionIdLen> ClientId{};
        /** @brief 由网关生成的服务端会话标识。 */
        std::array<std::uint8_t, SessionIdLen> ServerId{};
        /** @brief 下一个回包使用的数据包编号。 */
        std::uint64_t NextPacket{0};
        /** @brief 当前会话空闲到期时刻。 */
        Clock::time_point IdleDeadline;
        /** @brief 负责目标数据报收发的出站关联。 */
        std::unique_ptr<Prism::Contract::DgramAssoc> Link;
        /** @brief 与会话生命周期关联的排空预约。 */
        std::optional<Prism::Lifecycle::DrainReservation> Activity;
        /** @brief 等待出站写入的数据报队列。 */
        std::list<RelayRequest> Pending;
        /** @brief 请求取消当前出站写任务的信号。 */
        Net::cancellation_signal WriteCancel;
        /** @brief 分别取消两个地址族读取任务的信号。 */
        std::array<Net::cancellation_signal, 2> ReadCancel;
        /** @brief 分别记录两个地址族是否有读取任务。 */
        std::array<bool, 2> Reading{};
        /** @brief 是否有出站写任务正在运行。 */
        bool Writing{false};
        /** @brief 是否已请求停止本会话。 */
        bool Stopping{false};
        /** @brief 是否已启动会话排空尝试。 */
        bool Draining{false};
        /** @brief 根据服务端会话标识派生的回包子密钥。 */
        std::vector<std::uint8_t> CryptoSubkey;
        /** @brief 回包复用的 AEAD 上下文，仅在网关 strand 使用。 */
        std::optional<Prism::Crypto::AeadCtx> CryptoAead;
        /** @brief 回包分离头加密上下文，仅在网关 strand 使用。 */
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ReplyHeaderCipher{
            nullptr, &EVP_CIPHER_CTX_free};
        /** @brief 回包子密钥和 AEAD 上下文是否均已准备。 */
        bool CryptoReady{false};
        /** @brief 入站方向（客户端会话身份派生）复用 AEAD：与回包 ServerId 派生缓存相互独立。 */
        std::optional<Prism::Crypto::AeadCtx> InboundAead;
        /** @brief 根据客户端会话标识派生的入站子密钥。 */
        std::vector<std::uint8_t> InboundSubkey;
    };

    namespace Detail
    {
        /**
         * @brief 按需初始化回包分离头加密上下文。
         * @tparam Initializer 上下文初始化函数类型。
         * @param[in,out] Peer 在网关 strand 上访问的会话。
         * @param Key 同步借用的 16 字节密钥。
         * @param Initialize 用密钥初始化 EVP 上下文的函数。
         * @return 上下文可用时返回 true，分配或初始化失败时返回 false。
         */
        template <typename Initializer>
        [[nodiscard]] auto EnsureReplyHeaderCipher(GateState::Session& Peer,
                                                   std::span<const std::uint8_t, 16> Key,
                                                   Initializer Initialize)
            -> bool
        {
            if (Peer.ReplyHeaderCipher)
                return true;
            Peer.ReplyHeaderCipher.reset(EVP_CIPHER_CTX_new());
            if (!Peer.ReplyHeaderCipher || !Initialize(Peer.ReplyHeaderCipher.get(), Key) ||
                EVP_CIPHER_CTX_set_padding(Peer.ReplyHeaderCipher.get(), 0) != 1)
            {
                Peer.ReplyHeaderCipher.reset();
                return false;
            }
            return true;
        }
    } // namespace Detail
} // namespace Prism::Shadowsocks2022
