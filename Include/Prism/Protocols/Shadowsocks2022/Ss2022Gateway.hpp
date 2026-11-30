/** @file Ss2022Gateway.hpp @brief SS2022 raw UDP peer、账户租约、在途 I/O 及真实 drain owner。 */
#pragma once
#include <Prism/Contract/Ingress/Datagram/Raw.hpp>
#include <Prism/Foundation/Utility/TrafficSink.hpp>
#include <Prism/Protocols/Shadowsocks2022/GatewayState.hpp>
#include <Prism/Protocols/Shadowsocks2022/Prepared.hpp>
#include <Prism/Protocols/Shadowsocks2022/ResponseCodec.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>
namespace Prism::Shadowsocks2022
{
    [[nodiscard]] auto MakeTrafficObservation(
        const std::shared_ptr<Prism::Foundation::TrafficSink>& Traffic, Prism::GenerationId Generation,
        Prism::AccountId Account) -> Prism::Foundation::TrafficObservation;

    class Ss2022Gateway final : public Prism::Contract::RawDatagramIngress,
                                public std::enable_shared_from_this<Ss2022Gateway>
    {
    public:
        /** @brief 接管同一 prepared credential 和服务；协议不拥有公共 socket。 */
        explicit Ss2022Gateway(std::shared_ptr<const Prepared> Value);
        ~Ss2022Gateway() override;
        /** @brief 严格借用密文，仅验证实际 wire，不保存输入或申请 quota/rate 租约。 */
        [[nodiscard]] auto Matches(Prism::Contract::DatagramView Packet) const -> bool override;

        /** @brief 只匹配同凭据、同客户端会话且仍持有本代次租约的 raw 关联。 */
        [[nodiscard]] auto MatchesExistingAssociation(
            Prism::Contract::DatagramView Packet) const -> bool override;
        /** @brief 接管包并在本 strand 注册在途任务；close 后直接拒绝，bad auth/replay 不触发 egress。 */
        [[nodiscard]] auto Consume(std::span<Prism::Contract::DatagramPacket> Packets) -> std::size_t override;
        /** @brief 任意线程封止，取消会话的 DNS、收发与等待，排空后释放账户与代次租约。 */
        auto Close() noexcept -> void override;
        /** @brief 暴露 GatewayState 的 closed+barrier 物理退休事实，不读取公开 Drain 错误。 */
        [[nodiscard]] auto IsRetired() const noexcept -> bool;

        /** @brief 从 PeerRoute 原子快照读取仍持 account 与 generation lease 的关联。 */
        [[nodiscard]] auto HasActiveAssociations() const noexcept -> bool override;
        /** @brief 在协议 strand 等待取消后的实际 coroutine completion；无 half-close。 */
        auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    private:
        struct Parsed final
        {
            Prism::Protocols::ScopedMaterial Credential;
            Address Target;
            std::vector<std::uint8_t> Payload;
            boost::asio::ip::udp::endpoint Peer;
            std::array<std::uint8_t, SessionIdLen> Session{};
            std::uint64_t PacketId{0};
        };
        /**
         * @brief 完整解析一包 UDP 数据报。
         * @param Payload 密文数据报
         * @param SessionAead 可选的按会话复用 AEAD；密钥身份由调用方按分离头会话匹配保证
         * @param DerivedSubkey 可选输出：未走复用路径时回写逐包派生的子密钥，供调用方建立缓存
         */
        [[nodiscard]] auto Parse(std::span<const std::byte> Payload,
            Prism::Crypto::AeadContext *SessionAead = nullptr,
            std::vector<std::uint8_t> *DerivedSubkey = nullptr) const -> std::optional<Parsed>;
        [[nodiscard]] static auto AcceptId(GatewayState::ReplayWindow& Window, std::uint64_t Id) -> bool;
        [[nodiscard]] auto Admit(const Parsed& Packet, Prism::Foundation::GenerationUseLease GenerationUse)
            -> std::shared_ptr<GatewayState::Session>;
        [[nodiscard]] auto OpenSession(const Parsed& Packet, Prism::Foundation::GenerationUseLease GenerationUse)
            -> std::shared_ptr<GatewayState::Session>;
        auto Start(GatewayState::PacketAdmission Admission) -> void;
        static auto DrainOnStrand(std::shared_ptr<Ss2022Gateway> Self)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /**
         * @brief 按 wire key 查找构造期预建的分离头 AES 轮密钥缓存。
         * @details 缓存在构造函数内按凭据急切构建，此后只读；
         *          Matches 边界线程与 strand 并发查找安全。
         */
        [[nodiscard]] auto HeaderKeyFor(std::span<const std::uint8_t> Key) const
            -> const detail::SeparateAesKey *;
        std::vector<std::pair<std::array<std::uint8_t, 16>, detail::SeparateAesKey>> HeaderDecryptKeys_;
        std::shared_ptr<GatewayState> State_;
    };
} // namespace Prism::Shadowsocks2022
