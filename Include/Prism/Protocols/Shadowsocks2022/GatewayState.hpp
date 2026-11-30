/** @file GatewayState.hpp @brief raw UDP 实物、实际 I/O 屏障及原 executor 关闭所有者。 */
#pragma once
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Lifecycle/DrainBarrier.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Protocols/Shadowsocks2022/Prepared.hpp>

#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>
namespace Prism::Shadowsocks2022
{
    /** @brief 接入前构造的关闭槽位；不引用 binding/gateway，L1 只保存本实物。 */
    class GatewayState final : public Prism::Executor::ClosingResource,
                               public std::enable_shared_from_this<GatewayState>
    {
        struct CloseTicket final
        {
            std::optional<Prism::Lifecycle::DrainReservation> Reservation;
        };

    public:
        /** @brief Fire-and-forget 接入的有界在途包预算；超限 UDP 包按丢包语义拒绝。 */
        static constexpr std::size_t MaxPendingPackets = 128U;
        static constexpr std::size_t MaxPendingBytes = 8U * 1024U * 1024U;

        class PacketBudget final
        {
        public:
            PacketBudget() = default;
            PacketBudget(const PacketBudget &) = delete;
            auto operator=(const PacketBudget &) -> PacketBudget & = delete;
            PacketBudget(PacketBudget &&Other) noexcept;
            auto operator=(PacketBudget &&Other) noexcept -> PacketBudget & = delete;
            ~PacketBudget() noexcept;
            /** @brief 在 packet 退栈时先归还预算，再评估 owner 是否可释放。 */
            auto Release() noexcept -> void;
        private:
            friend class GatewayState;
            PacketBudget(std::atomic<std::size_t>* Pending, std::atomic<std::size_t>* Bytes,
                std::size_t Size);
            std::atomic<std::size_t> *Pending_{nullptr};
            std::atomic<std::size_t> *Bytes_{nullptr};
            std::size_t Size_{0U};
        };

        /** @brief 批次共持至最后一个包退出；计时器也可按值持有独立预约。 */
        class ActivityReservation final
        {
            struct Key final
            {
            };

        public:
            ActivityReservation(Key, std::shared_ptr<GatewayState> Owner,
                Prism::Lifecycle::DrainReservation Activity);
            ActivityReservation(ActivityReservation&& Other) noexcept;
            ~ActivityReservation() noexcept;
            ActivityReservation(const ActivityReservation&) = delete;
            auto operator=(const ActivityReservation&) -> ActivityReservation& = delete;

        private:
            friend class GatewayState;
            std::shared_ptr<GatewayState> Owner_;
            Prism::Lifecycle::DrainReservation Activity_;
        };

        /** @brief 持有逐包预算及该包所属批次的活动预约。 */
        class PacketReservation final
        {
        public:
            PacketReservation(const PacketReservation&) = delete;
            auto operator=(const PacketReservation&) -> PacketReservation& = delete;
            PacketReservation(PacketReservation&& Other) noexcept;
            auto operator=(PacketReservation&& Other) noexcept -> PacketReservation& = delete;
            ~PacketReservation() noexcept;

        private:
            friend class GatewayState;
            PacketReservation(std::shared_ptr<ActivityReservation> Batch, PacketBudget Budget);
            auto Complete() noexcept -> void;

            std::shared_ptr<ActivityReservation> Batch_;
            PacketBudget Budget_;
            bool Completed_{true};
        };

        /** @brief 一次 raw UDP 入队/运行资格，统一持有真实 DrainBarrier 与包预算预留。 */
        class PacketAdmission final
        {
        public:
            PacketAdmission(const PacketAdmission&) = delete;
            auto operator=(const PacketAdmission&) -> PacketAdmission& = delete;
            PacketAdmission(PacketAdmission&& Other) noexcept;
            auto operator=(PacketAdmission&& Other) noexcept -> PacketAdmission& = delete;
            [[nodiscard]] auto Packet() const noexcept -> const Prism::Contract::DatagramPacket&
            {
                return Packet_;
            }
            /** @brief 投递失败时取回未消费包；预约由本票据析构归还。 */
            [[nodiscard]] auto TakePacket() && noexcept -> Prism::Contract::DatagramPacket
            {
                return std::move(Packet_);
            }

        private:
            friend class GatewayState;
            friend class Ss2022Gateway;
            [[nodiscard]] auto TakeGenerationUseLease() noexcept
                -> Prism::Foundation::GenerationUseLease
            {
                return std::move(Packet_.GenerationUse);
            }
            PacketAdmission(Prism::Contract::DatagramPacket Packet,
                PacketReservation Reservation);

            PacketReservation Reservation_;
            Prism::Contract::DatagramPacket Packet_;
        };

        struct SessionKey final
        {
            const Prism::Account::CredentialMaterial* Material;
            std::array<std::uint8_t, SessionIdLen> Client;

            [[nodiscard]] auto operator==(const SessionKey&) const noexcept -> bool = default;
            [[nodiscard]] auto operator<=>(const SessionKey& Other) const noexcept -> std::strong_ordering;
        };

        struct SessionHash final
        {
            [[nodiscard]] auto operator()(const SessionKey& Key) const noexcept -> std::size_t;
        };

        using PeerRouteTable = std::vector<SessionKey>;
        using Clock = std::chrono::steady_clock;
        struct Session;
        struct RelayRequest;

        struct ReplayWindow final
        {
            std::uint64_t Highest{0};
            std::uint64_t Bits{0};
        };

        struct PeerState final
        {
            ReplayWindow Replay;
            Clock::time_point ReplayUntil{};
            std::shared_ptr<Session> Relay;
        };
        explicit GatewayState(std::shared_ptr<const Prepared> PreparedValue);
        /** @brief 任意线程先预约 finalizer 再封止；关闭与 peer lease 释放只能在原 strand。 */
        auto Close() noexcept -> void;
        /** @brief 最后 gateway owner 释放时保存尚未执行的 finalizer，反向联系不保留 gateway。 */
        auto OwnerReleased() noexcept -> void;
        /** @brief 沿唯一 reclaimer 请求回收；不可投递时保留同一个预构造实物到 L1。 */
        auto RequestRetirement() noexcept -> void override;
        /** @brief 关闭 finalizer 和所有真实 I/O 预约均完成才退休；Closed 标记不能代替此事实。 */
        [[nodiscard]] auto IsRetired() const noexcept -> bool override;
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override;

        /** @brief 取得一批共享的真实活动预约；关闭后拒绝新批次。 */
        [[nodiscard]] auto PrepareBatch() -> std::shared_ptr<ActivityReservation>;

        /** @brief 借用批预约并以逐包预算取得一次 owning packet 准入资格。 */
        [[nodiscard]] auto PreparePacketAdmission(Prism::Contract::DatagramPacket& Packet,
            const std::shared_ptr<ActivityReservation>& Batch) -> std::optional<PacketAdmission>;

    private:
        friend class Ss2022Gateway;

        /** @brief 仅由准入票据申请；成功后由同一票据持有直到真实退栈。 */
        [[nodiscard]] auto ReservePacket(std::size_t Bytes) noexcept -> std::optional<PacketBudget>;

        /** @brief 仅在 gateway strand 入队，接管已认证包预算至发送或丢弃。 */
        auto Enqueue(const std::shared_ptr<Session>& Peer, RelayRequest Request) -> void;
        [[nodiscard]] auto TrySendLiteral(const std::shared_ptr<Session>& Peer, const RelayRequest& Request)
            -> bool;
        auto TouchSession(Session& Peer, Clock::time_point Now, std::chrono::milliseconds Timeout) -> void;
        auto StartWriter(const std::shared_ptr<Session>& Peer) -> void;
        auto StartReader(const std::shared_ptr<Session>& Peer, Prism::Contract::DatagramAddressFamily Family)
            -> void;
        auto StopSession(const std::shared_ptr<Session>& Peer) noexcept -> void;
        auto TryDrainSession(const std::shared_ptr<Session>& Peer) noexcept -> void;
        auto CompleteSession(const std::shared_ptr<Session>& Peer) noexcept -> void;
        static auto WriteSession(std::shared_ptr<GatewayState> State, std::shared_ptr<Session> Peer)
            -> Net::awaitable<void>;
        static auto ReadSession(std::shared_ptr<GatewayState> State, std::shared_ptr<Session> Peer,
            Prism::Contract::DatagramAddressFamily Family) -> Net::awaitable<void>;
        [[nodiscard]] auto ReceiveScratch() -> std::span<std::uint8_t>;
        auto ArmExpiry(Clock::time_point Due) -> void;
        auto OnExpiry(std::uint64_t Sequence, const boost::system::error_code& Error) noexcept -> void;
        auto ReapExpired() -> void;

    public:

        /** @brief 在 gateway strand 发布带 peer/account/generation lease 回执的只读快照。 */
        auto PublishPeerRoutes() noexcept -> bool;
        /** @brief 在修改 strand peer map 前封止过期快照读，提交新快照后重新开放。 */
        auto BeginPeerRouteMutation() noexcept -> void;

        [[nodiscard]] auto PeerRouteSnapshotUnavailable() const noexcept -> bool;
        /** @brief 不可投递的正式失败边界，无新分配、无线程外释放或提前 Leave。 */
        auto BlockDispatch() noexcept -> void;
        /** @brief executor 暂停时保留同一 owner，等待 L1 在 executor 恢复后重试。 */
        auto DeferDispatch() noexcept -> void;
        std::shared_ptr<Prism::Executor::ContextOwner> Context;
        std::weak_ptr<Prism::Executor::ClosingStorage> Storage;
        std::atomic<std::shared_ptr<const Prepared>> Value;
        std::atomic<std::shared_ptr<const PeerRouteTable>> PeerRoutes;
        Net::strand<Net::any_io_executor> Strand;
        std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer;
        Prism::Lifecycle::DrainBarrier Barrier;
        std::atomic<bool> Closed{false};
        std::atomic<std::size_t> PendingPackets{0};
        std::atomic<std::size_t> PendingBytes{0};
        std::unordered_map<SessionKey, PeerState, SessionHash> Peers;

    private:
        /** @brief 同 strand 封止会话并取消 I/O；会话在回调退栈后归还预约。 */
        auto CloseOnStrand() noexcept -> void;
        /** @brief 真实 I/O 和 finalizer 全退栈后，在原 executor 释放材料与 DNS 等服务。 */
        auto ReleasePrepared() noexcept -> void;
        /** @brief 最后一个异步准入退栈后，在绑定 strand 评估材料释放。 */
        auto RequestPreparedRelease() noexcept -> void;
        /** @brief 原 executor 交付动作；隔离时保留同一关闭 owner。 */
        struct PreparedRelease final
        {
            std::shared_ptr<GatewayState> Owner;
            auto operator()() const noexcept -> void;
            auto OnQuarantine() const noexcept -> void;
        };
        std::shared_ptr<CloseTicket> Ticket_{std::make_shared<CloseTicket>()};
        std::optional<Net::steady_timer> Expiry_;
        std::unique_ptr<std::uint8_t[]> Scratch_;
        std::size_t Readers_{0};
        std::uint64_t ExpirySequence_{0};
        bool ExpiryPending_{false};
        std::atomic<bool> Scheduled_{false}, Finalized_{false};
        std::atomic<bool> DispatchFailed_{false}, PeerRouteSnapshotUnavailable_{false};
        std::atomic<bool> ResourcesReleased_{false};
    };




} // namespace Prism::Shadowsocks2022
