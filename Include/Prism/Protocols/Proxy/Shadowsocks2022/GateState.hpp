/** @file GateState.hpp @brief raw UDP 实物、实际 I/O 屏障及原 executor 关闭所有者。 */
#pragma once
#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Contracts/Packet/Association.hpp>
#include <Prism/Contracts/Packet/Raw.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Common/Provider/CredentialPin.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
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
    struct Prepared;

    /** @brief 接入前构造的关闭槽位；不引用 binding/gateway，L1 只保存本实物。 */
    class GateState final : public Prism::Executor::ClosingResource,
                            public std::enable_shared_from_this<GateState>
    {
        /** @brief 持有关停期间的排空预约。 */
        struct CloseTicket final
        {
            /** @brief 关闭 finalizer 持有的屏障预约；在释放材料前归还。 */
            std::optional<Prism::Lifecycle::DrainReservation> Reservation;
        };

    public:
        /** @brief 准入及后续处理中允许的最大在途包数。 */
        static constexpr std::size_t MaxPendingPackets = 128U;
        /** @brief 准入及后续处理中预留的最大入站载荷字节数。 */
        static constexpr std::size_t MaxPendingBytes = 8U * 1024U * 1024U;

        /** @brief 在析构时归还一个数据包的数量和字节预算。 */
        class PacketBudget final
        {
        public:
            /** @brief 创建不持有预算的空对象。 */
            PacketBudget() = default;

            /** @brief 禁止复制预算。 @param 1 不可复制的预算。 */
            PacketBudget(const PacketBudget&) = delete;

            /** @brief 禁止复制赋值。 @param 1 不可复制的预算。 @return 此操作已禁用。 */
            auto operator=(const PacketBudget&) -> PacketBudget& = delete;

            /** @brief 移交预算并清空来源。 @param Other 待移交的预算。 */
            PacketBudget(PacketBudget&& Other) noexcept;

            /** @brief 禁止移动赋值。 @param Other 不可赋值的预算。 @return 此操作已禁用。 */
            auto operator=(PacketBudget&& Other) noexcept -> PacketBudget& = delete;

            /** @brief 析构时归还仍持有的包数和字节预算。 */
            ~PacketBudget() noexcept;

            /** @brief 归还一包及对应字节预算；重复调用无效。 */
            auto Release() noexcept
                -> void;

        private:
            friend class GateState;
            /**
             * @brief 接管已计入的包数和字节预算。
             * @param Pending 借用的在途包数计数器。
             * @param Bytes 借用的在途字节计数器。
             * @param Size 本次预留的字节数。
             * @note 两个计数器须存活至预算归还。
             */
            PacketBudget(std::atomic<std::size_t>* Pending, std::atomic<std::size_t>* Bytes,
                std::size_t Size);
            /** @brief 借用的包数计数器；空指针表示不持有预算。 */
            std::atomic<std::size_t>* Pending_{nullptr};
            /** @brief 借用的字节计数器。 */
            std::atomic<std::size_t>* Bytes_{nullptr};
            /** @brief 本预算预留的载荷字节数。 */
            std::size_t Size_{0U};
        };

        /** @brief 批次共享或定时器独占的活动预约；对象析构时归还屏障。 */
        class ActivityReservation final
        {
            /** @brief 限制活动预约由网关内部创建。 */
            struct Key final
            {
            };

        public:
            /**
             * @brief 保活网关并接管已进入屏障的活动预约。
             * @param 1 限制内部创建的标签。
             * @param Owner 预约所属的网关状态。
             * @param Activity 已进入屏障的预约。
             */
            ActivityReservation(Key, std::shared_ptr<GateState> Owner,
                Prism::Lifecycle::DrainReservation Activity);

            /** @brief 移交活动预约及 owner。 @param Other 待移交的预约。 */
            ActivityReservation(ActivityReservation&& Other) noexcept;

            /** @brief 归还屏障预约并请求评估材料释放；移出后无操作。 */
            ~ActivityReservation() noexcept;

            /** @brief 禁止复制活动预约。 @param 1 不可复制的预约。 */
            ActivityReservation(const ActivityReservation&) = delete;

            /** @brief 禁止复制赋值。 @param 1 不可复制的预约。 @return 此操作已禁用。 */
            auto operator=(const ActivityReservation&) -> ActivityReservation& = delete;

        private:
            friend class GateState;
            /** @brief 保活包含屏障的网关状态。 */
            std::shared_ptr<GateState> Owner_;
            /** @brief 已进入屏障、析构时归还的活动预约。 */
            Prism::Lifecycle::DrainReservation Activity_;
        };

        /** @brief 持有逐包预算及该包所属批次的活动预约。 */
        class PacketReservation final
        {
        public:
            /** @brief 禁止复制逐包预约。 @param 1 不可复制的预约。 */
            PacketReservation(const PacketReservation&) = delete;

            /** @brief 禁止复制赋值。 @param 1 不可复制的预约。 @return 此操作已禁用。 */
            auto operator=(const PacketReservation&) -> PacketReservation& = delete;

            /** @brief 移交批预约和逐包预算。 @param Other 待移交的预约。 */
            PacketReservation(PacketReservation&& Other) noexcept;

            /** @brief 禁止移动赋值。 @param Other 不可赋值的预约。 @return 此操作已禁用。 */
            auto operator=(PacketReservation&& Other) noexcept -> PacketReservation& = delete;

            /** @brief 完成逐包预约并归还预算。 */
            ~PacketReservation() noexcept;

        private:
            friend class GateState;
            /**
             * @brief 接管批次活动预约和一包预算。
             * @param Batch 与其他包共享的活动预约。
             * @param Budget 该包已预留的数量和字节预算。
             */
            PacketReservation(std::shared_ptr<ActivityReservation> Batch, PacketBudget Budget);

            /** @brief 先归还逐包预算再释放批预约；最后共享引用退出时评估材料释放。 */
            auto Complete() noexcept
                -> void;

            /** @brief 保活批次活动及其网关 owner。 */
            std::shared_ptr<ActivityReservation> Batch_;
            /** @brief 本包的数量和字节预算。 */
            PacketBudget Budget_;
            /** @brief 本票据是否已完成或被移出。 */
            bool Completed_{true};
        };

        /** @brief 一次 raw UDP 入队/运行资格，统一持有真实 DrainFence 与包预算预留。 */
        class PacketAdmission final
        {
        public:
            /** @brief 禁止复制准入票据。 @param 1 不可复制的票据。 */
            PacketAdmission(const PacketAdmission&) = delete;

            /** @brief 禁止复制赋值。 @param 1 不可复制的票据。 @return 此操作已禁用。 */
            auto operator=(const PacketAdmission&) -> PacketAdmission& = delete;

            /** @brief 移交数据包和预约。 @param Other 待移交的票据。 */
            PacketAdmission(PacketAdmission&& Other) noexcept;

            /** @brief 禁止移动赋值。 @param Other 不可赋值的票据。 @return 此操作已禁用。 */
            auto operator=(PacketAdmission&& Other) noexcept -> PacketAdmission& = delete;

            /**
             * @brief 借用待处理的数据包。
             * @return 数据包引用；票据移动或销毁后不可继续使用，取走数据包后内容已移出。
             */
            [[nodiscard]] auto Packet() const noexcept
                -> const Prism::Contract::DatagramPacket&
            {
                return Packet_;
            }

            /**
             * @brief 投递失败时取回未消费的数据包。
             * @return 移出的数据包；预约仍由本票据持有并在析构时归还。
             */
            [[nodiscard]] auto TakePacket() && noexcept
                -> Prism::Contract::DatagramPacket
            {
                return std::move(Packet_);
            }

        private:
            friend class GateState;
            friend class Ss2022Gateway;

            /**
             * @brief 从票据中的数据包移出代次使用租约。
             * @return 移出的租约；原包没有租约时返回空租约。
             */
            [[nodiscard]] auto TakeGenerationUseLease() noexcept
                -> Prism::Foundation::GenerationUseLease
            {
                return std::move(Packet_.GenerationUse);
            }

            /**
             * @brief 接管入站数据包及其准入预约。
             * @param Packet 被移交的数据包。
             * @param Reservation 本包的批次活动与预算预约。
             */
            PacketAdmission(Prism::Contract::DatagramPacket Packet, PacketReservation Reservation);

            /** @brief 持有批次活动与逐包预算。 */
            PacketReservation Reservation_;
            /** @brief 待处理或待取回的数据包。 */
            Prism::Contract::DatagramPacket Packet_;
        };

        /** @brief 按凭据材料身份和客户端会话标识区分对端。 */
        struct SessionKey final
        {
            /** @brief 借用的凭据材料地址，仅作为身份键，不拥有材料。 */
            const Prism::Account::CredentialMaterial* Material;
            /** @brief 客户端会话标识。 */
            std::array<std::uint8_t, SessionIdLen> Client;

            /** @brief 比较材料地址与客户端标识。 @param 1 待比较的键。 @return 两者均相同为 true，否则为 false。 */
            [[nodiscard]] auto operator==(const SessionKey&) const noexcept -> bool = default;

            /** @brief 先比较材料地址，再比较客户端标识。 @param Other 待比较的键。 @return 键的顺序。 */
            [[nodiscard]] auto operator<=>(const SessionKey& Other) const noexcept -> std::strong_ordering;
        };

        /** @brief 计算包会话键的哈希。 */
        struct SessionHash final
        {
            /** @brief 对材料地址和客户端标识散列。 @param Key 待计算的键。 @return 哈希值。 */
            [[nodiscard]] auto operator()(const SessionKey& Key) const noexcept
                -> std::size_t;
        };

        /** @brief 已发布路由使用的键列表；键不持有凭据材料。 */
        using PeerRouteTable = std::vector<SessionKey>;
        /** @brief 计算会话及重放过期时间的单调时钟。 */
        using Clock = std::chrono::steady_clock;
        /** @brief strand 上管理的出站会话，完整定义在实现侧。 */
        struct Session;
        /** @brief 持有发送数据和预算的请求，完整定义在实现侧。 */
        struct RelayRequest;

        /** @brief 记录已接收包编号的滑动重放窗口。 */
        struct ReplayWindow final
        {
            /** @brief 位图非零时已接受的最大包编号。 */
            std::uint64_t Highest{0};
            /** @brief 相对最大编号的 64 位已接受包位图，最低位对应最大编号。 */
            std::uint64_t Bits{0};
        };

        /** @brief 保存对端的重放窗口和可选中继会话。 */
        struct PeerState final
        {
            /** @brief 对端已接受包的重放窗口。 */
            ReplayWindow Replay;
            /** @brief 无中继时可回收重放窗口的时刻。 */
            Clock::time_point ReplayUntil{};
            /** @brief 活动中继会话；为空时仅保留重放状态。 */
            std::shared_ptr<Session> Relay;
        };

        /** @brief 绑定准备结果及其执行域。 @param PreparedValue 非空的准备结果；构造时读取其 executor。 */
        explicit GateState(std::shared_ptr<const Prepared> PreparedValue);

        /** @brief 任意线程尝试预约 finalizer 并封止准入；关闭动作在原 strand 执行，不等待排空。 */
        auto Close() noexcept
            -> void;

        /** @brief 网关 owner 释放时请求关闭；未退休时尝试保留本状态。 */
        auto OwnerReleased() noexcept
            -> void;

        /** @brief 沿回收器请求关闭；不可投递时尝试向关闭存储保留同一状态。 */
        auto RequestRetirement() noexcept
            -> void override;

        /**
         * @brief 查询资源释放和屏障状态，不能以 Closed 标记代替。
         * @return 资源已释放、屏障无活动且未阻塞时为 true，否则为 false。
         * @note 此查询不单独等待 finalizer 回调退栈。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override;

        /** @brief 查询投递不可用标志。 @return 标志已置位为 true，否则为 false。 */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override;

        /**
         * @brief 取得一批数据包共享的活动预约。
         * @return 预约成功时返回共享对象，关闭或无法预约时返回空指针。
         * @throws std::bad_alloc 分配共享预约失败。
         */
        [[nodiscard]] auto PrepareBatch()
            -> std::shared_ptr<ActivityReservation>;

        /**
         * @brief 以批预约和逐包预算取得数据包准入资格。
         * @param[in,out] Packet 成功时移入票据，失败时保持原值。
         * @param Batch 本网关持有的批次活动预约。
         * @return 成功时返回票据；批次不属于本对象、关闭或预算不足时为空。
         */
        [[nodiscard]] auto PreparePacketAdmission(Prism::Contract::DatagramPacket& Packet,
            const std::shared_ptr<ActivityReservation>& Batch)
            -> std::optional<PacketAdmission>;

    private:
        friend class Ss2022Gateway;

        /**
         * @brief 预留一包及其入站载荷字节预算。
         * @param Bytes 入站数据包的载荷字节数。
         * @return 成功返回预算；包数或字节上限不足时为空。
         */
        [[nodiscard]] auto ReservePacket(std::size_t Bytes) noexcept
            -> std::optional<PacketBudget>;

        /**
         * @brief 在 strand 直接处理或入队已认证的发送请求；停止时丢弃请求。
         * @param Peer 目标会话。
         * @param Request 按值接管的发送请求及其预算。
         * @throws std::bad_alloc 队列插入分配失败。
         */
        auto Enqueue(const std::shared_ptr<Session>& Peer, RelayRequest Request)
            -> void;

        /**
         * @brief 尝试直接发送数值地址的请求。
         * @param Peer 目标会话。
         * @param Request 调用期间借用的发送请求。
         * @return 已尝试发送或已超时为 true（也可能发送失败）；非数值地址或 WouldBlock 为 false。
         */
        [[nodiscard]] auto TrySendLiteral(const std::shared_ptr<Session>& Peer, const RelayRequest& Request)
            -> bool;

        /**
         * @brief 更新会话空闲截止时间并安排过期检查。
         * @param[in,out] Peer 目标会话。
         * @param Now 当前单调时钟时间。
         * @param Timeout 空闲超时。
         */
        auto TouchSession(Session& Peer, Clock::time_point Now, std::chrono::milliseconds Timeout)
            -> void;

        /** @brief 为会话启动至多一个写循环；启动失败时停止会话。 @param Peer 目标会话。 */
        auto StartWriter(const std::shared_ptr<Session>& Peer)
            -> void;

        /** @brief 为地址族启动至多一个读循环；启动失败时停止会话。 @param Peer 目标会话。 @param Family 接收地址族。 */
        auto StartReader(const std::shared_ptr<Session>& Peer, Prism::Contract::DatagramAddressFamily Family)
            -> void;

        /** @brief 丢弃队列并请求关闭和取消在途 I/O；不等待排空。 @param Peer 待停止的会话。 */
        auto StopSession(const std::shared_ptr<Session>& Peer) noexcept
            -> void;

        /** @brief 在停止且读写循环退出后启动 association 排空。 @param Peer 待排空的会话。 @note 排空失败会阻塞屏障。 */
        auto TryDrainSession(const std::shared_ptr<Session>& Peer) noexcept
            -> void;

        /** @brief 排空成功后释放关联和租约并更新路由。 @param Peer 已排空的会话。 */
        auto CompleteSession(const std::shared_ptr<Session>& Peer) noexcept
            -> void;

        /**
         * @brief 顺序处理会话的待发队列，直到队列为空或会话停止。
         * @param State 按值保活的网关状态。
         * @param Peer 按值保活的会话。
         * @return 等待写循环退出；正常处理的逐包结果记入流量观测。
         * @note 协程异常由启动者停止会话。
         */
        static auto WriteSession(std::shared_ptr<GateState> State, std::shared_ptr<Session> Peer)
            -> Net::awaitable<void>;

        /**
         * @brief 接收指定地址族的回复并向客户端发送。
         * @param State 按值保活的网关状态。
         * @param Peer 按值保活的会话。
         * @param Family 待读取的地址族。
         * @return 等待读循环退出；取消或不可恢复错误可结束循环。
         * @note 协程异常由启动者停止会话。
         */
        static auto ReadSession(std::shared_ptr<GateState> State, std::shared_ptr<Session> Peer,
            Prism::Contract::DatagramAddressFamily Family)
            -> Net::awaitable<void>;

        /**
         * @brief 按需取得共享接收暂存区。
         * @return 借用的 ReceiveBufferBytes 字节视图；所有读任务退出或资源释放时失效。
         * @note 同一 strand 的 ReceivePacket 按其同步接收和复制约定共享该缓冲。
         * @throws std::bad_alloc 暂存区分配失败。
         */
        [[nodiscard]] auto ReceiveScratch()
            -> std::span<std::uint8_t>;

        /** @brief 尝试安排过期检查；已有更早等待或屏障不可进入时不重设。 @param Due 单调时钟截止时间。 */
        auto ArmExpiry(Clock::time_point Due)
            -> void;

        /** @brief 忽略过期序号和等待错误；有效回调检查过期项。 @param Sequence 等待序号。 @param Error 等待结果。 */
        auto OnExpiry(std::uint64_t Sequence, const boost::system::error_code& Error) noexcept
            -> void;

        /** @brief 停止过期会话、清除过期重放状态并安排下次检查。 */
        auto ReapExpired()
            -> void;

    public:
        /**
         * @brief 在 strand 发布未停止会话的排序路由键快照。
         * @return 发布成功为 true；构造失败时标记不可用并阻塞屏障，返回 false。
         * @note 快照只保存键，不单独持有 peer、账户或代次租约。
         */
        auto PublishPeerRoutes() noexcept
            -> bool;

        /** @brief 在 strand 修改 peer map 前将路由快照标记为不可用。 */
        auto BeginPeerRouteMutation() noexcept
            -> void;

        /** @brief 查询路由快照不可用标志。 @return 标志已置位为 true，否则为 false。 */
        [[nodiscard]] auto PeerRouteSnapshotUnavailable() const noexcept
            -> bool;

        /** @brief 阻塞屏障、标记投递失败并尝试在关闭存储中保留本 owner。 */
        auto BlockDispatch() noexcept
            -> void;

        /** @brief 标记投递不可用并尝试保留 owner，供执行域恢复后重试；不直接阻塞屏障。 */
        auto DeferDispatch() noexcept
            -> void;
        /** @brief 可选的原执行上下文 owner；存在时用于保活并检查调度能力。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context;
        /** @brief 可选的关闭实物存储弱引用。 */
        std::weak_ptr<Prism::Executor::CloseStore> Storage;
        /** @brief 共享的准备结果；满足释放条件后清空。 */
        std::atomic<std::shared_ptr<const Prepared>> Value;
        /** @brief 原子发布的排序路由键快照；键中的材料指针不拥有材料。 */
        std::atomic<std::shared_ptr<const PeerRouteTable>> PeerRoutes;
        /** @brief 串行处理 peer、发送和关闭动作的执行域。 */
        Net::any_io_executor Strand;
        /** @brief 向原 strand 投递关闭和释放动作的回收器。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
        /** @brief 跟踪活动、finalizer 和排空失败的屏障。 */
        Prism::Lifecycle::DrainFence Barrier;
        /** @brief 是否已封止网关准入；不代表资源已退休。 */
        std::atomic<bool> Closed{false};
        /** @brief 已预留且尚未归还的入站包数。 */
        std::atomic<std::size_t> PendingPackets{0};
        /** @brief 已预留且尚未归还的入站包载荷字节数。 */
        std::atomic<std::size_t> PendingBytes{0};
        /** @brief 由 strand 管理的 peer 重放状态和会话表。 */
        std::unordered_map<SessionKey, PeerState, SessionHash> Peers;

    private:
        /** @brief 在 strand 请求停止会话和定时器并结束 finalizer；不等待 I/O 排空。 */
        auto CloseOnStrand() noexcept
            -> void;

        /** @brief finalizer 已标记完成且屏障空闲、未阻塞时，在 strand 释放材料和 peer 等资源。 */
        auto ReleasePrepared() noexcept
            -> void;

        /** @brief 满足 finalizer 和屏障条件时，在 strand 直接或投递材料释放。 */
        auto RequestPreparedRelease() noexcept
            -> void;

        /** @brief 原 executor 交付动作；隔离时保留同一关闭 owner。 */
        struct PreparedRelease final
        {
            /** @brief 保活待释放材料的网关状态。 */
            std::shared_ptr<GateState> Owner;
            /** @brief 在原 strand 尝试释放材料。 */
            auto operator()() const noexcept
                -> void;

            /** @brief 动作被隔离时阻塞排空并尝试保留 owner。 */
            auto OnQuarantine() const noexcept
                -> void;
        };

        /** @brief 关闭 finalizer 使用的屏障预约槽。 */
        std::shared_ptr<CloseTicket> Ticket_{std::make_shared<CloseTicket>()};
        /** @brief 按需创建的 peer 过期定时器。 */
        std::optional<Net::steady_timer> Expiry_;
        /** @brief 同 strand 读循环共享的接收暂存区。 */
        std::unique_ptr<std::uint8_t[]> Scratch_;
        /** @brief 所有会话和地址族当前运行的读循环数量。 */
        std::size_t Readers_{0};
        /** @brief 当前过期等待序号，用于识别旧回调。 */
        std::uint64_t ExpirySequence_{0};
        /** @brief 当前序号的过期等待是否尚未处理。 */
        bool ExpiryPending_{false};
        /** @brief 阻止重复投递关闭 finalizer 的标志。 */
        std::atomic<bool> Scheduled_{false};
        /** @brief strand 上的关闭 finalizer 已执行到释放预约阶段。 */
        std::atomic<bool> Finalized_{false};
        /** @brief 投递失败或执行域不可调度的标志。 */
        std::atomic<bool> DispatchFailed_{false};
        /** @brief 路由快照处于修改中或发布失败的标志。 */
        std::atomic<bool> PeerRouteSnapshotUnavailable_{false};
        /** @brief 准备结果、peer、暂存区和定时器已释放。 */
        std::atomic<bool> ResourcesReleased_{false};
    };
} // namespace Prism::Shadowsocks2022
