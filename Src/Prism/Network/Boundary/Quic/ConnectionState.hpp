/**
 * @file ConnectionState.hpp
 * @brief QUIC Boundary 注册表的 CID、peer 与 close owner 私有状态。
 */
#pragma once

#include <Prism/Network/Boundary/CloseOwner.hpp>
#include <Prism/Network/Boundary/QuicInitial.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <unordered_map>

namespace Prism::Boundary
{
    /**
     * @brief 持有 QUIC 连接的 CID 与对端索引及接纳、迁移和关闭状态。
     * @note 表和关闭回调须由调用方串行化；停止接纳标志可跨线程设置。
     */
    struct QuicRegistry::State final
    {
        /** @brief 注册表使用的 QUIC 连接标识类型。 */
        using Cid = QuicCid;

        /** @brief 以二进制字节计算透明 QUIC CID 哈希。 */
        struct QuicConnectionIdHash final
        {
            /** @brief 允许使用借用的 CID 字节进行异构查找。 */
            using is_transparent = void;

            /**
             * @brief 计算持有型 CID 的字节哈希。
             * @param Id 同步借用的连接标识。
             * @return 按字节计算的哈希值。
             */
            [[nodiscard]] auto operator()(const QuicCid& Id) const noexcept
                -> std::size_t
            {
                return (*this)(std::span<const std::byte>(Id.data(), Id.size()));
            }

            /**
             * @brief 计算借用 CID 字节的哈希。
             * @param Id 同步借用的连接标识字节。
             * @return 按字节计算的哈希值。
             */
            [[nodiscard]] auto operator()(const std::span<const std::byte> Id) const noexcept
                -> std::size_t
            {
                if (Id.size() == 8U)
                {
                    std::uint64_t Word = 0;
                    std::memcpy(&Word, Id.data(), sizeof(Word));
                    Word ^= Word >> 30U;
                    Word *= 0xBF58476D1CE4E5B9ULL;
                    Word ^= Word >> 27U;
                    Word *= 0x94D049BB133111EBULL;
                    Word ^= Word >> 31U;
                    return static_cast<std::size_t>(Word);
                }
                std::uint64_t Hash = 14695981039346656037ULL ^ Id.size();
                std::size_t Offset = 0;
                while (Offset + 8U <= Id.size())
                {
                    std::uint64_t Word = 0;
                    std::memcpy(&Word, Id.data() + Offset, sizeof(Word));
                    Hash ^= Word;
                    Hash *= 1099511628211ULL;
                    Offset += 8U;
                }
                while (Offset < Id.size())
                {
                    Hash ^= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(Id[Offset++]));
                    Hash *= 1099511628211ULL;
                }
                return static_cast<std::size_t>(Hash);
            }
        };

        /** @brief 对持有型 CID 与借用 span 执行透明二进制相等比较。 */
        struct QuicConnectionIdEqual final
        {
            /** @brief 允许使用借用的 CID 字节进行异构查找。 */
            using is_transparent = void;

            /**
             * @brief 比较两个持有型 CID 的字节。
             * @param Left 同步借用的左侧连接标识。
             * @param Right 同步借用的右侧连接标识。
             * @return 长度和全部字节相同时为 true，否则为 false。
             */
            [[nodiscard]] auto operator()(const QuicCid& Left, const QuicCid& Right) const noexcept
                -> bool
            {
                return Left.size() == Right.size() && std::equal(Left.begin(), Left.end(), Right.begin());
            }

            /**
             * @brief 比较持有型 CID 与借用字节。
             * @param Left 同步借用的左侧连接标识。
             * @param Right 同步借用的右侧连接标识字节。
             * @return 长度和全部字节相同时为 true，否则为 false。
             */
            [[nodiscard]] auto operator()(const QuicCid& Left,
                const std::span<const std::byte> Right) const noexcept
                -> bool
            {
                return Left.size() == Right.size() && std::equal(Left.begin(), Left.end(), Right.begin());
            }

            /**
             * @brief 比较借用字节与持有型 CID。
             * @param Left 同步借用的左侧连接标识字节。
             * @param Right 同步借用的右侧连接标识。
             * @return 长度和全部字节相同时为 true，否则为 false。
             */
            [[nodiscard]] auto operator()(const std::span<const std::byte> Left,
                const QuicCid& Right) const noexcept
                -> bool
            {
                return Left.size() == Right.size() && std::equal(Left.begin(), Left.end(), Right.begin());
            }
        };

        /** @brief 保存一个 CID 对应的连接所有者和对端地址。 */
        struct Entry final
        {
            /** @brief 与该 CID 关联的共享连接 owner。 */
            std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner> Owner;
            /** @brief 该 CID 当前对应的对端地址。 */
            Udp::endpoint Peer;
        };

        /** @brief 保存对端迁移所需的执行器、弱引用和地址。 */
        struct PeerChangeRequest final
        {
            /** @brief 用于投递迁移操作的执行器。 */
            Net::any_io_executor Executor;
            /** @brief 待更新注册表的弱引用。 */
            std::weak_ptr<QuicRegistry> Registry;
            /** @brief 待迁移连接租约的弱引用。 */
            std::weak_ptr<Prism::Contract::QuicConnectionLease> Lease;
            /** @brief 迁移前的对端地址。 */
            Udp::endpoint OldPeer;
            /** @brief 迁移后的对端地址。 */
            Udp::endpoint NewPeer;
        };

        /** @brief 按 CID 查找连接条目的容器类型。 */
        using EntryMap = std::unordered_map<Cid, Entry, QuicConnectionIdHash, QuicConnectionIdEqual>;

        /**
         * @brief 保存配置并绑定连接容量预算。
         * @param Value 按值接收的配置；连接容量预算须非空。
         * @note 预算为空时抛出 std::invalid_argument。
         */
        explicit State(Options Value);

        /** @brief 清除保留的关闭重试链。 */
        ~State() noexcept;

        /**
         * @brief 按 CID 或对端查找连接，并在适用时尝试接纳未知连接。
         * @param Packet 同步借用的包及分类结果。
         * @param Ingress 同步借用的入口绑定快照；可为空。
         * @param Registry 同步借用的所属注册表。
         * @return 返回包的接纳、拒绝、容量不足或未处理结果。
         */
        [[nodiscard]] auto Handle(const BoundaryPacketView& Packet,
            const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress,
            QuicRegistry& Registry)
            -> QuicAdmissionDisposition;

        /**
         * @brief 处理未知 CID，并在允许时创建新连接。
         * @param Packet 同步借用的包及分类结果。
         * @param Ingress 同步借用的入口绑定快照；可为空。
         * @param Registry 同步借用的所属注册表。
         * @return 返回接纳、拒绝、容量不足或未处理结果。
         */
        [[nodiscard]] auto HandleUnknownConnection(const BoundaryPacketView& Packet,
            const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress,
            QuicRegistry& Registry)
            -> QuicAdmissionDisposition;

        /**
         * @brief 为指定租约迁移对端地址及其 CID 索引。
         * @param Lease 同步借用的现有连接租约。
         * @param OldPeer 同步借用的原对端地址。
         * @param NewPeer 同步借用的新对端地址。
         * @return 返回已迁移、未处理、地址冲突或资源不足的结果。
         * @note 索引发布遇到其他异常时回滚后继续抛出。
         */
        [[nodiscard]] auto MigratePeer(const Prism::Contract::QuicConnectionLease& Lease,
            const Udp::endpoint& OldPeer, const Udp::endpoint& NewPeer)
            -> QuicPeerMigrationDisposition;

        /**
         * @brief 登记外部连接租约及其 CID。
         * @param Input 按值接收的租约、CID 与对端地址。
         * @param Registry 同步借用的所属注册表。
         * @return 登记成功为 true；身份、地址、容量或登记条件不满足时为 false。
         */
        [[nodiscard]] auto Register(Registration Input, QuicRegistry& Registry)
            -> bool;

        /**
         * @brief 移除指定 CID，必要时请求关闭对应连接。
         * @param ConnectionId 同步借用的连接标识字节。
         * @return 成功移除为 true；未找到或关闭请求未受理时为 false。
         */
        [[nodiscard]] auto Remove(std::span<const std::byte> ConnectionId)
            -> bool;

        /**
         * @brief 根据 CID 确认已关闭的 owner 并退休其资源。
         * @param ConnectionId 同步借用的连接标识字节。
         * @return 找到且确认连接已关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto OnOwnerClosed(std::span<const std::byte> ConnectionId)
            -> bool;

        /**
         * @brief 根据租约确认已关闭的 owner 并退休其资源。
         * @param Lease 同步借用的连接租约。
         * @return 身份与租约匹配且连接已关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto OnOwnerClosed(const Prism::Contract::QuicConnectionLease& Lease)
            -> bool;

        /** @brief 停止接纳新的连接。 */
        auto StopAdmission() noexcept
            -> void;

        /**
         * @brief 停止接纳并向全部 owner 请求关闭。
         * @return 全部关闭请求受理时成功，否则返回遍历中的首个失败。
         * @note 此操作不等待连接物理退休。
         */
        [[nodiscard]] auto Drain()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 标记关闭并向全部 owner 请求关闭。
         * @return 全部关闭请求受理时成功，否则返回遍历中的首个失败。
         * @note 此操作不等待连接物理退休。
         */
        [[nodiscard]] auto Close()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 按 CID 重试迁移失败连接的关闭请求。
         * @param ConnectionId 同步借用的连接标识字节。
         * @return 关闭请求受理时成功；未找到、未发生迁移失败或请求失败时返回错误。
         */
        [[nodiscard]] auto RetryPeerMigrationClose(std::span<const std::byte> ConnectionId)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 查询已登记的 CID 条目数量。
         * @return 当前 CID 条目数；同一连接可有多个条目。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

        /**
         * @brief 查询共享接纳预算中的活跃连接数量。
         * @return 预算当前记录的活跃连接数。
         */
        [[nodiscard]] auto ActiveConnectionCount() const noexcept
            -> std::size_t;

        /**
         * @brief 按协议绑定标识查询当前保留的活跃连接数。
         * @param BindingId 同步借用的协议绑定标识。
         * @return 对应绑定的活跃连接数。
         */
        [[nodiscard]] auto ActiveConnectionCountByBinding(std::string_view BindingId) const noexcept
            -> std::size_t;

        /**
         * @brief 查询注册表的物理退休标志。
         * @return 已确认退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /** @brief 同步借用一次接纳发布所需的 owner、预约、双 CID 和 peer。 */
        struct AdmissionPublication final
        {
            /** @brief 同步借用的待发布连接 owner。 */
            const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner;
            /** @brief 同步借用的待发布连接租约。 */
            const std::shared_ptr<Prism::Contract::QuicConnectionLease>& Lease;
            /** @brief 同步借用的容量预约。 */
            const std::shared_ptr<QuicBudget::Reservation>& Reservation;
            /** @brief 同步借用的客户端 CID。 */
            const Cid& ClientCid;
            /** @brief 同步借用的服务端 CID。 */
            const Cid& ServerCid;
            /** @brief 同步借用的对端地址。 */
            const Udp::endpoint& Peer;
        };

        /**
         * @brief 发布双 CID、分类器和 owner 预约，失败按原顺序关闭或撤销。
         * @param Input 同步借用的接纳发布资源。
         * @return 发布成功为 Accepted，否则为 Rejected。
         */
        [[nodiscard]] auto PublishAdmissionAliases(const AdmissionPublication& Input)
            -> QuicAdmissionDisposition;

        /**
         * @brief 已发布新 peer 索引后提交别名并移除旧 peer 索引。
         * @param Identity 待迁移连接的稳定身份。
         * @param OldPeer 同步借用的原对端地址。
         * @param NewPeer 同步借用的新对端地址。
         */
        auto CommitPeerMigration(QuicConnectionRegistryCloseOwner::OwnerIdentity Identity,
            const Udp::endpoint& OldPeer, const Udp::endpoint& NewPeer)
            -> void;

        /**
         * @brief 为连接租约安装向控制执行器投递的地址迁移回调。
         * @param Owner 同步借用的连接 owner。
         * @param Registry 同步借用的所属注册表。
         * @return 安装成功或不支持时成功；注册表失效、安装失败或异常时返回错误。
         * @note 未配置执行器时直接成功，不安装回调。
         */
        [[nodiscard]] auto InstallPeerChange(
            const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner, QuicRegistry& Registry)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 向请求中的执行器投递对端地址迁移。
         * @param Request 按值接收的执行器、弱引用及地址。
         * @return 成功投递时成功；目标已失效或投递异常时返回错误。
         * @note 成功仅表示已投递，不表示迁移已完成。
         */
        [[nodiscard]] static auto SubmitPeerChange(PeerChangeRequest Request)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 在执行域尝试迁移；失败时移除别名并请求关闭。
         * @param Request 按值接收的目标弱引用及新旧地址。
         */
        static auto ApplyPeerChange(PeerChangeRequest Request) noexcept
            -> void;

        /**
         * @brief 重试迁移失败连接的关闭请求。
         * @param Owner 同步借用的连接 owner；可为空。
         * @return 关闭请求受理时成功；owner 无效、未记录迁移失败或请求失败时返回错误。
         */
        [[nodiscard]] auto RetryPeerMigrationClose(
            const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 将需要重试关闭的有效 owner 加入队列并尝试调度。
         * @param Owner 同步借用的连接 owner；可为空。
         */
        auto RememberCloseRetry(
            const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner) noexcept
            -> void;

        /**
         * @brief 从待重试关闭链中移除指定 owner。
         * @param Owner 同步借用的连接 owner；可为空。
         */
        auto ForgetCloseRetry(const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner) noexcept
            -> void;

        /**
         * @brief 请求关闭并在失败时保留 owner 以便重试。
         * @param Owner 同步借用的连接 owner；可为空。
         * @return 关闭请求受理时成功；owner 无效或请求失败时返回错误。
         */
        [[nodiscard]] auto RequestOwnerClose(
            const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 取出一个符合条件的 owner 重试关闭。
         * @param Automatic 为 true 时跳过自动重试次数已耗尽的 owner。
         */
        auto RetryPendingClose(bool Automatic)
            -> void;

        /** @brief 在具备执行器和待重试 owner 时投递一次自动重试。 */
        auto ScheduleCloseRetry() noexcept
            -> void;

        /**
         * @brief 恢复注册表并执行一次自动关闭重试。
         * @param Registry 按值接收的注册表弱引用。
         */
        static auto RunCloseRetry(std::weak_ptr<QuicRegistry> Registry) noexcept
            -> void;

        /**
         * @brief 创建连接关闭后的 owner 退休回调。
         * @param Reservation 同步借用并复制到回调中的容量预约。
         * @param Registry 按值接收并保存到回调中的注册表弱引用。
         * @return 返回持有预约的回调；注册表失效时回调直接完成预约。
         * @note 回调直接访问注册表状态，调用方须保证与其他表操作串行。
         */
        [[nodiscard]] auto CloseObserver(const std::shared_ptr<QuicBudget::Reservation>& Reservation,
            std::weak_ptr<QuicRegistry> Registry)
            -> std::function<void()>;

        /**
         * @brief 查找对端地址对应的唯一活跃 owner 条目。
         * @param Peer 同步借用的对端地址。
         * @return 匹配条目的迭代器；无匹配或匹配多个 owner 时返回末迭代器。
         */
        [[nodiscard]] auto FindPeer(const Udp::endpoint& Peer)
            -> EntryMap::iterator;

        /**
         * @brief 插入 CID 条目并登记对端与分类器索引。
         * @param Key 按值接收的连接标识。
         * @param Value 按值接收的 owner 和对端地址。
         * @return 返回条目迭代器及是否插入；索引或分类器登记失败时返回末迭代器与 false。
         */
        [[nodiscard]] auto InsertEntry(Cid Key, Entry Value)
            -> std::pair<EntryMap::iterator, bool>;

        /**
         * @brief 为同一 owner 登记两个 CID；失败时撤销已登记项。
         * @param Primary 按值接收的首个连接标识。
         * @param Secondary 按值接收的第二个连接标识。
         * @param Value 按值接收的 owner 和对端地址。
         * @return 成功返回首个 CID 的迭代器，失败返回末迭代器。
         */
        [[nodiscard]] auto InsertOwnerAliases(Cid Primary, Cid Secondary, Entry Value)
            -> EntryMap::iterator;

        /**
         * @brief 删除 CID 条目及其对端索引，按需移除分类器登记。
         * @param It 待删除的有效条目迭代器。
         * @param RemoveClassifier 是否同时删除分类器中的 CID。
         * @return 被删除条目的下一迭代器。
         */
        auto EraseEntry(EntryMap::iterator It, bool RemoveClassifier = true)
            -> EntryMap::iterator;

        /**
         * @brief 尝试生成与现有登记不冲突的服务端 CID。
         * @param ClientCid 同步借用的客户端连接标识。
         * @return 成功返回生成的 CID；生成失败或尝试耗尽时返回空。
         */
        [[nodiscard]] auto AllocateServerConnectionId(const Cid& ClientCid)
            -> std::optional<Cid>;

        /**
         * @brief 请求关闭接纳失败的 owner 并返回拒绝结果。
         * @param Owner 同步借用的连接 owner。
         * @return 始终返回 Rejected；关闭失败由重试机制保留。
         */
        [[nodiscard]] auto RejectAdmissionOwner(
            const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner) noexcept
            -> QuicAdmissionDisposition;

        /**
         * @brief 删除接纳失败的连接别名并请求关闭。
         * @param Owner 同步借用的连接 owner。
         */
        auto CloseRejectedAdmissionOwner(
            const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner)
            -> void;

        /** @brief 判断对端地址是否存在索引。 */
        [[nodiscard]] auto HasPeer(const Udp::endpoint& Peer) const
            -> bool;

        /** @brief 判断对端地址是否有指定身份的 owner 条目。 */
        [[nodiscard]] auto HasPeerOwner(const Udp::endpoint& Peer,
            const Prism::Contract::QuicConnectionOwner* Identity) const
            -> bool;

        /** @brief 判断指定 owner 是否已有其他对端地址的条目。 */
        [[nodiscard]] auto HasOwnerAtDifferentPeer(const Prism::Contract::QuicConnectionOwner* Identity,
            const Udp::endpoint& Peer) const
            -> bool;

        /** @brief 删除指定 owner 的全部 CID 别名及索引。 */
        auto EraseAliases(const Prism::Contract::QuicConnectionOwner* Identity)
            -> void;

        /** @brief 根据容量预约退休对应 owner 并完成预约。 */
        auto RetireOwner(const QuicBudget::Reservation* Reservation)
            -> void;

        /**
         * @brief 请求关闭全部 owner，并移除关闭已受理的 CID 条目。
         * @return 全部请求受理时成功，否则返回遍历中的首个失败。
         * @note 此操作不等待 owner 物理退休。
         */
        [[nodiscard]] auto RequestCloseAll()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 向匹配的连接分派包，并按关闭状态清理别名。
         * @param It 目标连接条目的有效迭代器。
         * @param Packet 同步借用的包及分类结果。
         * @param CloseRejected 为 true 时对被拒绝的包请求关闭连接。
         * @return 返回包已接纳、已拒绝或未处理的结果。
         */
        [[nodiscard]] auto DispatchAndPrune(EntryMap::iterator It, const BoundaryPacketView& Packet,
            bool CloseRejected)
            -> QuicAdmissionDisposition;

        /**
         * @brief 向配置的观察者报告注册表事件。
         * @param Stage 要报告的阶段。
         * @param Accepted 事件是否表示已接纳。
         * @param Failure 事件携带的失败信息。
         */
        auto Notify(QuicConnectionRegistryStage Stage, bool Accepted,
            Prism::Fault::Failure Failure = {}) noexcept
            -> void;

        /** @brief 在注册表关闭且条目和 owner 均已清空时标记物理退休。 */
        auto UpdatePhysicalRetirement() noexcept
            -> void;

        /** @brief 清空多包 Initial 重组暂存及到期队列。 */
        auto ClearPendingInitials() noexcept
            -> void;

        /** @brief 注册表配置及注入的资源。 */
        Options Options_;
        /** @brief 唯一连接 owner 及关闭状态的持有者。 */
        QuicConnectionRegistryCloseOwner CloseOwner_;
        // 每个 owner 最多自动接力四次；入包与显式关闭仍可推进已耗尽的 owner。
        /** @brief 每个 owner 最多自动重试关闭的次数。 */
        static constexpr std::size_t MaxAutomaticCloseRetries{4U};
        /** @brief 自动重试关闭时使用的注册表弱引用。 */
        std::weak_ptr<QuicRegistry> RetryRegistry_;
        /** @brief 等待重试关闭的 owner 链表头。 */
        std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner> PendingCloseRetry_;
        /** @brief 是否已有自动关闭重试被投递。 */
        bool CloseRetryScheduled_{false};
        /** @brief 多 QUIC 共享端口下的多包 Initial CRYPTO 重组暂存条目。 */
        struct PendingInitial final
        {
            /** @brief 单调递增的暂存序号，避免同 CID 重用时误删新条目。 */
            std::uint64_t Sequence{0};
            /** @brief 首次收到该 DCID 的时间戳。 */
            std::chrono::steady_clock::time_point CreatedAt{};
            /** @brief 当前重组所属的远端端点。 */
            Udp::endpoint Peer;
            /** @brief 关联的 CRYPTO 重组器。 */
            QuicInitialAssembler Assembler{};
            /** @brief 按到达顺序保存的原始 Initial 包。 */
            std::vector<std::vector<std::byte>> Packets{};
            /** @brief 多包重组期间暂持的源 IP 并发租约。 */
            Prism::Foundation::IngressLease IpLease{};
        };

        /** @brief 多包重组暂存表类型。 */
        using PendingInitialMap =
            std::unordered_map<Cid, PendingInitial, QuicConnectionIdHash, QuicConnectionIdEqual>;
        /** @brief 多包 Initial 到期队列类型。 */
        using PendingInitialQueue = std::deque<std::pair<std::uint64_t, Cid>>;

        /** @brief 按 CID 保存连接 owner 与对端地址的索引。 */
        EntryMap Entries_;
        /** @brief 多 QUIC 共享端口等待多包重组分流的暂存表。 */
        PendingInitialMap PendingInitials_;
        /** @brief 按入队顺序跟踪多包 Initial 暂存条目（序号、CID）的有界到期队列。 */
        PendingInitialQueue PendingInitialOrder_;
        /** @brief 下一个分配的多包 Initial 暂存序号。 */
        std::uint64_t NextPendingInitialSequence_{0};
        // 指向 Entries_ 中稳定的 key；同一 peer 可有多个 alias 和等待退休的旧 owner。
        /** @brief 按对端地址查找 CID 条目的索引。 */
        std::multimap<Udp::endpoint, const Cid*> PeerIndex_;
        /** @brief 是否已停止接纳新连接。 */
        std::atomic<bool> Draining_{false};
        /** @brief 是否已请求关闭注册表。 */
        std::atomic<bool> Closed_{false};
        /** @brief 注册表是否已确认所有条目与 owner 退休。 */
        std::atomic<bool> PhysicallyRetired_{false};
    };
} // namespace Prism::Boundary
