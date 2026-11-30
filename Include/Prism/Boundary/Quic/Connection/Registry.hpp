/**
 * @file Registry.hpp
 * @brief Boundary 按 CID 与 peer 管理 QUIC 连接租约。
 * @details 注册表只请求协议连接关闭；UDP socket 的最终关闭者仍是 DatagramListener。
 */
#pragma once

#include <Prism/Boundary/Datagram/Classifier.hpp>
#include <Prism/Boundary/Quic/Connection/Types.hpp>
#include <Prism/Boundary/Quic/QuicAdmissionBudget.hpp>
#include <Prism/Contract/Ingress/QuicConnection.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/ip/udp.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>

namespace Prism::Boundary
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    /** @brief 单 owner peer 迁移的同步结果。 */
    enum class QuicPeerMigrationDisposition : std::uint8_t
    {
        Migrated,
        NotHandled,
        Conflict,
        Failed,
    };

    /**
     * @brief Boundary 持有 QUIC CID/peer 表并转交正式连接租约。
     * @details CID 表操作在 listener executor 串行执行。StopAdmission 可跨线程调用，
     *          只原子封止新接入；Drain/Close 需在包处理和 owner 回调静止后执行。
     */
    class QuicConnectionRegistry final : public std::enable_shared_from_this<QuicConnectionRegistry>
    {
    public:
        /** @brief 二进制连接标识。 */
        using Cid = Prism::Boundary::QuicConnectionId;
        /** @brief 可注入的 server initial CID 来源；为空时使用密码学随机源。 */
        using ServerConnectionIdSource =
            std::function<std::optional<Prism::Contract::QuicServerConnectionId>()>;

        /** @brief listener 级关闭预算与进程事件观察；factory/代次身份随每包 snapshot 选择。 */
        struct Options final
        {
            QuicConnectionRegistryEventHandler OnEvent;
            /** @brief 必填；与 Boundary QUIC lifecycle 共享同一个活动 owner 预算。 */
            std::shared_ptr<QuicAdmissionBudget> AdmissionBudget;
            /** @brief listener executor 独占的短头 CID 分类器；为空时保持无 classifier 的单元测试语义。 */
            std::shared_ptr<DatagramClassifier> Classifier;
            /** @brief 测试与故障注入入口；返回空值表示随机源失败。 */
            ServerConnectionIdSource ServerConnectionIdGenerator;
            /** @brief NAT 迁移索引发布前的冷路径故障注入；参数为本次插入序号，不得重入或修改本注册表。 */
            std::function<void(std::size_t)> BeforePeerMigrationIndexInsert;
        };

        /** @brief 将一个 CID alias 绑定到现有协议租约和 peer。 */
        struct Registration final
        {
            Cid ConnectionId;
            std::shared_ptr<Prism::Contract::QuicConnectionLease> Lease;
            Udp::endpoint Peer;
        };

        /**
         * @brief 构造注册表并接收冷路径依赖。
         * @param Value 已绑定的工厂、事件回调和请求元数据。
         */
        explicit QuicConnectionRegistry(Options Value);

        /** @brief 析构时请求关闭仍登记的协议连接。 */
        ~QuicConnectionRegistry();

        /**
         * @brief 登记现有租约的 CID alias。
         * @param Input CID、协议租约与 peer；成功时注册表保留共享租约。
         * @return 登记成功返回 true；关闭、冲突或租约无效时返回 false。
         * @note 拒绝时不会将租约转交给表；由输入对象的共享所有权决定其后续寿命。
         */
        [[nodiscard]] auto Register(Registration Input) -> bool;

        /**
         * @brief 按 CID、peer 和 QUIC Initial 状态接入一个 Boundary 数据包。
         * @param Packet 完整包视图；方法同步完成分类与协议 ReceivePacket 调用。
         * @param Ingress 当前 packet 单次读取的不可变代次选择；已知 CID 不读取其中新工厂。
         * @return 接受返回 Accepted；满额返回 CapacityExceeded；其他未接入返回 NotHandled。
         * @note 仅未知 CID 分支从 Ingress 单次预约并调用其 factory。
         */
        [[nodiscard]] auto Handle(const BoundaryPacketView& Packet,
            const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress)
            -> QuicAdmissionDisposition;

        /**
         * @brief 将数据包路由到 exact CID 或 peer 唯一的既有活动连接。
         * @param Packet 完整包视图；方法同步完成 owner 查找与 ReceivePacket 调用。
         * @return 已投递或 owner 拒收时返回对应结果；未命中既有 owner 时返回 NotHandled。
         * @note 本方法不读取 packet selection，不执行 unknown admission，也不会调用 factory。
         */
        [[nodiscard]] auto TryHandleKnown(const BoundaryPacketView& Packet) -> QuicAdmissionDisposition;

        /**
         * @brief 原子迁移一个 lease 的全部 CID alias 到新 peer。
         * @details 调用者必须在该 Registry 所属 listener executor 串行调用。Native callback
         *          来自其他 executor 时，必须先 post 到该 executor；本方法不获取热路径锁。
         *          先验证旧 peer 唯一 owner 和新 peer 无冲突，再发布全部新 PeerIndex；
         *          索引发布成功后才更新 alias 并删除旧索引。
         */
        [[nodiscard]] auto MigratePeer(const Prism::Contract::QuicConnectionLease& Lease,
            const Udp::endpoint& OldPeer, const Udp::endpoint& NewPeer) -> QuicPeerMigrationDisposition;

        /**
         * @brief 移除一个 CID alias；最后 alias 移除时请求协议连接关闭。
         * @param ConnectionId 待移除的二进制连接标识。
         * @return 找到并移除登记项返回 true；未找到时返回 false。
         * @note 本方法不关闭 Boundary 拥有的 UDP socket。
         */
        [[nodiscard]] auto Remove(std::span<const std::byte> ConnectionId) -> bool;

        /** @brief 接受真实 OnClosed 回执并释放唯一 owner 与所有 CID alias。 */
        [[nodiscard]] auto OnOwnerClosed(std::span<const std::byte> ConnectionId) -> bool;

        /** @brief 以稳定 lease identity 接受真实 OnClosed 回执，CID 重用时仍指向原 owner。 */
        [[nodiscard]] auto OnOwnerClosed(const Prism::Contract::QuicConnectionLease& Lease) -> bool;

        /** @brief 跨线程封止新 admission；不访问 CID 表或请求连接关闭。 */
        auto StopAdmission() noexcept -> void;

        /** @brief 请求全部登记 owner 关闭；拒收项保留原 lease 供同 owner 重试。 */
        [[nodiscard]] auto Drain() -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 请求关闭全部协议租约；拒收项保留原 lease 供同 owner 重试。 */
        [[nodiscard]] auto Close() -> std::expected<void, Prism::Fault::Failure>;

        /** @brief 返回仍有关闭请求被 owner 拒收的 lease。 */
        [[nodiscard]] auto HasPendingClose() const noexcept -> bool;

        /** @brief 只允许对已开始且仍有拒收项的 close stage 做同 owner 重试。 */
        [[nodiscard]] auto CanRetryClose() const noexcept -> bool;

        /** @brief 返回当前 CID alias 数量。 */
        [[nodiscard]] auto Size() const noexcept -> std::size_t;

        /** @brief 返回 Gateway 与 Registry 共享预算中的真实活动连接数。 */
        [[nodiscard]] auto ActiveConnectionCount() const noexcept -> std::size_t;

        /** @brief listener 已关闭且所有 CID/unique owner 收到真实完成回执时才物理退休。 */
        [[nodiscard]] auto IsRetired() const noexcept -> bool;

    private:
        struct State;
        std::unique_ptr<State> State_;
    };
} // namespace Prism::Boundary
