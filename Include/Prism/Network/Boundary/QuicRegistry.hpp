/**
 * @file QuicRegistry.hpp
 * @brief Boundary 按 CID 与 peer 管理 QUIC 连接租约。
 * @details 注册表不关闭 UDP socket。
 */
#pragma once

#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Network/Boundary/QuicBudget.hpp>
#include <Prism/Network/Boundary/QuicTypes.hpp>
#include <Prism/Network/Packet/Classifier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/udp.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

namespace Prism::Boundary
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief UDP 端点与 socket 类型族。 */
    using Udp = Net::ip::udp;

    /** @brief 单 owner peer 迁移的同步结果。 */
    enum class QuicPeerMigrationDisposition : std::uint8_t
    {
        /** @brief 迁移已提交，或有效租约的新旧 peer 相同。 */
        Migrated,
        /** @brief 注册表或租约状态不满足迁移条件。 */
        NotHandled,
        /** @brief 新旧 peer 与其他活动连接冲突。 */
        Conflict,
        /** @brief 迁移所需内存分配失败。 */
        Failed,
    };

    /**
     * @brief 在 listener executor 串行维护 QUIC CID 和 peer 表。
     * @details 排空及关闭须在包处理、关闭接力和回调静止后执行。
     */
    class QuicRegistry final : public std::enable_shared_from_this<QuicRegistry>
    {
    public:
        /** @brief 二进制连接标识。 */
        using Cid = Prism::Boundary::QuicCid;
        /** @brief 可注入的 server initial CID 来源；为空时使用密码学随机源。 */
        using ServerConnectionIdSource =
            std::function<std::optional<Prism::Contract::QuicServerConnectionId>()>;

        /** @brief listener 级关闭预算与进程事件观察；factory/代次身份随每包 snapshot 选择。 */
        struct Options final
        {
            /** @brief 接收注册表诊断事件的回调。 */
            QuicConnectionRegistryEventHandler OnEvent;
            /** @brief 必填；与 Boundary QUIC lifecycle 共享同一个活动 owner 预算。 */
            std::shared_ptr<QuicBudget> AdmissionBudget;
            /** @brief listener executor 独占的短头 CID 分类器；为空时保持无 classifier 的单元测试语义。 */
            std::shared_ptr<DatagramClassifier> Classifier;
            /** @brief 测试与故障注入入口；返回空值表示随机源失败。 */
            ServerConnectionIdSource ServerConnectionIdGenerator;
            /** @brief NAT 迁移索引发布前的冷路径故障注入；参数为本次插入序号，不得重入或修改本注册表。 */
            std::function<void(std::size_t)> BeforePeerMigrationIndexInsert;
            /** @brief listener 的串行 executor；空值时不自动接力关闭或接纳新 peer 的迁移候选包。 */
            Net::any_io_executor Executor;
            /** @brief 可选的按源 IP 并发、速率与认证失败准入守卫。 */
            std::shared_ptr<Prism::Foundation::IngressGuard> Ingress;
        };

        /** @brief 将一个 CID alias 绑定到现有协议租约和 peer。 */
        struct Registration final
        {
            /** @brief 要登记的连接标识别名。 */
            Cid ConnectionId;
            /** @brief 该别名指向的共享连接租约。 */
            std::shared_ptr<Prism::Contract::QuicConnectionLease> Lease;
            /** @brief 该别名对应的远端地址。 */
            Udp::endpoint Peer;
        };

        /**
         * @brief 构造注册表并接收冷路径依赖。
         * @param Value 按值接收的容量预算、分类器、执行器及观察配置；预算须非空。
         * @note 容量预算为空时抛出 std::invalid_argument。
         */
        explicit QuicRegistry(Options Value);

        /** @brief 析构时请求关闭仍登记的协议连接。 */
        ~QuicRegistry();

        /**
         * @brief 登记现有租约的 CID alias。
         * @param Input CID、协议租约与 peer；成功时注册表保留共享租约。
         * @return 登记成功返回 true；关闭、冲突或租约无效时返回 false。
         * @note 拒绝时不会将租约转交给表；由输入对象的共享所有权决定其后续寿命。
         */
        [[nodiscard]] auto Register(Registration Input)
            -> bool;

        /**
         * @brief 按 CID、peer 和 QUIC Initial 状态接入一个 Boundary 数据包。
         * @param Packet 完整包视图；方法同步完成分类与协议 ReceivePacket 调用。
         * @param Ingress 当前 packet 单次读取的不可变代次选择；可为空，已知 CID 不读取其中新工厂。
         * @return 返回 Accepted、Rejected、CapacityExceeded 或 NotHandled，表示接纳、拒绝、满额或未处理。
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
        [[nodiscard]] auto TryHandleKnown(const BoundaryPacketView& Packet)
            -> QuicAdmissionDisposition;

        /**
         * @brief 批量将连续同连接已知 QUIC 数据包路由到既有活动连接。
         * @param Packets 同步借用的包视图切片。
         * @return 已接纳的连续前缀包数；首包未命中或非短头已知连接时返回零。
         */
        [[nodiscard]] auto TryHandleKnownBatch(std::span<const BoundaryPacketView> Packets)
            -> std::size_t;

        /**
         * @brief 迁移一个租约的全部 CID 到新 peer。
         * @param Lease 要迁移的连接租约。
         * @param OldPeer 当前 peer 地址。
         * @param NewPeer 迁移后的 peer 地址。
         * @return 迁移、未处理、冲突或分配失败的结果。
         * @details 须在所属 listener executor 串行调用。
         * @note 分配失败会撤销新索引；其他回调异常撤销后向调用者传播。
         */
        [[nodiscard]] auto MigratePeer(const Prism::Contract::QuicConnectionLease& Lease,
            const Udp::endpoint& OldPeer, const Udp::endpoint& NewPeer)
            -> QuicPeerMigrationDisposition;

        /**
         * @brief 移除一个 CID alias；最后 alias 移除时请求协议连接关闭。
         * @param ConnectionId 待移除的二进制连接标识。
         * @return 成功移除时返回 true；未找到或所需关闭请求被拒绝时返回 false。
         * @note 本方法不关闭 Boundary 拥有的 UDP socket。
         */
        [[nodiscard]] auto Remove(std::span<const std::byte> ConnectionId)
            -> bool;

        /**
         * @brief 按 CID 确认连接已关闭并退休其所有登记项。
         * @param ConnectionId 连接曾登记的 CID。
         * @return 找到且租约已关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto OnOwnerClosed(std::span<const std::byte> ConnectionId)
            -> bool;

        /**
         * @brief 按租约身份确认连接已关闭并退休其所有登记项。
         * @param Lease 已登记的连接租约。
         * @return 找到同一租约且其已关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto OnOwnerClosed(const Prism::Contract::QuicConnectionLease& Lease)
            -> bool;

        /** @brief 跨线程封止新 admission；不访问 CID 表或请求连接关闭。 */
        auto StopAdmission() noexcept
            -> void;

        /**
         * @brief 在监听执行域释放过期的多包暂存和对应的源地址准入租约。
         * @param Now 监听执行域使用的单调时钟时刻。
         * @note 与包处理串行调用，已登记的连接和未过期的组装数据保持有效。
         */
        auto ReclaimIdle(std::chrono::steady_clock::time_point Now) noexcept
            -> void;

        /**
         * @brief 请求全部登记 owner 关闭；拒收项保留原 lease 供同 owner 重试。
         * @return 全部关闭请求已受理时成功；拒收时返回失败，不表示 owner 已退栈。
         */
        [[nodiscard]] auto Drain()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 请求关闭全部协议租约；拒收项保留原 lease 供同 owner 重试。
         * @return 全部关闭请求已受理时成功；拒收时返回失败，不表示 owner 已退栈。
         */
        [[nodiscard]] auto Close()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 在 listener executor 重试迁移提交失败的指定 owner 的关闭请求。
         * @param ConnectionId 该连接所有者曾登记的 CID。
         * @return 关闭请求被接受时成功；无对应迁移失败时返回 InvalidArgument，拒收时返回首次关闭错误。
         * @details 受理后仍须等待真实关闭回执。
         */
        [[nodiscard]] auto RetryPeerMigrationClose(std::span<const std::byte> ConnectionId)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 读取当前 CID alias 数量。
         * @return 当前登记的 CID 别名数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t;

        /**
         * @brief 读取 Gateway 与 Registry 共享预算中的真实活动连接数。
         * @return 共享预算当前记录的活动连接数。
         */
        [[nodiscard]] auto ActiveConnectionCount() const noexcept
            -> std::size_t;

        /**
         * @brief 按协议绑定标识读取当前活跃的 QUIC 连接数。
         * @param BindingId 同步借用的协议绑定标识。
         * @return 对应绑定当前保留的活跃连接数；无活跃连接时返回零。
         */
        [[nodiscard]] auto ActiveConnectionCountByBinding(std::string_view BindingId) const noexcept
            -> std::size_t;

        /**
         * @brief 注册表关闭且 CID 条目和保留的 owner 均清空后标记物理退休。
         * @return 注册表已物理退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /** @brief 保存 CID、peer、owner 与关闭接力状态。 */
        struct State;
        /** @brief 独占的注册表状态。 */
        std::unique_ptr<State> State_;
    };
} // namespace Prism::Boundary
