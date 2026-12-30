/**
 * @file QuicConnection.hpp
 * @brief QUIC 首包接入、owner 身份与关闭的中立契约。
 * @details 本契约不依赖具体 QUIC 实现。
 */
#pragma once

#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Plane/RequestMetadata.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Contract
{
    /** @brief Registry 在调用 factory 前预留的 8 字节 server initial CID。 */
    using QuicServerConnectionId = std::array<std::byte, 8>;

    /** @brief Boundary 分流和关闭决策所需的稳定状态快照。 */
    struct QuicConnectionState final
    {
        /** @brief 握手是否已就绪。 */
        bool HandshakeReady{false};
        /** @brief 连接是否已关闭。 */
        bool Closed{false};
    };

    /**
     * @brief 通知 Boundary 已在原生连接上验证的新 peer。
     * @param Current 变更前由 owner 持有的远端 UDP peer。
     * @param Candidate 待提交的新远端 UDP peer。
     * @return 成功表示 listener executor 已接受更新请求。同步拒绝时保留当前 peer。
     * @note Boundary 核对原连接所有权后提交别名，异步提交失败时请求原 owner 关闭。
     */
    using QuicPeerChangeHandler = std::function<std::expected<void, Prism::Fault::Failure>(
        const boost::asio::ip::udp::endpoint& Current, const boost::asio::ip::udp::endpoint& Candidate)>;

    /** @brief 同步批量投递给 QUIC 连接外部入口的单包视图。 */
    struct QuicIngressPacketView final
    {
        /** @brief 本次调用期间借用的 UDP 载荷。 */
        std::span<const std::byte> Payload;
        /** @brief 对端 UDP 地址。 */
        boost::asio::ip::udp::endpoint Peer;
    };

    /**
     * @brief 单条协议 QUIC 连接的真实 owner 端口。
     * @details 控制与协议处理使用各自的 executor。
     * @note listener executor 负责 Start 和 RequestClose 的控制交接，连接串行 executor 处理协议。
     *       跨域状态通过原子关闭门和并发唤醒传递；最终 UDP socket 由 Boundary 关闭。
     */
    class QuicConnectionOwner
    {
    public:
        /** @brief 销毁 QUIC 连接 owner。 */
        virtual ~QuicConnectionOwner() = default;

        /**
         * @brief 在 owner executor 上启动已构造连接。
         * @note 输入在 factory 创建时已接管；该方法不取得 packet 或额外资源所有权。
         */
        virtual auto Start()
            -> void = 0;

        /**
         * @brief 把 UDP payload 与 peer 复制到有界 ingress queue。
         * @param Payload 仅在本次调用期间有效的包视图；入队实现必须完整复制。
         * @param Peer 按值稳定保存的远端 UDP peer。
         * @return 完整包已异步接纳返回 true；关闭、空包或队列预算不足返回 false。
         * @note true 不表示 ngtcp2 已解析或握手已推进。
         */
        [[nodiscard]] virtual auto ReceivePacket(std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer)
            -> bool = 0;

        /**
         * @brief 批量将同连接 UDP 包复制到有界 ingress queue。
         * @param Packets 同步借用的包视图切片。
         * @return 成功接纳的前缀包数。
         */
        [[nodiscard]] virtual auto ReceivePacketBatch(std::span<const QuicIngressPacketView> Packets)
            -> std::size_t;

        /**
         * @brief 原子读取握手与关闭状态。
         * @return 按值返回的中立状态快照。
         */
        [[nodiscard]] virtual auto State() const noexcept
            -> QuicConnectionState = 0;

        /**
         * @brief 在 Start 前安装唯一 peer-change handler。
         * @param Handler 接收新旧 peer 的回调；成功表示更新请求已受理。
         * @return 成功表示处理器已安装；不支持或安装失败时返回错误。
         * @details 回调在连接执行器同步调用。
         * @note Boundary 在 listener executor 提交更新，异步失败时请求关闭原 owner。
         */
        [[nodiscard]] virtual auto SetPeerChangeHandler(QuicPeerChangeHandler Handler)
            -> std::expected<void, Prism::Fault::Failure>
        {
            (void)Handler;
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }

        /**
         * @brief 请求 owner 在固定 executor 上取消并关闭协议连接。
         * @return 成功表示命令已接受或先前已接受；失败表示尚未接受，可用同一 owner 重试。
         * @note 该调用不等待退栈；随后仍须 await Drain 确认真实完成。
         */
        [[nodiscard]] virtual auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> = 0;

        /**
         * @brief 请求关闭并等待 Native 与协议 child 真实退栈。
         * @return 等待结束后，成功表示 owner 已完成 drain；失败保留首个 Fault::Failure。
         * @note awaitable 须保活 owner 并在其 executor 完成；超时或取消不能冒充完成。
         */
        [[nodiscard]] virtual auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };

    class QuicIngressBindingSnapshot;

    /** @brief 一条 QUIC connection 唯一拥有的代次使用预约；不可复制，真实 Drain 后释放。 */
    class QuicConnectionGenerationLease final
    {
    public:
        /** @brief 构造不持有代次预约的空租约。 */
        QuicConnectionGenerationLease() noexcept = default;

        /**
         * @brief 禁止复制连接代次预约。
         * @param 1 被禁止复制的租约。
         */
        QuicConnectionGenerationLease(const QuicConnectionGenerationLease&) = delete;

        /**
         * @brief 禁止复制赋值连接代次预约。
         * @param 1 被禁止复制的租约。
         * @return 此操作已禁用。
         */
        auto operator=(const QuicConnectionGenerationLease&) -> QuicConnectionGenerationLease& = delete;

        /**
         * @brief 移交连接代次预约。
         * @param 1 被移交的租约。
         */
        QuicConnectionGenerationLease(QuicConnectionGenerationLease&&) noexcept = default;

        /**
         * @brief 移交连接代次预约并释放原有预约。
         * @param 1 被移交的租约。
         * @return 本租约的引用。
         */
        auto operator=(QuicConnectionGenerationLease&&) noexcept -> QuicConnectionGenerationLease& = default;

        /**
         * @brief 读取租约保存的配置代次。
         * @return 保存的代次标识；空租约默认返回空标识。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId
        {
            return Generation_;
        }

        /**
         * @brief 借用租约保存的监听绑定标识。
         * @return 绑定标识视图；租约被移动或销毁后不得继续使用。
         */
        [[nodiscard]] auto BindingId() const noexcept
            -> std::string_view
        {
            return BindingId_;
        }

        /**
         * @brief 检查租约是否同时持有代次、绑定标识和使用预约。
         * @return 三者均有效时为 true，否则为 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return static_cast<bool>(Generation_) && !BindingId_.empty() && static_cast<bool>(Use_);
        }

    private:
        friend class QuicIngressBindingSnapshot;

        /**
         * @brief 接管新连接的代次身份与唯一使用预约。
         * @param Generation 预约所属代次标识。
         * @param BindingId 按值接收的监听绑定标识。
         * @param Use 按值接收的活动使用预约。
         */
        QuicConnectionGenerationLease(const Prism::GenerationId Generation, std::string BindingId,
            Prism::Foundation::GenerationUseLease Use) noexcept
            : Generation_(Generation), BindingId_(std::move(BindingId)), Use_(std::move(Use))
        {
        }

        /** @brief 预约所属的配置代次标识。 */
        Prism::GenerationId Generation_{};
        /** @brief 预约所属的监听绑定标识。 */
        std::string BindingId_;
        /** @brief 持有的代次活动使用预约。 */
        Prism::Foundation::GenerationUseLease Use_;
    };

    /**
     * @brief 向入口反馈已完成的协议凭据认证。
     * @param Result 已验证 QUIC 对端的协议认证结果。
     * @return 该来源处于失败封禁时返回 true，否则返回 false。
     */
    using QuicAuthenticationObserver = std::function<bool(Prism::Fault::Code Result)>;

    /** @brief 接管首包 CID、peer、完成观察者、请求元数据与唯一代次预约。 */
    struct QuicAcceptRequest final
    {
        /** @brief 值拥有的首包目标 CID。 */
        std::vector<std::byte> ConnectionId;
        /** @brief 值拥有的远端 UDP peer。 */
        boost::asio::ip::udp::endpoint Peer;
        /** @brief owner 完成后通知 Boundary 清除全部关联 alias。 */
        std::function<void()> OnClosed;
        /** @brief 按值移交的首包请求元数据快照；未设置字段保持默认值。 */
        Prism::Contract::RequestMetadata Metadata{};
        /** @brief 当前编译绑定的唯一代次预约；创建后移入 Native owner，CID alias 不复制。 */
        QuicConnectionGenerationLease GenerationUse;
        /** @brief Boundary 预发布的 Native server initial CID；直接测试 factory 可保持空值。 */
        std::optional<QuicServerConnectionId> ServerConnectionId{};
        /** @brief 协议准入在 QUIC 握手完成后使用的认证观察入口。 */
        QuicAuthenticationObserver OnAuthentication;
    };

    /**
     * @brief move-only QUIC owner 租约。
     * @details owner 身份在租约存续期间稳定。
     * @note Boundary 持有租约；协议 catalog 也可持有同一 owner 并调用 Drain。
     */
    class QuicConnectionLease final
    {
    public:
        /**
         * @brief 接收连接 owner 的共享所有权。
         * @param Owner 被接管的连接 owner；允许为空。
         */
        explicit QuicConnectionLease(std::shared_ptr<QuicConnectionOwner> Owner);

        /**
         * @brief 移交连接 owner。
         * @param Other 被移交的租约；移动后不再持有该 owner。
         */
        QuicConnectionLease(QuicConnectionLease&& Other) noexcept;

        /**
         * @brief 尽力请求旧 owner 关闭后移入新 owner。
         * @param Other 被移交的租约；自赋值时不操作。
         * @return 本租约的引用；旧 owner 拒收关闭不会阻止赋值。
         */
        auto operator=(QuicConnectionLease&& Other) noexcept -> QuicConnectionLease&;

        /**
         * @brief 禁止复制连接 owner 租约。
         * @param 1 被禁止复制的租约。
         */
        QuicConnectionLease(const QuicConnectionLease&) = delete;

        /**
         * @brief 禁止复制赋值连接 owner 租约。
         * @param 1 被禁止复制的租约。
         * @return 此操作已禁用。
         */
        auto operator=(const QuicConnectionLease&) -> QuicConnectionLease& = delete;

        /** @brief 尽力请求关闭；析构不等待或检查关闭回执。 */
        ~QuicConnectionLease();

        /**
         * @brief 返回仅用于 alias 判等的稳定 owner 身份，不转移所有权。
         * @return 借用的 owner 指针；空租约返回空指针，指针本身不保活 owner。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> const QuicConnectionOwner*
        {
            return Owner_.get();
        }

        /**
         * @brief 复制中立 owner 句柄，供已接管的外部 lease pin 保活。
         * @return owner 的共享指针；空租约返回空指针。
         */
        [[nodiscard]] auto SharedOwner() const noexcept
            -> std::shared_ptr<QuicConnectionOwner>
        {
            return Owner_;
        }

        /** @brief 启动协议 owner；空租约无操作。 */
        auto Start()
            -> void;

        /**
         * @brief 将本次借用包复制到协议 owner 的有界 ingress queue；空租约拒绝。
         * @param Payload 调用期间借用的包内容。
         * @param Peer 要按值保存的远端地址。
         * @return 完整包被异步接纳时为 true；空租约或 owner 拒收时为 false。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte> Payload,
            const boost::asio::ip::udp::endpoint& Peer) const
            -> bool;

        /**
         * @brief 批量向协议 owner 投递同连接 UDP 包；空租约返回零。
         * @param Packets 调用期间借用的包视图切片。
         * @return 成功接纳的前缀包数。
         */
        [[nodiscard]] auto ReceivePacketBatch(std::span<const QuicIngressPacketView> Packets) const
            -> std::size_t;

        /**
         * @brief 读取中立状态；空租约视为已关闭。
         * @return owner 的状态快照；空租约返回握手未就绪且已关闭。
         */
        [[nodiscard]] auto State() const noexcept
            -> QuicConnectionState;

        /**
         * @brief 向同一 owner 转发一次性 peer-change handler 安装；空租约拒绝。
         * @param Handler 按值接收的对端地址变更处理器。
         * @return 安装成功返回空结果；空租约、不支持或安装失败时返回错误。
         */
        [[nodiscard]] auto SetPeerChangeHandler(QuicPeerChangeHandler Handler) const
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (!Owner_)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            return Owner_->SetPeerChangeHandler(std::move(Handler));
        }

        /**
         * @brief 请求同一 owner 接受关闭；空租约成功。
         * @return 空租约或请求已接受时成功；未接受时保留 Failure，租约存续期间可重试。
         * @note 显式调用者须检查关闭回执。
         */
        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 请求关闭并等待 owner 真实 drain。
         * @return 等待结束后返回 owner 的 drain 结果；空租约成功完成。
         * @note 创建 awaitable 时即保活 owner，原租约可在首次调度前释放。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 创建 awaitable 时即接管 owner，允许原租约在首次调度前释放。
         * @param Owner 等待期间持有的连接 owner，可为空。
         * @return 等待结束后返回 owner 的 drain 结果；空 owner 成功完成。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<QuicConnectionOwner> Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 共享持有的连接 owner；空指针表示空租约。 */
        std::shared_ptr<QuicConnectionOwner> Owner_;
    };

    /** @brief QUIC 首包路由所需的 ALPN 与 SNI 匹配条件。 */
    struct QuicRouteHints final
    {
        /** @brief 允许匹配的 ALPN 名称；空字符串表示不按 ALPN 限制。 */
        std::string Alpn;
        /** @brief 允许匹配的 SNI 主机名或单标签通配符；空表示不按 SNI 限制。 */
        std::string ServerName;
        /** @brief 未命中显式路由时是否允许作为默认回落绑定。 */
        bool Fallback{false};
    };

    /** @brief 每个已编译 listener 的冷路径工厂；热路径不按名称查找。 */
    class QuicConnectionFactory
    {
    public:
        /** @brief 销毁连接工厂接口。 */
        virtual ~QuicConnectionFactory() = default;

        /**
         * @brief 接管首包请求并返回完整 owner lease 或配置/资源失败。
         * @param Request 按值移交的首包连接信息和代次预约。
         * @return 成功返回 owner 租约；配置或资源失败时返回工厂错误。
         */
        [[nodiscard]] virtual auto Create(QuicAcceptRequest Request)
            -> std::expected<QuicConnectionLease, ProviderFailure> = 0;

        /**
         * @brief 读取该工厂在单端口多 QUIC 分发时的 ALPN/SNI 路由提示。
         * @return 路由提示副本；默认为空提示。
         */
        [[nodiscard]] virtual auto RouteHints() const
            -> QuicRouteHints
        {
            return {};
        }

        /**
         * @brief 只在 Close 后、Native/control/协议 child 全部真实退栈时返回 true。
         * @return 满足退休条件时为 true，否则为 false。
         */
        [[nodiscard]] virtual auto IsRetired() const noexcept
            -> bool = 0;
    };

    /** @brief 单一代次预编译 QUIC listener bindings 与新 CID admission 的 typed factory snapshot。 */
    class QuicIngressBindingSnapshot final
    {
    public:
        /** @brief 保存监听标识、路由提示及其 QUIC 连接工厂。 */
        struct Binding final
        {
            /** @brief 监听绑定的标识。 */
            std::string Id;
            /** @brief 此绑定使用的共享连接工厂。 */
            std::shared_ptr<QuicConnectionFactory> Factory;
            /** @brief 单端口多 QUIC 分发使用的 ALPN/SNI 路由提示。 */
            QuicRouteHints Route{};
        };

        /** @brief 保存配置代次、使用状态、请求元数据及监听绑定集合。 */
        struct Options final
        {
            /** @brief 共享持有的配置代次材料。 */
            Prism::Foundation::GenerationPin Generation;
            /** @brief 分配代次活动预约的共享状态。 */
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
            /** @brief 接入新连接时使用的请求元数据。 */
            Prism::Contract::RequestMetadata Metadata{};
            /** @brief 本代次注册的全部 QUIC 监听绑定；单端口可共存多个协议。 */
            std::vector<Binding> Listeners{};
        };

        /**
         * @brief 接管代次、使用状态、元数据和监听绑定集合。
         * @param Value 按值移交的快照选项。
         */
        explicit QuicIngressBindingSnapshot(Options Value)
            : Generation_(std::move(Value.Generation)), UseState_(std::move(Value.UseState)),
              Metadata_(std::move(Value.Metadata)), Listeners_(std::move(Value.Listeners))
        {
        }

        /**
         * @brief 校验代次、使用状态、元数据和监听绑定集合。
         * @return 代次与元数据一致且所有已注册绑定均有非空标识与工厂时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool;

        /**
         * @brief 借用配置代次材料的共享所有者。
         * @return 共享指针的只读引用，有效期不超过本快照；可为空。
         */
        [[nodiscard]] auto GenerationOwner() const noexcept
            -> const Prism::Foundation::GenerationPin&
        {
            return Generation_;
        }

        /**
         * @brief 查询绑定所属的配置代次标识。
         * @return 持有代次时返回其标识，否则返回空标识。
         */
        [[nodiscard]] auto Generation() const noexcept
            -> Prism::GenerationId
        {
            if (!Generation_)
            {
                return {};
            }
            return Generation_->Id();
        }

        /**
         * @brief 借用代次活动预约状态的共享所有者。
         * @return 共享指针的只读引用，有效期不超过本快照；可为空。
         */
        [[nodiscard]] auto UseState() const noexcept
            -> const std::shared_ptr<Prism::Foundation::GenerationUseState>&
        {
            return UseState_;
        }

        /**
         * @brief 复制快照中的请求元数据。
         * @return 元数据副本。
         */
        [[nodiscard]] auto Metadata() const
            -> Prism::Contract::RequestMetadata
        {
            return Metadata_;
        }

        /**
         * @brief 检查快照是否至少包含一个有效监听绑定。
         * @return 至少存在一个非空工厂绑定时为 true，否则为 false。
         */
        [[nodiscard]] auto HasListener() const noexcept
            -> bool
        {
            return !Listeners_.empty() && static_cast<bool>(Listeners_.front().Factory);
        }

        /**
         * @brief 读取已注册 QUIC 监听绑定的数量。
         * @return 绑定条目数。
         */
        [[nodiscard]] auto ListenerCount() const noexcept
            -> std::size_t
        {
            return Listeners_.size();
        }

        /**
         * @brief 借用指定下标的监听绑定。
         * @param Index 从零开始的下标。
         * @return 越界返回空指针，否则返回借用指针，有效期不超过本快照。
         */
        [[nodiscard]] auto BindingAt(const std::size_t Index) const noexcept -> const Binding*
        {
            if (Index >= Listeners_.size())
                return nullptr;
            return &Listeners_[Index];
        }

        /**
         * @brief 按 ClientHello 的 SNI 与 ALPN 列表在多 QUIC 绑定中选择唯一胜出绑定。
         * @param ServerName 调用期间借用的客户端 SNI。
         * @param Alpns 调用期间借用的客户端 ALPN 视图列表。
         * @return 单绑定直接返回唯一条目；多绑定唯一命中时返回借用指针，歧义或未命中返回空指针。
         */
        [[nodiscard]] auto SelectBinding(std::string_view ServerName,
            std::span<const std::string_view> Alpns) const noexcept
            -> const Binding*;

        /**
         * @brief 获取首个监听绑定持有的连接工厂。
         * @return 存在监听绑定时返回其共享工厂，否则返回空指针。
         */
        [[nodiscard]] auto Factory() const noexcept -> std::shared_ptr<QuicConnectionFactory>
        {
            if (Listeners_.empty())
                return {};
            return Listeners_.front().Factory;
        }

        /**
         * @brief 新 CID 唯一预约一次；默认针对首个监听绑定。
         * @return 成功返回代次租约；快照无效或无监听返回 NotSupported，预约失败返回其错误。
         */
        [[nodiscard]] auto AcquireUse() const
            -> std::expected<QuicConnectionGenerationLease, Prism::Fault::Failure>;

        /**
         * @brief 为选中的 QUIC 绑定标识预约一次代次使用租约。
         * @param BindingId 已选中的监听绑定标识。
         * @return 成功返回代次租约；快照无效或标识为空返回 NotSupported，预约失败返回其错误。
         */
        [[nodiscard]] auto AcquireUse(std::string_view BindingId) const
            -> std::expected<QuicConnectionGenerationLease, Prism::Fault::Failure>;

    private:
        /** @brief 快照持有的配置代次材料。 */
        const Prism::Foundation::GenerationPin Generation_;
        /** @brief 快照持有的代次活动预约状态。 */
        const std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        /** @brief 快照保存的请求元数据。 */
        const Prism::Contract::RequestMetadata Metadata_;
        /** @brief 快照保存的全部 QUIC 监听绑定。 */
        const std::vector<Binding> Listeners_;
    };
} // namespace Prism::Contract
