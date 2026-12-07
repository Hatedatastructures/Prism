/** @file BoundCatalog.hpp @brief 已发布 provider binding 与 传输 owner 的物理退休目录。 */
#pragma once

#include <Prism/Application/Composition/MuxProvider.hpp>
#include <Prism/Application/Composition/Provider/CatalogInputs.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Packet/Raw.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Transport/Catalog.hpp>
#include <Prism/Contracts/Transport/QuicConnection.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Http/V1/Binding.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Binding.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Binding.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Binding.hpp>
#include <Prism/Protocols/Proxy/Socks5/Binding.hpp>
#include <Prism/Protocols/Proxy/Trojan/Binding.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Binding.hpp>
#include <Prism/Protocols/Proxy/Tuic/Binding.hpp>
#include <Prism/Protocols/Proxy/Vless/Binding.hpp>
#include <Prism/Protocols/Proxy/Vmess/Binding.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Composition::Provider
{
    /** @brief 冷 Prepare 阶段唯一支持的协议 owner 值；传输 和 Mux 各有独立槽位。 */
    using PreparedInstance = std::variant<Prism::Socks5::Prepared, Prism::Shadowsocks2022::Prepared,
        Prism::Hysteria2::Prepared, Prism::Tuic::Prepared, Prism::Http11::PreparedBinding,
        Prism::Vless::PreparedBinding, Prism::Trojan::PreparedBinding, Prism::Vmess::PreparedBinding,
        Prism::Anytls::PreparedBinding, Prism::Trusttunnel::PreparedBinding>;

    /** @brief 发布阶段具体协议的 owning shared pointer；关闭和排空归实际 protocol owner。 */
    using ActiveBinding = std::variant<std::shared_ptr<Prism::Socks5::Binding>,
        std::shared_ptr<Prism::Shadowsocks2022::Binding>, std::shared_ptr<Prism::Hysteria2::Binding>,
        std::shared_ptr<Prism::Tuic::Binding>, std::shared_ptr<Prism::Http11::Binding>,
        std::shared_ptr<const Prism::Vless::Binding>, std::shared_ptr<const Prism::Trojan::Binding>,
        std::shared_ptr<const Prism::Vmess::Binding>, std::shared_ptr<const Prism::Anytls::Binding>,
        std::shared_ptr<const Prism::Trusttunnel::Binding>>;
} // namespace Prism::Composition::Provider

namespace Prism::Composition::Provider
{
    class FrozenCatalog;

    /** @brief 一个 owner 的物理退休状态快照。 */
    struct PhysicalRetirementEntry final
    {
        /** @brief 快照中的 owner 标识。 */
        std::string Owner;
        /** @brief 读取快照时观察到的退休状态。 */
        PhysicalRetirementState State{PhysicalRetirementState::Unknown};
    };

    /** @brief 一次 BoundCatalog owner 物理退休快照；与公开 Drain 历史 Failure 相互独立。 */
    struct PhysicalRetirementReceipt final
    {
        /** @brief 各 owner 的退休状态。 */
        std::vector<PhysicalRetirementEntry> Owners;

        /**
         * @brief 检查全部 owner 的物理退休状态。
         * @return 全部为 Retired 或列表为空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Complete() const noexcept
            -> bool;
    };

    /**
     * @brief 已发布 protocol binding 的冷路径视图，共享句柄不转移最终关闭权。
     * @details 后续关闭须由所属执行器驱动。
     */
    struct BoundInstance final
    {
        /** @brief 协议实例标识。 */
        std::string Id;
        /** @brief 实例所属协议类型。 */
        Prism::Contract::ProtocolType Protocol;
        /** @brief 共享持有的具体协议绑定。 */
        ActiveBinding Owner;

        /**
         * @brief 查询具体 owner 的物理退休状态。
         * @return 空 owner 或已退休时为 Retired，未退休时为 Active，无法查询时为 Unknown。
         */
        [[nodiscard]] auto PhysicalRetirement() const noexcept
            -> PhysicalRetirementState;

        /**
         * @brief 查询具体 provider 已记录的持久排空错误。
         * @return 有持久错误时返回该错误，没有错误或不支持查询时返回空值。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> std::optional<Prism::Fault::Failure>;

        /**
         * @brief 查询当前 owner 类型是否提供排空错误接口。
         * @return 提供接口时为 true，否则为 false；不要求 owner 指针非空。
         */
        [[nodiscard]] auto HasDrainFailureSource() const noexcept
            -> bool;

        /**
         * @brief 返回已有 owner 的 typed stream view。
         * @return 具体 Owner 实现 StreamFactory 时返回 shared view；协议 recipe 在候选 binding 阶段生成 factory；
         *         不支持该接口的 variant 返回空值。
         * @note 只在冷装配调用；返回 shared pointer 延长 owner 生命周期，不转移或复制 lease。
         */
        [[nodiscard]] auto Stream() const
            -> std::shared_ptr<Prism::Contract::StreamFactory>;

        /**
         * @brief 监听前从唯一 provider material 派生正式 wire factory。
         * @param Mux 按值接收的 cold RootBind view；WithMux 注册后由共享 binding state 关闭。
         * @return S5/SS2022 返回共享 material 的 typed stream view；其他协议或注册失败返回空。
         * @note 这是监听前的冷派生 view；每次调用都可登记一个 factory，共享同一 material，
         *       不消费 Prepared/lease 的唯一机会。它不查运行期字符串模式、不复制认证/lease，
         *       也不把空槽当作 fallback；分配异常不在此处转成 typed failure。
         */
        [[nodiscard]] auto MuxStream(std::shared_ptr<Prism::Mux::RootBind> Mux) const
            -> std::shared_ptr<Prism::Contract::StreamFactory>;

        /**
         * @brief 返回 QUIC owner 的 typed view；TCP binding 返回空值。
         * @return shared view 不复制 prepared；后续 Close/Drain 仍归具体 QUIC binding。
         * @note 冷路径查询，不执行网络操作或 half-close。
         */
        [[nodiscard]] auto Quic() const
            -> std::shared_ptr<Prism::Contract::QuicConnectionFactory>;

        /**
         * @brief 返回 SS2022 raw datagram ingress 的 shared view。
         * @return RawUdp 未配置或非 SS2022 时为空；不转移 gateway/socket 关闭权。
         * @note datagram 没有 stream half-close，实际关闭由 binding/gateway owner 完成。
         */
        [[nodiscard]] auto Raw() const
            -> std::shared_ptr<Prism::Contract::RawDatagramIngress>;
    };

    /**
     * @brief 已发布 binding 的唯一 catalog owner。
     * @details 调用者须串行访问与关闭。
     */
    class BoundCatalog final
    {
    public:
        /** @brief 创建空的绑定目录。 */
        BoundCatalog() = default;

        /**
         * @brief 禁止复制绑定目录。
         * @param 1 不可复制的目录。
         */
        BoundCatalog(const BoundCatalog&) = delete;

        /**
         * @brief 禁止复制赋值绑定目录。
         * @param 1 不可复制的目录。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const BoundCatalog&) -> BoundCatalog& = delete;

        /**
         * @brief 移交目录持有的绑定和状态。
         * @param Other 移交绑定的目录；此前借用的指针和视图不再受其保活。
         */
        BoundCatalog(BoundCatalog&& Other) noexcept;

        /**
         * @brief 先请求当前 owner 关闭，再接管另一目录的绑定；不等待排空。
         * @param Other 移交绑定的目录；当前目录已有的首因优先保留。
         * @return 当前目录。
         */
        auto operator=(BoundCatalog&& Other) noexcept -> BoundCatalog&;

        /** @brief 析构只提交 Close；不会隐式等待 executor 或真实 owner 退栈。 */
        ~BoundCatalog();

        /**
         * @brief 冷路径按配置实例 ID 查询。
         * @param Id 同步借用的协议实例标识。
         * @return 指向本 catalog 内 BoundInstance 的借用指针，未找到返回空；不会进入 packet/frame 热路径。
         * @note 指针只在本 catalog 未移动、销毁或修改 entries 期间有效，调用者负责串行冷访问。
         */
        [[nodiscard]] auto Find(std::string_view Id) const
            -> const BoundInstance*;

        /**
         * @brief 借用当前已发布 entries 的只读 span。
         * @return span 指向本 catalog 的存储；catalog 移动、销毁或 entries 变化后失效。
         * @note 仅供冷装配，不提供跨线程/多 caller 并发保证。
         */
        [[nodiscard]] auto Entries() const
            -> std::span<const BoundInstance>
        {
            return Entries_;
        }

        /**
         * @brief 冷路径读取已绑定的 QUIC listener factory，不进入 CID 热路径。
         * @return 恰有一个时返回绑定，没有时返回空值；多个可用绑定时返回 AmbiguousListener。
         */
        [[nodiscard]] auto QuicIngressBinding() const
            -> std::expected<std::optional<Prism::Contract::QuicIngressBindingSnapshot::Binding>,
                Prism::Contract::ProviderFailure>;

        /**
         * @brief 获取目录使用的代次活动状态。
         * @return 共享状态；空目录或移出后的目录可能返回空指针。
         */
        [[nodiscard]] auto UseState() const noexcept
            -> std::shared_ptr<Prism::Foundation::GenerationUseState>
        {
            return UseState_;
        }

        /**
         * @brief 按名称接管一个代次载体回调目录。
         * @param Name 非空的目录名称。
         * @param Owner 按值接收的共享目录句柄，不能为 null。
         * @return 接管成功时返回成功；名称或句柄无效、名称重复时返回错误。
         */
        [[nodiscard]] auto AdoptCarrierOwner(std::string Name,
            std::shared_ptr<Prism::Contract::TransportCatalog> Owner)
            -> std::expected<void, Prism::Contract::ProviderFailure>;

        /**
         * @brief 查找协议实例预先绑定的多路复用根。
         * @param ProtocolId 同步借用的协议实例标识。
         * @return 匹配项的副本；副本共享根绑定和配置代次句柄。
         */
        [[nodiscard]] auto MuxesForProtocol(const std::string_view ProtocolId) const
            -> std::vector<BoundMux>;

        /**
         * @brief 快照协议、多路复用及载体 owner 的物理退休状态。
         * @return 按值保存各 owner 当时的退休状态。
         */
        [[nodiscard]] auto PhysicalRetirement() const
            -> PhysicalRetirementReceipt;

        /**
         * @brief 查询已保存的排空首因。
         * @return 有已保存错误时返回该错误，否则返回空值；退休后的取消或 WouldBlock 也可能被保留。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> std::optional<Prism::Fault::Failure>
        {
            return FirstFailure_;
        }

        /**
         * @brief 请求所有具体 binding 关闭。
         * @note noexcept 且不等待；真正 cancellation、half-close 和最终 close 仍由各 protocol
         *       owner 在其 executor 完成。失败不会在此同步接口中伪造为 drain 成功。
         */
        auto Close() noexcept
            -> void;

        /**
         * @brief 请求关闭并排空全部具体 binding owner。
         * @return 等待本次排空结束；全部 owner 明确退休且无历史错误时成功，否则返回首因、可重试错误或 Blocked。
         *         某个 owner 返回失败时仍尝试其余 owner；仅明确 Retired 的 owner 会被释放，Unknown 保留。
         * @details 调用方须驱动相关 binding 执行器。
         * @note 调用后至等待结束须保持本目录存活。
         * @note 没有多 waiter 顺序保证；Unknown 不能用于归还代次资源。
         */
        auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        friend class FrozenCatalog;

        /**
         * @brief 接收已绑定的协议、多路复用和代次状态。
         * @param Values 要移入的协议绑定。
         * @param Muxes 要移入的多路复用根绑定。
         * @param UseState 共享的代次活动状态。
         */
        explicit BoundCatalog(std::vector<BoundInstance> Values, std::vector<BoundMux> Muxes,
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState);

        /**
         * @brief 对支持关闭且非空的 owner 请求关闭。
         * @tparam T owner 句柄类型。
         * @param Owner 要请求关闭的句柄。
         */
        template <typename T>
        static auto CloseOwner(const T& Owner) noexcept
            -> void;

        /** @brief 已发布的协议绑定。 */
        std::vector<BoundInstance> Entries_;
        /** @brief 已发布的多路复用根绑定。 */
        std::vector<BoundMux> Muxes_;
        /** @brief 按名称接管的载体回调目录。 */
        std::vector<std::pair<std::string, std::shared_ptr<Prism::Contract::TransportCatalog>>>
            CarrierOwners_;
        /** @brief 协议绑定使用的代次活动状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        /** @brief 已保存的排空首因。 */
        std::optional<Prism::Fault::Failure> FirstFailure_;
    };

    template <typename T>
    auto BoundCatalog::CloseOwner(const T& Owner) noexcept
        -> void
    {
        if constexpr (requires { Owner->Close(); })
        {
            if (Owner)
            {
                Owner->Close();
            }
        }
    }
} // namespace Prism::Composition::Provider
