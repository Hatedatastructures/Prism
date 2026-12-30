/**
 * @file MuxProvider.hpp
 * @brief 按 binding ID 准备并绑定真实 mux root provider。
 */
#pragma once

#include <Prism/Application/Composition/ProtocolCatalog.hpp>
#include <Prism/Application/Composition/Provider/CatalogInputs.hpp>
#include <Prism/Contracts/Ingress/ProtocolConfig.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Multiplex/RootBind.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Composition::Provider
{
    /** @brief 多路复用绑定使用的提供者槽位。 */
    inline constexpr Prism::Composition::Protocol::ProviderKey MuxProviderKey{
        Prism::Composition::Protocol::ProviderCategory::Mux,
        Prism::Composition::Protocol::ProviderIdentity{Prism::Composition::Protocol::MuxSlot::Binding}};

    /**
     * @brief 单个正式协议 binding 的 prepared mux provider。
     */
    struct PreparedMux final
    {
        /** @brief 多路复用提供者槽位。 */
        Prism::Composition::Protocol::ProviderKey Key{MuxProviderKey};
        /** @brief 协议绑定标识。 */
        std::string Id;
        /** @brief 所属协议实例标识。 */
        std::string ProtocolId;
        /** @brief 选定的多路复用线协议。 */
        Prism::Mux::Mode Wire{Prism::Mux::Mode::Auto};
        /** @brief 根绑定使用的流服务。 */
        Prism::Contract::StreamServices Services;
        /** @brief 保活配置代次材料。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 不拥有运行时快照的活动计数；绑定后交给 RootBind，由 root admission 预约。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
    };

    /**
     * @brief 持有一个正式 RootBind；BoundCatalog 是它的最终关闭者。
     * @details 未退休时保留 owner 和配置 pin。
     */
    struct BoundMux final
    {
        /** @brief 多路复用提供者槽位。 */
        Prism::Composition::Protocol::ProviderKey Key{MuxProviderKey};
        /** @brief 协议绑定标识。 */
        std::string Id;
        /** @brief 所属协议实例标识。 */
        std::string ProtocolId;
        /** @brief 绑定使用的多路复用线协议。 */
        Prism::Mux::Mode Wire{Prism::Mux::Mode::Auto};
        /** @brief 共享持有的根绑定。 */
        std::shared_ptr<Prism::Mux::RootBind> Owner;
        /** @brief 保活配置代次材料的句柄。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 已保存的排空失败。 */
        Prism::Fault::Failure DrainFailure_;

        /** @brief 请求 root 正常关闭，不等待排空或物理退休。 */
        auto Close() const noexcept
            -> void;

        /**
         * @brief 查询根绑定和配置句柄的物理退休状态。
         * @return 已退休、仍活动或无法确认时分别返回 Retired、Active 或 Unknown。
         */
        [[nodiscard]] auto PhysicalRetirement() const noexcept
            -> Prism::Composition::Provider::PhysicalRetirementState;

        /**
         * @brief 查询已保存的持久排空错误。
         * @return 有已保存错误时返回该错误，没有错误时返回空值。
         * @note 本轮可重试取消不会作为持久首因保存。
         */
        [[nodiscard]] auto DrainFailure() const noexcept
            -> std::optional<Prism::Fault::Failure>;

        /**
         * @brief 尝试排空 root；确认退休后释放 owner 和配置 pin。
         * @return 无 owner 且无持久错误、排空成功且无持久错误，或取消但已退休且无持久错误时成功；
         *         其余情况返回相应错误。
         * @details 成功结果本身不证明物理退休。
         * @note 无 owner 且无持久错误时也会释放配置 pin；调用后至等待结束须保持本对象存活。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };

    /** @brief 一个 binding 的 owning 冷准备输入；配置借用到同步返回，代次与服务由结果接管。 */
    struct MuxPreparationInput final
    {
        /** @brief 同步借用的协议配置。 */
        const Prism::Contract::ProtocolConfig& Protocol;
        /** @brief 同步借用的协议绑定配置。 */
        const Prism::Contract::ProtocolBindingConfiguration& Binding;
        /** @brief 可移交给准备结果的流服务。 */
        Prism::Contract::StreamServices Services;
        /** @brief 可移交给准备结果的配置代次句柄。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 可移交给准备结果的代次活动状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
    };

    /** @brief 整个代次的 mux 准备快照；配置列表只在 PrepareMuxes 调用期间借用。 */
    struct MuxCatalogPreparation final
    {
        /** @brief 同步借用的协议绑定列表。 */
        const std::vector<Prism::Contract::ProtocolBindingConfiguration>& Bindings;
        /** @brief 同步借用的协议实例列表。 */
        const std::vector<ConfiguredInstance>& Protocols;
        /** @brief 同步借用的流服务；准备结果可持有其副本。 */
        const Prism::Contract::StreamServices& Services;
        /** @brief 准备结果共享持有的配置代次句柄。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 准备结果共享持有的代次活动状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
    };

    /**
     * @brief 按冷配置选择受支持的 mux wire。
     * @param Protocol 调用期间借用的协议配置。
     * @param Binding 调用期间借用的绑定配置。
     * @return 优先返回 Auto，其次 H2Mux 或 Yamux，最后 Smux；AnyTLS 或未匹配时返回空值。
     */
    [[nodiscard]] auto ConfiguredMuxMode(const Prism::Contract::ProtocolConfig& Protocol,
        const Prism::Contract::ProtocolBindingConfiguration& Binding)
        -> std::optional<Prism::Mux::Mode>;

    /**
     * @brief 从绑定配置准备多路复用根绑定。
     * @param Input 配置引用在同步调用期间保持有效；服务及代次句柄可移入结果。
     * @return 成功时返回准备项，未配置模式时返回空值；模式或依赖无效时返回错误。
     */
    [[nodiscard]] auto PrepareMux(MuxPreparationInput Input)
        -> std::expected<std::optional<PreparedMux>, Prism::Contract::ProviderFailure>;

    /**
     * @brief 准备已配置的多路复用绑定。
     * @param Input 配置列表和流服务引用须保持有效至同步调用返回。
     * @return 成功返回准备项列表；绑定重复、关联无效或准备失败时返回错误。
     */
    [[nodiscard]] auto PrepareMuxes(MuxCatalogPreparation Input)
        -> std::expected<std::vector<PreparedMux>, Prism::Contract::ProviderFailure>;

    /**
     * @brief 消费准备项并构造根绑定。
     * @param Value 按值接收的准备项。
     * @param Cancelled 为 true 时跳过构造并返回取消错误。
     * @return 成功返回持有根绑定的结果；已取消或槽位不支持时返回错误。
     */
    [[nodiscard]] auto BindMux(PreparedMux Value, const bool Cancelled)
        -> std::expected<BoundMux, Prism::Contract::ProviderFailure>;

    /**
     * @brief 查询同一协议实例下可用的多路复用根绑定。
     * @param ProtocolId 同步借用的协议实例标识。
     * @param Values 同步借用的已绑定项。
     * @return 槽位和协议匹配且 owner 非空的项的副本；副本共享根绑定和代次句柄。
     */
    [[nodiscard]] auto MuxesForProtocol(const std::string_view ProtocolId,
        const std::vector<BoundMux>& Values)
        -> std::vector<BoundMux>;
} // namespace Prism::Composition::Provider
