/**
 * @file InstancePrepare.hpp
 * @brief 每个正式 proxy provider 的唯一冷 credential/Prepare 分派。
 */
#pragma once

#include <Prism/Application/Composition/ProtocolCatalog.hpp>
#include <Prism/Application/Composition/Provider/BoundCatalog.hpp>
#include <Prism/Application/Composition/Provider/CatalogInputs.hpp>

#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>

namespace Prism::Composition::Provider::ProtocolProviderPreparation
{
    /** @brief 一次 catalog Prepare 的重复项与 listener 唯一性状态。 */
    struct State final
    {
        /** @brief 已尝试准备的实例标识，包括后续准备失败的实例。 */
        std::unordered_set<std::string> Seen;

        /** @brief 是否已占用 QUIC 监听槽；后续准备失败也不会回滚。 */
        bool QuicListenerUsed{false};
    };

    /** @brief 一个协议实例的 cold owner 输入；Prepare 同步消费配置和 service handles。 */
    struct Input final
    {
        /** @brief 待准备的协议实例及其认证服务。 */
        ConfiguredInstance Instance;
        /** @brief 保活配置材料的代次句柄。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 供协议持有的代次活动状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 协议准备所需的服务句柄。 */
        BindingServices Services;
    };

    /**
     * @brief 查询名称是否对应 TCP 或 QUIC 代理槽位。
     * @param Name 同步借用的协议名称。
     * @return 找到协议描述符且槽位是 TCP 或 QUIC 代理时返回 true，否则返回 false。
     */
    [[nodiscard]] auto Handles(std::string_view Name)
        -> bool;

    /**
     * @brief 准备 AnyTLS 或 TrustTunnel 协议实例。
     * @param Value 按值接收的实例、代次和服务。
     * @param Type 要准备的协议类型。
     * @return 成功返回准备结果；类型不支持或协议准备失败时返回错误。
     */
    [[nodiscard]] auto PrepareSpecialTcp(Input Value, Prism::Contract::ProtocolType Type)
        -> std::expected<PreparedInstance, Prism::Contract::ProviderFailure>;

    /**
     * @brief 准备标准 TCP 协议实例或转交特殊协议准备。
     * @param Value 按值接收的实例、代次和服务。
     * @param Type 要准备的协议类型。
     * @return 成功返回准备结果；类型不支持或协议准备失败时返回错误。
     */
    [[nodiscard]] auto PrepareStandardTcp(Input Value, Prism::Contract::ProtocolType Type)
        -> std::expected<PreparedInstance, Prism::Contract::ProviderFailure>;

    /**
     * @brief 按协议类型准备 TCP 代理实例。
     * @param Value 按值接收的实例、代次和服务。
     * @param Type 要准备的协议类型。
     * @return 成功返回准备结果；类型不支持或协议准备失败时返回错误。
     */
    [[nodiscard]] auto PrepareTcp(Input Value, Prism::Contract::ProtocolType Type)
        -> std::expected<PreparedInstance, Prism::Contract::ProviderFailure>;

    /**
     * @brief 预约 QUIC 监听槽并准备协议实例。
     * @param Value 按值接收的实例、代次和服务。
     * @param Descriptor 调用方选定的 QUIC 协议描述符。
     * @param[in,out] Catalog 记录监听槽的准备状态；协议准备失败时不撤销已占用的槽。
     * @return 成功返回准备结果，配置、监听槽、发送服务或协议准备失败时返回错误。
     */
    [[nodiscard]] auto PrepareQuic(Input Value,
        const Prism::Composition::Protocol::ProtocolDescriptor& Descriptor, State& Catalog)
        -> std::expected<PreparedInstance, Prism::Contract::ProviderFailure>;

    /**
     * @brief 检查实例标识并分派协议准备。
     * @param Value 按值接收的实例、代次和服务。
     * @param[in,out] Catalog 保存已尝试的实例和监听槽；准备失败不回滚已记录的状态。
     * @return 成功返回准备结果，重复实例、不支持的协议或准备失败时返回错误。
     */
    [[nodiscard]] auto Prepare(Input Value, State& Catalog)
        -> std::expected<PreparedInstance, Prism::Contract::ProviderFailure>;

} // namespace Prism::Composition::Provider::ProtocolProviderPreparation
