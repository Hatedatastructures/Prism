/**
 * @file QuicInput.hpp
 * @brief 共享的实际 QUIC listener 与 owning token 材料校验。
 */
#pragma once
#include <Prism/Contracts/Ingress/ProtocolConfig.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Protocols/Common/Provider/CredentialPin.hpp>

#include <cstddef>
#include <expected>
#include <optional>
#include <string>

namespace Prism::Protocols
{
    /** @brief QUIC provider 准备阶段使用的配置和代际材料。 */
    struct QuicInput final
    {
        /** @brief provider 实例标识。 */
        std::string Instance;
        /** @brief 供认证服务核对的代际引用。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief QUIC 协议配置。 */
        Prism::Contract::ProtocolConfig::QuicOptions Config;
    };

    /** @brief 一个连接的选择结果；Offset 同时用于首个 association 的轮转起点。 */
    struct QuicExecutorPlacement final
    {
        /** @brief 所选池槽的索引；回退执行器使用零。 */
        std::size_t Offset{0};
        /** @brief 所选工作线程标识；使用回退执行器时为空。 */
        Prism::WorkerId WorkerId{};
        /** @brief 供连接或关联使用的执行器。 */
        boost::asio::any_io_executor Executor{};
    };

    /**
     * @brief 判断执行器是否可用于调度新的 QUIC 工作。
     * @param Executor 待检查的执行器。
     * @return 可调度且关联上下文的关闭存储未封止时返回 true，否则返回 false。
     * @note 没有关联上下文时只检查执行器是否可调度。
     */
    [[nodiscard]] auto IsUsableQuicExecutor(const boost::asio::any_io_executor& Executor) noexcept
        -> bool;

    /**
     * @brief 从指定位置循环查找可调度且带工作线程标识的槽。
     * @param Pool 要检查的执行器池。
     * @param Start 首个候选位置，按池大小取模。
     * @return 返回首个可用槽；池为空或无可用槽时返回空值。
     */
    [[nodiscard]] auto SelectUsableQuicSlot(const Prism::Contract::SharedQuicExecutorPool& Pool,
        std::size_t Start) noexcept
        -> std::optional<QuicExecutorPlacement>;

    /**
     * @brief 按会话标识选择 QUIC 执行器。
     * @param Pool 候选执行器池；空指针或空池才使用回退执行器。
     * @param Session 决定池中扫描起点的会话标识。
     * @param Fallback 池为空时使用的回退执行器。
     * @return 返回选中的执行器及位置；无可用执行器时返回空值。
     * @note 非空池中的所有槽都不可用时不使用回退执行器。
     */
    [[nodiscard]] auto PlaceQuicExecutor(const Prism::Contract::SharedQuicExecutorPool& Pool,
        Prism::SessionId Session, boost::asio::any_io_executor Fallback)
        -> std::optional<QuicExecutorPlacement>;

    /**
     * @brief 校验 QUIC 监听、出站服务和协议配置。
     * @param Input 待检查的实例标识和 QUIC 配置。
     * @param Services 待检查的网络服务。
     * @return 校验成功返回空结果，否则返回带配置路径的 provider 错误。
     */
    [[nodiscard]] auto ValidateQuic(const QuicInput& Input,
        const Prism::Contract::QuicBindingServices& Services)
        -> std::expected<void, Prism::Contract::ProviderFailure>;

    /**
     * @brief 校验认证服务代际并固定唯一的 token 凭据。
     * @param Input 包含实例标识和预期代际的准备材料。
     * @param Authentication 提供认证器和凭据集合的服务。
     * @return 成功返回凭据持有句柄；代际、服务或凭据无效时返回 provider 错误。
     */
    [[nodiscard]] auto ValidateQuicAuthentication(const QuicInput& Input,
        const Prism::Contract::AuthServices& Authentication)
        -> std::expected<CredentialPin, Prism::Contract::ProviderFailure>;
} // namespace Prism::Protocols
