/** @file QuicPreparation.hpp @brief 共享的实际 QUIC listener 与 owning token 材料校验。 */
#pragma once
#include <Prism/Contract/Ingress/ProtocolConfiguration.hpp>
#include <Prism/Contract/Ingress/ProviderFailure.hpp>
#include <Prism/Contract/Services/Authentication.hpp>
#include <Prism/Contract/Services/Quic.hpp>
#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Protocols/Common/Authentication/ScopedMaterial.hpp>

#include <cstddef>
#include <expected>
#include <optional>
#include <string>
namespace Prism::Protocols
{
    struct QuicPreparation final
    {
        std::string Instance;
        Prism::Foundation::GenerationPin Generation;
        Prism::Contract::ProtocolConfiguration::QuicOptions Config;
    };
    /** @brief 一个连接的选择结果；Offset 同时用于首个 association 的轮转起点。 */
    struct QuicExecutorPlacement final
    {
        std::size_t Offset{0};
        Prism::WorkerId WorkerId{};
        boost::asio::any_io_executor Executor{};
    };

    /** @brief 判断 executor 是否仍可接收新工作且其关闭存储未封止。 */
    [[nodiscard]] auto IsUsableQuicExecutor(const boost::asio::any_io_executor& Executor) noexcept -> bool;
    /** @brief 从 Start 开始按池大小扫描一个可调度且身份完整的槽；全部失效返回空。 */
    [[nodiscard]] auto SelectUsableQuicSlot(const Prism::Contract::SharedQuicExecutorPool& Pool,
        std::size_t Start) noexcept -> std::optional<QuicExecutorPlacement>;
    /** @brief 从不可变 worker pool 选择可调度槽；仅空池可回退到已验证的 control executor。 */
    [[nodiscard]] auto PlaceQuicExecutor(const Prism::Contract::SharedQuicExecutorPool& Pool,
        Prism::SessionId Session, boost::asio::any_io_executor Fallback)
        -> std::optional<QuicExecutorPlacement>;
    /** @brief 校验真实服务与原 generation 控制块，零 lease；非敏感错误路径可直接定位配置。 */
    [[nodiscard]] auto ValidateQuic(const QuicPreparation& Input,
        const Prism::Contract::QuicBindingServices& Services)
        -> std::expected<void, Prism::Contract::ProviderFailure>;
    [[nodiscard]] auto ValidateQuicAuthentication(const QuicPreparation& Input,
        const Prism::Contract::AuthenticationServices& Authentication)
        -> std::expected<ScopedMaterial, Prism::Contract::ProviderFailure>;
} // namespace Prism::Protocols
