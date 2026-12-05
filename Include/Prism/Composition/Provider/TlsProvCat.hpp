/** @file TlsProvCat.hpp @brief TCP TLS carrier 的 typed Prepare/Freeze/Bind。 */
#pragma once

#include <Prism/Composition/Protocol/ProtoCat.hpp>
#include <Prism/Composition/Recognition/CandReg.hpp>
#include <Prism/Composition/Recognition/Restls.hpp>
#include <Prism/Composition/Recognition/Shadowtls.hpp>
#include <Prism/Composition/Recognition/TlsHelpers.hpp>
#include <Prism/Composition/Provider/TlsOwner.hpp>
#include <Prism/Contract/Ingress/CarrConfig.hpp>
#include <Prism/Contract/Ingress/ProvFail.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Protocols/Reality/Prepared.hpp>
#include <Prism/Protocols/Ws/WsStream.hpp>
#include <Prism/Protocols/Xhttp/ConnTypes.hpp>
#include <Prism/Net/Dialer/Stream.hpp>

#include <boost/asio/ssl/context.hpp>

#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Composition::Provider
{
    namespace Recognition = Prism::Composition::Recognition;
    namespace Protocol = Prism::Composition::Protocol;

    /** @brief 准备载体材料所需的服务和代次活动状态。 */
    struct TlsCarrierPreparationServices final
    {
        /** @brief 按凭据引用查找密钥；找不到时返回空值。 */
        using SecretResolver = std::function<std::optional<std::string>(std::string_view)>;

        /** @brief 共享的原生 TLS 上下文，可被准备材料继续持有。 */
        std::shared_ptr<boost::asio::ssl::context> NativeTls;

        /** @brief 拨号回调；材料可能持有其副本，回调借用的资源须在使用期间有效。 */
        Prism::Network::DialStreamFn Dial;

        /** @brief 准备期间用于解析密钥的回调。 */
        SecretResolver ResolveSecret;

        /** @brief 回调执行时用于申请代次活动预约的共享状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
    };

    /** @brief 原生 TLS 载体的准备材料。 */
    struct NativeTlsCarrierMaterial final
    {
        /** @brief 共享的 TLS 上下文。 */
        std::shared_ptr<boost::asio::ssl::context> Context;
    };

    /** @brief Reality 载体的准备材料。 */
    struct RealityCarrierMaterial final
    {
        /** @brief 已准备的 Reality 配置。 */
        Prism::Reality::PreparedConfig Config;
    };

    /** @brief ShadowTLS 载体的准备材料。 */
    struct ShadowtlsCarrierMaterial final
    {
        /** @brief 服务端接入选项及拨号回调。 */
        Recognition::ShadowtlsCarrierOptions Options;
    };

    /** @brief RESTLS 载体的准备材料。 */
    struct RestlsCarrierMaterial final
    {
        /** @brief 服务端接入选项及拨号回调。 */
        Recognition::RestlsCarrierOptions Options;
    };

    /** @brief WebSocket 载体的准备材料。 */
    struct WebSocketCarrierMaterial final
    {
        /** @brief 共享的 TLS 上下文。 */
        std::shared_ptr<boost::asio::ssl::context> Context;

        /** @brief WebSocket 服务端选项。 */
        Prism::Ws::ServerOptions Config;
    };

    /** @brief XHTTP 载体的准备材料。 */
    struct XhttpCarrierMaterial final
    {
        /** @brief 共享的 TLS 上下文。 */
        std::shared_ptr<boost::asio::ssl::context> Context;

        /** @brief XHTTP 服务端配置。 */
        Prism::Xhttp::Config Config;
    };

    /** @brief Gun 载体的准备材料。 */
    struct GunCarrierMaterial final
    {
        /** @brief Gun 服务端接入选项及共享 TLS 上下文。 */
        Recognition::GunServerAcceptOptions Options;
    };

    /** @brief 各类 TLS 载体准备材料的联合类型。 */
    using TlsCarrierMaterial =
        std::variant<NativeTlsCarrierMaterial, RealityCarrierMaterial, ShadowtlsCarrierMaterial,
                     RestlsCarrierMaterial, WebSocketCarrierMaterial, XhttpCarrierMaterial,
                     GunCarrierMaterial>;

    /** @brief 一项已准备的载体材料及其注册标识。 */
    struct PreparedTlsCarrier final
    {
        /** @brief 载体提供者的类型化槽位。 */
        Protocol::ProviderKey Key;

        /** @brief 载体实例标识；空值表示默认实例。 */
        std::string Id;

        /** @brief 用于构造接入回调的材料。 */
        TlsCarrierMaterial Material;
    };

    /** @brief 保存待单次绑定的载体材料及代次活动状态。 */
    class FrozenTlsCarrierCatalog final
    {
    public:
        /**
         * @brief 移交待绑定材料和状态。
         * @param Other 被移交的目录；移动后不能再绑定。
         */
        FrozenTlsCarrierCatalog(FrozenTlsCarrierCatalog&& Other) noexcept;

        /**
         * @brief 禁止复制冻结目录。
         * @param 1 不可复制的目录。
         */
        FrozenTlsCarrierCatalog(const FrozenTlsCarrierCatalog&) = delete;

        /**
         * @brief 禁止复制赋值冻结目录。
         * @param 1 不可复制的目录。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const FrozenTlsCarrierCatalog&)
            -> FrozenTlsCarrierCatalog& = delete;

        /**
         * @brief 消费载体材料并构造持有接入回调的目录。
         * @param Stop 每项绑定前及发布前检查的停止令牌。
         * @return 成功返回共享目录；失败返回错误，开始绑定后失败也不能再次绑定。
         */
        [[nodiscard]] auto Bind(std::stop_token Stop)
            -> std::expected<std::shared_ptr<TlsOwner>, Prism::Contract::ProvFail>;

    private:
        friend class PreparedTlsCarrierCatalog;

        /**
         * @brief 接收待绑定材料及代次活动状态。
         * @param Values 要移入的载体材料。
         * @param UseState 回调申请活动预约所用的共享状态。
         */
        explicit FrozenTlsCarrierCatalog(std::vector<PreparedTlsCarrier> Values,
                                         std::shared_ptr<Prism::Foundation::GenerationUseState> UseState);

        /**
         * @brief 将指定类型的材料转换为接入回调。
         * @tparam T 材料类型。
         * @param Value 要转交给接入回调的材料。
         * @param Id 用于错误报告的实例标识。
         * @return 成功返回回调注册项，绑定失败返回提供者错误。
         */
        template <typename T>
        [[nodiscard]] static auto BindMaterialValue(T&& Value, const std::string& Id)
            -> std::expected<Recognition::CandReg::CarrierRegistration,
                             Prism::Contract::ProvFail>;

        /**
         * @brief 按材料类型构造接入回调。
         * @param Material 要消费的载体材料。
         * @param Id 用于错误报告的实例标识。
         * @return 成功返回回调注册项，绑定失败返回提供者错误。
         */
        [[nodiscard]] static auto BindMaterial(TlsCarrierMaterial Material, const std::string& Id)
            -> std::expected<Recognition::CandReg::CarrierRegistration,
                             Prism::Contract::ProvFail>;

        /**
         * @brief 构造载体提供者错误。
         * @param Code 错误码。
         * @param Id 关联的实例标识。
         * @param Path 出错的配置或操作路径。
         * @return 持有标识和路径副本的错误。
         */
        static auto Failure(Prism::Contract::ProviderError Code, const std::string_view Id,
                            const std::string_view Path)
            -> Prism::Contract::ProvFail;

        /** @brief 尚待绑定或已部分消费的载体材料。 */
        std::vector<PreparedTlsCarrier> Entries_;
        /** @brief 回调使用的代次活动状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        /** @brief 是否已开始绑定或从本对象移走材料。 */
        bool Bound_{false};
    };

    /** @brief 保存待冻结的载体材料及代次活动状态。 */
    class PreparedTlsCarrierCatalog final
    {
    public:
        /**
         * @brief 移交待冻结材料和状态。
         * @param Other 被移交的目录；移动后不能再冻结。
         */
        PreparedTlsCarrierCatalog(PreparedTlsCarrierCatalog&& Other) noexcept;

        /**
         * @brief 禁止复制准备目录。
         * @param 1 不可复制的目录。
         */
        PreparedTlsCarrierCatalog(const PreparedTlsCarrierCatalog&) = delete;

        /**
         * @brief 禁止复制赋值准备目录。
         * @param 1 不可复制的目录。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const PreparedTlsCarrierCatalog&)
            -> PreparedTlsCarrierCatalog& = delete;

        /**
         * @brief 移交准备材料，冻结载体目录。
         * @return 成功返回冻结目录；重复冻结时返回 AlreadyFrozen。
         * @details 不复制载体材料或共享服务所有者。
         */
        [[nodiscard]] auto Freeze()
            -> std::expected<FrozenTlsCarrierCatalog, Prism::Contract::ProvFail>;

    private:
        friend class TlsProvCat;

        /**
         * @brief 接收准备材料及代次活动状态。
         * @param Values 要移入的载体材料。
         * @param UseState 回调申请活动预约所用的共享状态。
         */
        explicit PreparedTlsCarrierCatalog(std::vector<PreparedTlsCarrier> Values,
                                           std::shared_ptr<Prism::Foundation::GenerationUseState> UseState);

        /**
         * @brief 构造载体提供者错误。
         * @param Code 错误码。
         * @param Id 关联的实例标识。
         * @param Path 出错的配置或操作路径。
         * @return 持有标识和路径副本的错误。
         */
        static auto Failure(Prism::Contract::ProviderError Code, const std::string_view Id,
                            const std::string_view Path)
            -> Prism::Contract::ProvFail;

        /** @brief 等待冻结的载体材料。 */
        std::vector<PreparedTlsCarrier> Entries_;
        /** @brief 回调使用的代次活动状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        /** @brief 是否已冻结或从本对象移走材料。 */
        bool Frozen_{false};
    };

    /** @brief 按载体配置准备绑定所需的材料。 */
    class TlsProvCat final
    {
    public:
        /**
         * @brief 按类型化描述符准备 TCP TLS 载体材料。
         * @param Carriers 要准备的载体配置。
         * @param Services 准备所需的服务及代次活动状态；TLS 上下文、拨号回调和状态可被结果持有。
         * @return 成功返回准备目录；提供原生 TLS 时包含默认实例，描述符或材料准备失败时返回错误。
         */
        [[nodiscard]] static auto Prepare(std::vector<Prism::Contract::CarrConfig> Carriers,
                                          TlsCarrierPreparationServices Services)
            -> std::expected<PreparedTlsCarrierCatalog, Prism::Contract::ProvFail>;

    private:
        /**
         * @brief 按载体类型选择材料准备过程。
         * @param Carrier 当前载体配置。
         * @param Kind 描述符给出的载体类型。
         * @param Services 准备所需的服务。
         * @return 成功返回载体材料，类型不支持或准备失败时返回错误。
         */
        [[nodiscard]] static auto PrepareMaterial(const Prism::Contract::CarrConfig& Carrier,
                                                  const Protocol::CarrierKind Kind,
                                                  const TlsCarrierPreparationServices& Services)
            -> std::expected<TlsCarrierMaterial, Prism::Contract::ProvFail>;

        /**
         * @brief 准备原生 TLS 载体材料。
         * @param Carrier 当前载体配置。
         * @param Services 提供共享 TLS 上下文的服务。
         * @return 成功返回材料，配置无效或缺少 TLS 时返回错误。
         */
        [[nodiscard]] static auto PrepareNative(const Prism::Contract::CarrConfig& Carrier,
                                                const TlsCarrierPreparationServices& Services)
            -> std::expected<TlsCarrierMaterial, Prism::Contract::ProvFail>;

        /**
         * @brief 准备 Reality 载体材料。
         * @param Carrier 当前载体配置。
         * @param Services 提供密钥解析回调的服务。
         * @return 成功返回材料，配置或密钥无效时返回错误。
         */
        [[nodiscard]] static auto PrepareReality(const Prism::Contract::CarrConfig& Carrier,
                                                 const TlsCarrierPreparationServices& Services)
            -> std::expected<TlsCarrierMaterial, Prism::Contract::ProvFail>;

        /**
         * @brief 准备 ShadowTLS 载体材料。
         * @param Carrier 当前载体配置。
         * @param Services 提供拨号和密钥解析回调的服务。
         * @return 成功返回材料，服务缺失或配置无效时返回错误。
         */
        [[nodiscard]] static auto PrepareShadowtls(const Prism::Contract::CarrConfig& Carrier,
                                                   const TlsCarrierPreparationServices& Services)
            -> std::expected<TlsCarrierMaterial, Prism::Contract::ProvFail>;

        /**
         * @brief 准备 RESTLS 载体材料。
         * @param Carrier 当前载体配置。
         * @param Services 提供拨号和密钥解析回调的服务。
         * @return 成功返回材料，服务缺失或配置无效时返回错误。
         */
        [[nodiscard]] static auto PrepareRestls(const Prism::Contract::CarrConfig& Carrier,
                                                const TlsCarrierPreparationServices& Services)
            -> std::expected<TlsCarrierMaterial, Prism::Contract::ProvFail>;

        /**
         * @brief 准备 WebSocket 载体材料。
         * @param Carrier 当前载体配置。
         * @param Services 提供共享 TLS 上下文的服务。
         * @return 成功返回材料，配置无效或缺少 TLS 时返回错误。
         */
        [[nodiscard]] static auto PrepareWebSocket(const Prism::Contract::CarrConfig& Carrier,
                                                   const TlsCarrierPreparationServices& Services)
            -> std::expected<TlsCarrierMaterial, Prism::Contract::ProvFail>;

        /**
         * @brief 准备 XHTTP 载体材料。
         * @param Carrier 当前载体配置。
         * @param Services 提供共享 TLS 上下文的服务。
         * @return 成功返回材料，配置类型不符或缺少 TLS 时返回错误。
         */
        [[nodiscard]] static auto PrepareXhttp(const Prism::Contract::CarrConfig& Carrier,
                                               const TlsCarrierPreparationServices& Services)
            -> std::expected<TlsCarrierMaterial, Prism::Contract::ProvFail>;

        /**
         * @brief 准备 Gun 载体材料。
         * @param Carrier 当前载体配置。
         * @param Services 提供共享 TLS 上下文的服务。
         * @return 成功返回材料，配置类型或模式不符或缺少 TLS 时返回错误。
         */
        [[nodiscard]] static auto PrepareGun(const Prism::Contract::CarrConfig& Carrier,
                                             const TlsCarrierPreparationServices& Services)
            -> std::expected<TlsCarrierMaterial, Prism::Contract::ProvFail>;

        /**
         * @brief 构造载体提供者错误。
         * @param Code 错误码。
         * @param Id 关联的实例标识。
         * @param Path 出错的配置或操作路径。
         * @return 持有标识和路径副本的错误。
         */
        static auto Failure(Prism::Contract::ProviderError Code, const std::string_view Id,
                            const std::string_view Path)
            -> Prism::Contract::ProvFail;
    };
}
