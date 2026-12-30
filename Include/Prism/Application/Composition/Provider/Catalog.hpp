/**
 * @file Catalog.hpp
 * @brief 配置实例的唯一 Prepared/Frozen/Bound 事务；真实 owner 拥有资源。
 */
#pragma once
#include <Prism/Application/Composition/MuxProvider.hpp>
#include <Prism/Application/Composition/Provider/BoundCatalog.hpp>
#include <Prism/Application/Composition/Provider/CatalogInputs.hpp>

#include <expected>
#include <memory>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace Prism::Composition::Provider
{
    /**
     * @brief 按顺序消费 prepared 值的单次冷路径绑定事务。
     */
    class FrozenCatalog final
    {
    public:
        /**
         * @brief 移交待绑定的协议、多路复用材料及状态。
         * @param Other 移交材料的目录；移动后不能再绑定。
         */
        FrozenCatalog(FrozenCatalog&& Other) noexcept;

        /**
         * @brief 禁止复制冻结目录。
         * @param 1 不可复制的目录。
         */
        FrozenCatalog(const FrozenCatalog&) = delete;

        /**
         * @brief 消耗唯一绑定机会，并在绑定过程中及发布前检查 stop。
         * @param Stop 按值读取的冷构造取消请求；不取消已发布运行期 I/O。
         * @return BoundCatalog 成功拥有所有 binding；AlreadyBound/Cancelled 或具体
         *         ProviderFailure 表示 typed 失败。返回失败时分别逆序 Close 各组已创建且未发布的 owner，
         *         不承诺可重试；分配/owner 异常不在这里伪造为成功。
         * @note 没有 stream half-close；成功后的 Close/Drain 归 BoundCatalog 和具体 protocol owner。
         */
        [[nodiscard]] auto Bind(std::stop_token Stop)
            -> std::expected<BoundCatalog, Prism::Contract::ProviderFailure>;

    private:
        friend class PreparedCatalog;

        /**
         * @brief 接收待绑定的协议、多路复用材料及代次状态。
         * @param Values 要移入的协议准备项。
         * @param MuxValues 要移入的多路复用准备项。
         * @param UseState 共享的代次活动状态。
         */
        explicit FrozenCatalog(std::vector<PreparedInstance> Values, std::vector<PreparedMux> MuxValues,
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState);

        /**
         * @brief 从协议准备项中提取实例标识。
         * @tparam T 协议准备项类型。
         * @param Value 要读取的准备项。
         * @return 实例标识的副本。
         */
        template <typename T>
        static auto InstanceId(const T& Value)
            -> std::string;

        /**
         * @brief 绑定一个协议准备项。
         * @tparam T 协议准备项类型。
         * @param Value 按值接收的协议准备项。
         * @param Stop 绑定过程中检查的停止令牌。
         * @return 成功返回协议绑定，取消或绑定失败时返回错误。
         */
        template <typename T>
        static auto BindInstance(T Value, std::stop_token Stop)
            -> std::expected<BoundInstance, Prism::Contract::ProviderFailure>;

        /**
         * @brief 逆序请求已绑定协议 owner 关闭。
         * @param[in,out] Values 要关闭的协议绑定。
         */
        static auto CloseEntries(std::vector<BoundInstance>& Values)
            -> void;

        /**
         * @brief 逆序请求已绑定的多路复用根关闭。
         * @param[in,out] Values 要关闭的根绑定。
         */
        static auto CloseMuxes(std::vector<BoundMux>& Values) noexcept
            -> void;

        /** @brief 待绑定或已部分消费的协议准备项。 */
        std::vector<PreparedInstance> Entries_;
        /** @brief 待绑定的多路复用准备项。 */
        std::vector<PreparedMux> MuxValues_;
        /** @brief 要交给绑定目录的代次活动状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        /** @brief 是否已开始绑定或从本对象移走材料。 */
        bool Bound_{false};
    };

    /**
     * @brief Prepare 产生的唯一 prepared catalog，Freeze 只能消费一次。
     */
    class PreparedCatalog final
    {
    public:
        /**
         * @brief 移交待冻结的协议、多路复用材料及状态。
         * @param Other 移交材料的目录；移动后不能再冻结。
         */
        PreparedCatalog(PreparedCatalog&& Other) noexcept;

        /**
         * @brief 禁止复制准备目录。
         * @param 1 不可复制的目录。
         */
        PreparedCatalog(const PreparedCatalog&) = delete;

        /**
         * @brief 借用当前 prepared 值的只读 span。
         * @return span 只在本 catalog 未 Freeze、移动或销毁期间有效；不会进入热路径。
         */
        [[nodiscard]] auto Entries() const
            -> std::span<const PreparedInstance>
        {
            return Entries_;
        }

        /**
         * @brief 移动所有 prepared 值并冻结唯一绑定机会。
         * @return FrozenCatalog 成功；重复调用返回 ProviderError::AlreadyFrozen，异常不吞掉。
         * @note 冷同步操作，无 cancellation、executor 或 stream half-close；调用者负责串行访问。
         */
        [[nodiscard]] auto Freeze()
            -> std::expected<FrozenCatalog, Prism::Contract::ProviderFailure>;

    private:
        friend class ProviderCatalog;

        /**
         * @brief 接收协议、多路复用准备项及代次状态。
         * @param Values 要移入的协议准备项。
         * @param MuxValues 要移入的多路复用准备项。
         * @param UseState 共享的代次活动状态。
         */
        explicit PreparedCatalog(std::vector<PreparedInstance> Values, std::vector<PreparedMux> MuxValues,
            std::shared_ptr<Prism::Foundation::GenerationUseState> UseState);

        /** @brief 待冻结的协议准备项。 */
        std::vector<PreparedInstance> Entries_;
        /** @brief 待冻结的多路复用准备项。 */
        std::vector<PreparedMux> MuxValues_;
        /** @brief 要交给冻结目录的代次活动状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState_;
        /** @brief 是否已冻结或从本对象移走材料。 */
        bool Frozen_{false};
    };

    /**
     * @brief 从静态协议描述构造 typed Prepared/Frozen/Bound 事务，不运行协议数据面。
     * @details 运行期资源由对应 owner 关闭。
     */
    class ProviderCatalog final
    {
    public:
        /**
         * @brief 查询 ProtocolCatalog 中是否有本入口的已实施真实槽位。
         * @param Name 借用到同步返回的 builtin 名称。
         * @return Descriptor 存在且有正式 TCP proxy 或 QUIC proxy slot 时为 true；TLS 传输 由独立槽登记。
         * @note 无状态、无 executor、无取消和半关闭；不会创建 fallback 或运行期对象。
         */
        [[nodiscard]] static auto Handles(std::string_view Name)
            -> bool;

        /**
         * @brief 按值接管 configured instances，为每个实例建立 typed Prepared。
         * @param Input 按值接收代次、协议实例和绑定；需要移交时由调用方移动。
         * @param Services 按值接收服务句柄，Executor 用于后续 owner 的运行上下文。
         * @return PreparedCatalog 成功；重复 ID、未知 builtin、缺失 QUIC/歧义 listener 或协议
         *         Prepare 失败返回对应 ProviderFailure，未在此处伪造 fallback；配置了 mux 的代次
         *         必须提供唯一 GenerationUseState，否则返回 GenerationMismatch；分配/构造异常传播。
         * @note 同步冷路径，无网络 I/O、cancellation token 或 stream half-close；后续关闭归真实
         *       binding/catalog/protocol owner，不能捕获本次参数中的裸地址到运行期。
         */
        [[nodiscard]] static auto Prepare(Preparation Input, BindingServices Services)
            -> std::expected<PreparedCatalog, Prism::Contract::ProviderFailure>;
    };

    /** @brief 编译 provider 所需的代次、配置视图与认证服务。 */
    struct ConfigurationInput final
    {
        /** @brief 保活配置代次材料。 */
        Prism::Foundation::GenerationPin Generation;

        /** @brief 代次活动计数。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;

        /** @brief 调用期间借用的协议配置。 */
        std::span<const Prism::Contract::ProtocolConfig> Protocols;

        /** @brief 调用期间借用的绑定配置。 */
        std::span<const Prism::Contract::ProtocolBindingConfiguration> Bindings;

        /** @brief 按实例标识查找的认证服务。 */
        std::unordered_map<std::string, Prism::Contract::AuthServices> Authentication;
    };

    /**
     * @brief 将配置协议实例编译为 typed provider 准备事务。
     * @param Input 按值接收的配置；Protocols 和 Bindings 的底层存储须保活至同步调用返回。
     * @param Services 按值接收的绑定服务句柄。
     * @return 成功返回 prepared catalog；准备失败时返回对应错误。
     */
    [[nodiscard]] auto Compile(ConfigurationInput Input, BindingServices Services)
        -> std::expected<PreparedCatalog, Prism::Contract::ProviderFailure>;

} // namespace Prism::Composition::Provider
