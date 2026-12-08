/**
 * @file Registry.hpp
 * @brief 配置协议候选构造器及 传输 的注册表。
 */

#pragma once

#include <Prism/Application/Composition/ProtocolCatalog.hpp>
#include <Prism/Application/Composition/Recognition/CandidateFactory.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace Prism::Composition::Recognition
{

    /**
     * @brief 按 Prism 配置候选创建完整 Runtime binding
     */
    namespace detail
    {

        /**
         * @brief 将已知载体或 TrustTunnel 名称转换为目录名称。
         * @param Scheme 调用期间借用的名称，按目录规则匹配。
         * @return 目录名称的副本；未匹配时复制原输入。
         */
        [[nodiscard]] auto CanonicalCarrierScheme(std::string_view Scheme)
            -> std::string;

        /**
         * @brief 由目录名称查询载体类型或 TrustTunnel 候选类型。
         * @param Scheme 调用期间借用的名称。
         * @return 已知载体或 TrustTunnel 的类型；未找到或为其他协议时返回空值。
         */
        [[nodiscard]] auto CarrierForScheme(std::string_view Scheme)
            -> std::optional<TlsCarrier>;

        /**
         * @brief 从候选配置复制基础候选元数据。
         * @param Candidate 调用期间借用的候选配置。
         * @return 按值持有名称、优先级、层级和绑定等字段的选项。
         */
        [[nodiscard]] auto OptionsFrom(const CandidateDefinition& Candidate)
            -> CandidateOptions;

    } // namespace detail

    /**
     * @class CandidateRegistry
     * @brief 配置协议名到候选构造器的注册表；同一键不能重复注册。
     */
    class CandidateRegistry
    {
    public:
        /** @brief 保存载体提供者键及其接纳回调和 TLS 上下文状态。 */
        struct TransportRegistration final
        {
            /** @brief 载体类型化槽位；注册时由 Key 参数覆盖。 */
            Prism::Composition::Protocol::ProviderKey Key;
            /** @brief 普通接入委托；注册时须与 AcceptPrepared 恰有一个非空。 */
            CarrierAcceptFn Accept;
            /** @brief 使用准备状态的接入委托；与普通回调只能选一个。 */
            CarrierAcceptPreparedFn AcceptPrepared;
            /** @brief 调用方声明回调持有 Native SSL_CTX；注册过程不核验该声明。 */
            bool HasNativeTlsContext{false};
        };

    private:
        /** @brief 保存候选构造器和载体注册索引。 */
        struct BuilderState final
        {
            /** @brief 协议名或实例键到候选构造委托的索引。 */
            std::unordered_map<std::string, CandidateBuilder> Builders;
            /** @brief 规范 scheme 到默认载体接入委托的索引。 */
            std::unordered_map<std::string, TransportRegistration> Carriers;
            /** @brief 规范化实例 ID 到载体接入委托的索引。 */
            std::unordered_map<std::string, TransportRegistration> CarriersById;
        };

    public:
        /**
         * @brief 注册协议候选构造器
         * @param Protocol 调用期间借用的协议名，按 ASCII 小写规范化，不映射历史名称。
         * @param Builder 按值接收的候选构造委托；不能为空。
         * @return 名称合法、委托非空且键未重复时为 true，否则为 false。
         */
        [[nodiscard]] auto Register(std::string_view Protocol, CandidateBuilder Builder)
            -> bool;

        /**
         * @brief 将一个已绑定的 typed TLS 传输 放入候选工厂目录。
         * @param Key 必须命中 ProtocolCatalog 中真实 DescriptorKind::Carrier 的 typed 槽位。
         * @param Id 空值表示默认 scheme，非空值表示本配置 传输 instance。
         * @param Registration 按值接管的唯一普通或 prepared 接入回调。
         * @return 默认 scheme 或规范化实例 ID 未重复且校验通过时为 true；否则为 false。
         */
        [[nodiscard]] auto RegisterTlsCarrier(Prism::Composition::Protocol::ProviderKey Key, std::string Id,
            TransportRegistration Registration)
            -> bool;

        /**
         * @brief 为一个 configured instance 注册唯一 cold candidate builder。
         * @param Id 配置实例 ID；BuildFrom 以 instance/Id 冷查找，不进入热路径。
         * @param Builder 非空的委托回调；构建时同步接收候选引用，结果由回调决定。
         * @return ID 非空、builder 非空且此前未注册时为 true，否则为 false。
         * @note 注册只在 profile 冷构造阶段发生；发布后 factory 不再动态查名或改写。
         */
        [[nodiscard]] auto RegisterConfigured(std::string Id, CandidateBuilder Builder)
            -> bool;

        /**
         * @brief 登记 provider 的冷候选构造器，输入按值进入 builder。
         * @param Id 非空的配置实例 ID。
         * @param Inputs 按值接收并由 builder 持有的 provider 和 mux 材料。
         * @return ID 非空且此前未登记时为 true，否则为 false；分配异常直接传播。
         * @note 同步注册没有 I/O、取消或半关闭；发布后的 binding 在载体 executor 接入，
         *       最终取消、半关闭与 Close/Drain 由 protocol/root owner 执行。
         */
        [[nodiscard]] auto RegisterConfiguredProvider(std::string Id, ProviderCandidateInputs Inputs)
            -> bool;

        /**
         * @brief 查询协议是否已注册
         * @param Protocol 调用期间借用的协议名，按注册规则规范化。
         * @return 存在对应 builder 时为 true；名称无效或未注册时为 false。
         */
        [[nodiscard]] auto Has(std::string_view Protocol) const
            -> bool;

        /**
         * @brief 按 cold 配置候选创建 owning binding。
         * @param Candidate 调用期间借用并传给 builder 的候选值；registry 自身不保存其地址。
         * @return builder 缺失或返回空、scheme 或 传输 不匹配时为空；否则返回构造结果。
         * @note 自定义 builder 若保留输入引用，须自行保证后续有效期；其异常向调用方传播。
         * @note 仅执行同步配置/owner 组装，无网络 I/O、cancellation、executor、stream
         *       half-close 或最终关闭；成功后的 Accept/root/stream owner 负责 Close/Drain。
         */
        [[nodiscard]] auto Build(const CandidateDefinition& Candidate) const
            -> std::optional<CandidateBinding>;

        /**
         * @brief 创建独立的配置候选工厂快照
         * @return 持有当前注册状态副本的工厂；委托回调捕获的外部引用仍遵守其自身有效期。
         */
        [[nodiscard]] auto MakeFactory() const
            -> CandidateBuilder;

    private:
        /**
         * @brief 从指定注册状态调用 builder，并按配置选择或包装载体。
         * @param Candidate 调用期间借用并传给委托的候选配置。
         * @param State 调用期间借用的注册状态。
         * @return 成功返回候选；builder 缺失、委托返回空或载体不匹配时返回空值。
         * @note 自定义 builder 的异常传播；其若保留引用须自行保证有效期。
         */
        [[nodiscard]] static auto BuildFrom(const CandidateDefinition& Candidate, const BuilderState& State)
            -> std::optional<CandidateBinding>;

        /**
         * @brief 将合法 ASCII 名称转为小写，不映射别名。
         * @param Protocol 调用期间借用的名称，只接受字母、数字、连字符和下划线。
         * @return 规范化副本；空输入或包含其他字符时返回空字符串。
         */
        [[nodiscard]] static auto Normalize(std::string_view Protocol)
            -> std::string;

        /**
         * @brief 按注册规则规范化协议名。
         * @param Protocol 调用期间借用的协议名。
         * @return 小写名称副本；空输入或非法字符返回空字符串。
         */
        [[nodiscard]] static auto Canonicalize(std::string_view Protocol)
            -> std::string;

        /**
         * @brief 在当前状态中查找协议名对应的 builder。
         * @param Protocol 调用期间借用的协议名。
         * @return 借用的内部 builder 指针；名称无效或未注册时为空。
         * @note 指针有效期不超过注册表及其对应元素的有效期。
         */
        [[nodiscard]] auto Find(std::string_view Protocol) const
            -> const CandidateBuilder*;

        /** @brief 当前构建阶段的候选和载体注册状态。 */
        BuilderState State_;
    };

} // namespace Prism::Composition::Recognition
