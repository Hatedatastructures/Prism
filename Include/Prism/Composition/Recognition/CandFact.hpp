/**
 * @file CandFact.hpp
 * @brief Composition 层的协议候选与接入工厂。
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <Prism/Protocols/Anytls/Ingress.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Composition/Recognition/CandModel.hpp>
#include <Prism/Composition/Recognition/TunnCand.hpp>
#include <Prism/Composition/Provider/BoundCat.hpp>
#include <Prism/Composition/Provider/MuxProv.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>
#include <Prism/Runtime/Recognition/Candidate.hpp>
#include <Prism/Protocols/Http1/Ingress.hpp>
#include <Prism/Protocols/Http1/Binding.hpp>
#include <Prism/Protocols/Shadowsocks2022/Ss2022.hpp>
#include <Prism/Protocols/Shadowsocks2022/Binding.hpp>
#include <Prism/Protocols/Socks5/Binding.hpp>
#include <Prism/Protocols/Socks5/Types.hpp>
#include <Prism/Protocols/Trojan/ReqCodec.hpp>
#include <Prism/Protocols/Trojan/Types.hpp>
#include <Prism/Protocols/Vless/ReqCodec.hpp>
#include <Prism/Protocols/Vless/Types.hpp>
#include <Prism/Protocols/Vmess/ReqCodec.hpp>
#include <Prism/Protocols/Vmess/Types.hpp>

namespace Prism::Composition::Recognition
{

    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    /**
     * @brief 监听前的候选构造材料；协议 binding 与 BoundCat 负责取消、排空和最终关闭。
     * @details 共享协议 owner，不复制认证材料。
     */
    struct ProviderCandidateInputs final
    {
        /** @brief 已绑定的协议 owner。 */
        Prism::Composition::Provider::BoundInstance Owner;
        /** @brief 已绑定的共享 mux root。 */
        std::vector<Prism::Composition::Provider::BoundMux> Muxes;
    };

    namespace configured_detail
    {
        /**
         * @brief 按绑定标识查找已绑定的多路复用根。
         * @param BindingId 调用期间借用的绑定标识。
         * @param Muxes 调用期间借用的多路复用绑定集合。
         * @return 找到时返回绑定副本；标识为空或未找到时返回空值。
         */
        [[nodiscard]] auto MuxForBinding(const std::string_view BindingId,
                                         const std::vector<Prism::Composition::Provider::BoundMux>& Muxes)
            -> std::optional<Prism::Composition::Provider::BoundMux>;
    }

    /**
     * @class CandFact
     * @brief 创建标准协议候选及 winner-only handler resolver
     * @details 会话仅在候选胜出后使用接入器。
     */
    class CandFact
    {
        /**
         * @brief 同步将提供者和候选元数据投影为拥有型绑定。
         * @tparam T 具体提供者的共享指针类型。
         * @param Options 按值移交的候选元数据。
         * @param Owner 调用期间借用的提供者共享指针。
         * @param Mux 调用期间借用的可选多路复用根绑定。
         * @return 成功返回候选绑定；提供者为空、不支持或无法投影时返回空值。
         */
        template <typename T>
        [[nodiscard]] static auto
        ProjectProvider(CandidateOptions Options, const T& Owner,
                        const std::optional<Prism::Composition::Provider::BoundMux>& Mux)
            -> std::optional<CandidateBinding>;

        /**
         * @brief 用已绑定材料检查 SS2022 候选的预读数据。
         * @param Binding 调用期间借用的非空协议绑定。
         * @param Context 按值接收的候选和预读快照。
         * @return 返回接纳、需要更多数据或不匹配的准备结果。
         */
        static auto PrepareBoundSs(const std::shared_ptr<Prism::Shadowsocks2022::Binding>& Binding,
                                   Core::PrepareContext Context)
            -> Core::PrepareResult;

        /**
         * @brief 检查 HTTP 候选的预读数据。
         * @param Context 按值接收的候选和预读快照。
         * @return 等待后返回接纳、需要更多数据或不匹配的准备结果。
         */
        static auto PrepareHttp(Core::PrepareContext Context)
            -> Net::awaitable<Core::PrepareResult>;

    public:
        /**
         * @brief 构造 HTTP 明文识别候选并持有接入绑定。
         * @param Options 按值接收的候选元数据。
         * @param Factory 按值接收的 HTTP 绑定。
         * @return 包含识别规则和绑定的候选。
         */
        [[nodiscard]] static auto MakeHttp(CandidateOptions Options,
                                           std::shared_ptr<Prism::Http11::Binding> Factory)
            -> CandidateBinding;

        /**
         * @brief 冷路径接收真实绑定；候选仅检查 wire，winner 消费同一 factory。
         * @param Options 按值接收的候选元数据。
         * @param Binding 按值接收的 SOCKS5 绑定。
         * @return 包含识别规则和绑定的候选。
         */
        [[nodiscard]] static auto MakeSocks5(CandidateOptions Options,
                                             std::shared_ptr<Prism::Socks5::Binding> Binding)
            -> CandidateBinding;

        /**
         * @brief 只使用实际绑定中的多账户 key；检查不调用认证器或取得任何 lease。
         * @param Options 按值接收的候选元数据。
         * @param Binding 按值接收的 SS2022 绑定。
         * @return 包含识别规则和绑定的候选。
         */
        [[nodiscard]] static auto MakeSs2022(CandidateOptions Options,
                                             std::shared_ptr<Prism::Shadowsocks2022::Binding> Binding)
            -> CandidateBinding;

        /**
         * @brief 从冻结的 VLESS binding 构造拥有接入器的候选。
         * @param Options 按值接收的候选元数据。
         * @param Owner 共享的协议 binding。
         * @param Mux 可选的共享 mux root。
         * @return 成功返回候选；owner、材料或接入器不可用时返回空值。
         * @note 构造为同步冷路径；后续接入在入站执行器运行，取消、半关闭和关闭由协议或 root owner 负责。
         */
        [[nodiscard]] static auto MakeVless(CandidateOptions Options,
                                            std::shared_ptr<const Prism::Vless::Binding> Owner,
                                            std::optional<Prism::Composition::Provider::BoundMux> Mux)
            -> std::optional<CandidateBinding>;

        /**
         * @brief 从已经冻结的 Trojan binding 构造 recognition owner。
         * @param Options 按值接收的候选元数据。
         * @param Owner 共享的协议绑定。
         * @param Mux 可选的共享多路复用根。
         * @return 成功返回候选；绑定、材料或接入器不可用时返回空值。
         */
        [[nodiscard]] static auto MakeTrojan(CandidateOptions Options,
                                             std::shared_ptr<const Prism::Trojan::Binding> Owner,
                                             std::optional<Prism::Composition::Provider::BoundMux> Mux)
            -> std::optional<CandidateBinding>;

        /**
         * @brief 从已经冻结的 VMess binding 构造 recognition owner。
         * @param Options 按值接收的候选元数据。
         * @param Owner 共享的协议绑定。
         * @param Mux 可选的共享多路复用根。
         * @return 成功返回候选；绑定、材料或接入器不可用时返回空值。
         */
        [[nodiscard]] static auto MakeVmess(CandidateOptions Options,
                                            std::shared_ptr<const Prism::Vmess::Binding> Owner,
                                            std::optional<Prism::Composition::Provider::BoundMux> Mux)
            -> std::optional<CandidateBinding>;

        /**
         * @brief 根据入口配置构造 AnyTLS 识别候选及接入器。
         * @param Options 按值接收的候选元数据。
         * @param Config 按值接收的入口配置。
         * @return 包含识别规则和接入器的候选。
         */
        [[nodiscard]] static auto MakeAnytls(CandidateOptions Options,
                                             Prism::Anytls::IngressOptions Config = {})
            -> CandidateBinding;

    private:
        /**
         * @brief 从同一个 VLESS binding 投影候选，复制 UUID 并共享认证器。
         * @param Options 按值接收的候选元数据。
         * @param Owner 同步借用的协议绑定共享指针。
         * @param Mux 同步借用的可选多路复用根。
         * @return 成功返回候选；绑定、材料或接入器不可用时返回空值。
         */
        [[nodiscard]] static auto
        ProjectVless(CandidateOptions Options, const std::shared_ptr<const Prism::Vless::Binding>& Owner,
                     const std::optional<Prism::Composition::Provider::BoundMux>& Mux)
            -> std::optional<CandidateBinding>;

        /**
         * @brief Trojan handler 持有原 Binding；认证轨迹不另行复制 password。
         * @param Options 按值接收的候选元数据。
         * @param Owner 同步借用的协议绑定共享指针。
         * @param Mux 同步借用的可选多路复用根。
         * @return 成功返回候选；绑定、材料或接入器不可用时返回空值。
         */
        [[nodiscard]] static auto
        ProjectTrojan(CandidateOptions Options, const std::shared_ptr<const Prism::Trojan::Binding>& Owner,
                      const std::optional<Prism::Composition::Provider::BoundMux>& Mux)
            -> std::optional<CandidateBinding>;

        /**
         * @brief VMess recognition 复用原 credential scope 和 session owner。
         * @param Options 按值接收的候选元数据。
         * @param Owner 同步借用的协议绑定共享指针。
         * @param Mux 同步借用的可选多路复用根。
         * @return 成功返回候选；绑定、材料或接入器不可用时返回空值。
         */
        [[nodiscard]] static auto
        ProjectVmess(CandidateOptions Options, const std::shared_ptr<const Prism::Vmess::Binding>& Owner,
                     const std::optional<Prism::Composition::Provider::BoundMux>& Mux)
            -> std::optional<CandidateBinding>;

    public:
        /**
         * @brief 从唯一 provider material 派生候选，具体协议投影由 Composition 完成。
         * @param Options 按值接管的候选元数据。
         * @param Inputs 同步冷构造期间借用的已绑定材料。
         * @return 支持的 TCP provider 返回 owning binding；空 owner 或非 TCP family 返回空值。
         * @note 不复制 secret/lease，不执行网络 I/O；分配异常直接传播。后续接入在载体
         *       executor 运行，取消、半关闭与最终 Close/Drain 由协议 binding/root owner 执行。
         */
        [[nodiscard]] static auto MakeConfiguredProvider(CandidateOptions Options,
                                                         const ProviderCandidateInputs& Inputs)
            -> std::optional<CandidateBinding>;
    };

} // namespace Prism::Composition::Recognition
