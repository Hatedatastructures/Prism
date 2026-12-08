/**
 * @file TlsModel.hpp
 * @brief TLS 传输 选择元数据、匹配规则与接入回调类型。
 */

#pragma once

#include <Prism/Application/Composition/ProtocolCatalog.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Composition::Recognition
{

    namespace Net = boost::asio;
    namespace Core = Prism::Recognition;

    /** @brief 具体载体的服务端接入回调。 */
    using CarrierAcceptFn =
        std::function<Net::awaitable<Core::TransportAcceptResult>(Core::CarrierAcceptInput)>;

    /** @brief 接收已准备载体输入的服务端接入回调。 */
    using CarrierAcceptPreparedFn =
        std::function<Net::awaitable<Core::TransportAcceptResult>(Core::CarrierAcceptPreparedInput)>;

    /** @brief 可用于 TLS 候选的载体类型。 */
    using TlsCarrier = Prism::Composition::Protocol::CarrierKind;

    /**
     * @struct TlsCandidateOptions
     * @brief TLS 传输 候选筛选与提交参数。
     */
    struct TlsCandidateOptions
    {
        /** @brief 候选的运行时标识。 */
        Core::CandidateId Id{Core::InvalidCandidate};
        /** @brief 候选名称。 */
        std::string Name;
        /** @brief 选择载体使用的 scheme。 */
        std::string Scheme;
        /** @brief 候选的服务端名称匹配条件。 */
        std::vector<std::string> ServerNames;
        /** @brief 候选的 ALPN 匹配条件。 */
        std::vector<std::string> Alpn;
        /** @brief 是否作为回落候选。 */
        bool Fallback{false};
        /** @brief 候选使用的载体类型。 */
        TlsCarrier Carrier{TlsCarrier::Native};
        /** @brief 此绑定的真实 Native SSL_CTX 在 传输 调用期间保活。 */
        bool HasNativeTlsContext{false};
    };

    /**
     * @struct TlsMatchPolicy
     * @brief 冷路径创建并由 binding 和 Inspect 共享的不可变 ClientHello 匹配规则。
     */
    struct TlsMatchPolicy final
    {
        /** @brief 允许匹配的服务端名称。 */
        std::vector<std::string> ServerNames;
        /** @brief 允许匹配的 ALPN；空集合表示不限制。 */
        std::vector<std::string> Alpn;
        /** @brief 是否作为回落候选。 */
        bool Fallback{false};
        /** @brief 只表示 ECH 扩展语法交给实际 TLS/wire owner 判断。 */
        bool PassesEchExtension{false};
        /** @brief 实际使用 Native SSL_CTX；SNI/ALPN 延至握手结果核验。 */
        bool HasNativeTlsContext{false};
    };

    /**
     * @struct TlsCandidateBinding
     * @brief TLS 传输 Runtime 候选。
     */
    struct TlsCandidateBinding
    {
        /** @brief 发布到运行时的候选说明和回调。 */
        Core::CandidateSpec Spec;
        /** @brief 此候选对应的载体 scheme。 */
        std::string Scheme;

        /**
         * @brief 按当前规则检查 ClientHello 特征。
         * @param Features 调用期间借用的解析结果。
         * @return 规则匹配时返回 Structural；规则缺失或不匹配时返回 Rejected。
         */
        [[nodiscard]] auto Inspect(const Core::ClientHelloFeatures& Features) const
            -> Core::MatchState;

    private:
        friend class TlsFactory;

        /** @brief 供同步匹配使用的共享只读规则。 */
        std::shared_ptr<const TlsMatchPolicy> MatchPolicy_;
    };

    namespace detail
    {

        /**
         * @brief 将 ASCII 大写转为小写并移除尾部的点。
         * @param Value 调用期间借用的名称。
         * @return 规范化后的名称副本。
         */
        [[nodiscard]] auto Normalize(std::string_view Value)
            -> std::string;

        /**
         * @brief 按精确名称或单标签通配符匹配服务端名称。
         * @param ServerName 调用期间借用的服务端名称。
         * @param Patterns 调用期间借用的匹配模式。
         * @return 至少一个模式匹配时返回 true，否则返回 false。
         */
        [[nodiscard]] auto MatchesServerName(std::string_view ServerName,
            const std::vector<std::string>& Patterns)
            -> bool;

        /**
         * @brief 匹配客户端提供的 ALPN 与预期列表。
         * @param Offered 调用期间借用的客户端协议列表。
         * @param Expected 调用期间借用的预期协议列表。
         * @return 预期列表为空或存在共同协议时返回 true，否则返回 false。
         */
        [[nodiscard]] auto MatchesAlpn(const std::vector<std::string>& Offered,
            const std::vector<std::string>& Expected)
            -> bool;

        /**
         * @brief 零分配检查单遍解析产出的 ClientHelloView。
         * @param View 调用期间借用的零拷贝 ClientHello 视图。
         * @param Policy 调用期间借用的匹配规则。
         * @return 满足规则时返回 Structural，否则返回 Rejected。
         */
        [[nodiscard]] auto InspectView(const Core::ClientHelloView& View,
            const TlsMatchPolicy& Policy) noexcept
            -> Core::MatchState;

        /**
         * @brief 根据 ECH、服务端名称和 ALPN 规则检查 ClientHello。
         * @param Features 调用期间借用的解析结果。
         * @param Policy 调用期间借用的匹配规则。
         * @return 满足规则时返回 Structural，否则返回 Rejected。
         */
        [[nodiscard]] auto InspectFeatures(const Core::ClientHelloFeatures& Features,
            const TlsMatchPolicy& Policy)
            -> Core::MatchState;

    } // namespace detail

} // namespace Prism::Composition::Recognition
