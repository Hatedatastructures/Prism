/** @file Rules.hpp @brief DNS 域名规则与黑名单引擎接口。 */
#pragma once

#include <Prism/Infra/Deviant.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/DomainName.hpp>

#include <boost/asio/ip/network_v4.hpp>
#include <boost/asio/ip/network_v6.hpp>
#include <boost/unordered/unordered_flat_map.hpp>
#include <boost/unordered/unordered_flat_set.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Network::Dns
{
    /** @brief 域名规则的独立业务终态。 */
    enum class RuleAction : std::uint8_t
    {
        /** @brief 不拦截或改写查询。 */
        Pass,
        /** @brief 阻止查询。 */
        Block,
        /** @brief 返回否定应答。 */
        Negative,
        /** @brief 使用配置的地址改写结果。 */
        Rewrite
    };

    /** @brief 冷装载拥有的规则值；查询只借用，不复制地址或名字。 */
    struct RuleResult final
    {
        /** @brief 匹配后的处理方式。 */
        RuleAction Action{RuleAction::Pass};
        /** @brief 配置的改写地址。 */
        std::vector<boost::asio::ip::address> Addresses;
        /** @brief 可选的 CNAME 目标。 */
        std::optional<DomainName> CnameTarget;
    };

    /** @brief 按值接收的规则引擎冷构造输入。 */
    struct RulesOptions final
    {
        /** @brief 域名地址映射规则。 */
        std::vector<AddressRule> AddressRules;
        /** @brief CNAME 重定向规则。 */
        std::vector<CnameRule> CnameRules;
        /** @brief 文本形式的精确 IP 黑名单。 */
        std::vector<std::string> Blacklist;
        /** @brief 已解析的精确 IP 黑名单。 */
        std::vector<boost::asio::ip::address> BlacklistAddrs;
        /** @brief IPv4 黑名单网段。 */
        std::vector<boost::asio::ip::network_v4> BlacklistV4;
        /** @brief IPv6 黑名单网段。 */
        std::vector<boost::asio::ip::network_v6> BlacklistV6;
    };

    namespace Detail
    {
        /** @brief 冷装载阶段拒绝非法域名或 IP 规则。 */
        class RuleConfigurationError final : public Exception::Deviant
        {
        public:
            /** @brief 构造非法 DNS 规则的配置异常。 */
            RuleConfigurationError();

        protected:
            /**
             * @brief 获取该配置异常的类别名称。
             * @return 静态类别名称 DNS。
             */
            [[nodiscard]] auto TypeName() const noexcept
                -> std::string_view override;
        };
    } // namespace Detail

    /**
     * @brief TLD 优先的域名索引；装载可分配，Search 只遍历原有节点。
     * @details 查询按标签倒序遍历索引。
     */
    class DomainTrie final
    {
    public:
        /** @brief 一个标签 owner；精确与通配规则各自拥有唯一值。 */
        struct Node final
        {
            /** @brief 按域名标签索引并独占的子节点。 */
            boost::unordered_flat_map<std::string, std::unique_ptr<Node>, TransparentStringHash,
                TransparentStringEqual>
                Children;
            /** @brief 此完整域名的可选精确规则。 */
            std::optional<RuleResult> Exact;
            /** @brief 此节点作为父域时的可选通配规则。 */
            std::optional<RuleResult> Wildcard;
        };

        /** @brief 查找结果借用树节点，只在冷冻结索引存活且不再修改期间有效。 */
        struct Hit final
        {
            /** @brief 精确匹配规则的借用指针；未匹配时为空。 */
            const RuleResult* Exact{nullptr};
            /** @brief 最深通配匹配规则的借用指针；未匹配时为空。 */
            const RuleResult* Wild{nullptr};
        };

        /**
         * @brief 冷插入已校验的完整名称。
         * @param Domain 待插入的域名。
         * @return 对应树节点的引用，由本索引拥有。
         */
        auto Insert(const DomainName& Domain)
            -> Node&;

        /**
         * @brief 冷插入通配锚点。
         * @param Parent 通配符的父域名；空值表示根通配符 *。
         * @return 对应树节点的引用，由本索引拥有。
         */
        auto InsertWildcard(const std::optional<DomainName>& Parent)
            -> Node&;

        /**
         * @brief 查找精确规则和最深的通配规则。
         * @param Domain 待匹配域名。
         * @return 借用的匹配结果；对应规则不存在时指针为空。
         */
        [[nodiscard]] auto Search(const DomainName& Domain) const noexcept
            -> Hit;

    private:
        /**
         * @brief 按倒序标签查找或创建域名节点。
         * @param Text 同步借用的已校验域名文本。
         * @return 由本树持有的末节点引用。
         */
        auto Locate(std::string_view Text)
            -> Node&;

        /**
         * @brief 查找或创建父节点下的标签节点。
         * @param[in,out] Parent 保存子节点的父节点。
         * @param Label 同步借用的域名标签。
         * @return 已存在或新建子节点的引用，由父节点持有。
         */
        [[nodiscard]] static auto EnsureChild(Node& Parent, std::string_view Label)
            -> Node&;

        /** @brief 域名倒序索引的根节点。 */
        Node Root_;
    };

    /**
     * @brief 一个冻结 generation 拥有的规则、CNAME 和 IP 黑名单。
     * @details 冷构造完成后不修改索引。
     */
    class RulesEngine final
    {
    public:
        /**
         * @brief 冷装载并校验规则。
         * @param Options 按值接收的域名规则和地址黑名单。
         * @note 非法规则抛项目配置异常。
         */
        explicit RulesEngine(RulesOptions Options = {});

        /**
         * @brief 同步匹配规则，精确匹配优先于通配匹配。
         * @param Domain 待匹配域名。
         * @return 引擎拥有的只读规则；没有匹配时为空，借用期间须保活引擎。
         */
        [[nodiscard]] auto Match(const DomainName& Domain) const noexcept
            -> const RuleResult*;

        /**
         * @brief 同步检查地址黑名单。
         * @param Address 待检查的 IP 地址。
         * @return 匹配精确地址或网段时为 true，否则为 false。
         */
        [[nodiscard]] auto IsBlacklisted(const boost::asio::ip::address& Address) const noexcept
            -> bool;

        /**
         * @brief 读取冷装载的黑名单条目数。
         * @return 精确地址和 IPv4、IPv6 网段的总条目数。
         */
        [[nodiscard]] auto BlacklistSize() const noexcept
            -> std::size_t;

    private:
        /**
         * @brief 根据精确或通配模式取得规则槽，必要时创建。
         * @param Pattern 同步借用的域名模式；非法模式抛配置异常。
         * @return 由引擎索引持有的规则引用。
         */
        [[nodiscard]] auto LocateSlot(std::string_view Pattern)
            -> RuleResult&;

        /**
         * @brief 取得已有规则，空槽时先构造规则。
         * @param[in,out] Rule 要检查或初始化的规则槽。
         * @return 槽中规则的引用，槽销毁或重置后失效。
         */
        [[nodiscard]] static auto EnsureRule(std::optional<RuleResult>& Rule)
            -> RuleResult&;

        /**
         * @brief 判断 IPv6 地址是否匹配网段前缀。
         * @param Network 待匹配的 IPv6 网段。
         * @param Bytes 地址的十六个网络序字节。
         * @return 地址属于网段时为 true，否则为 false。
         */
        [[nodiscard]] static auto MatchesV6(const boost::asio::ip::network_v6& Network,
            const std::array<unsigned char, 16>& Bytes) noexcept
            -> bool;

        /** @brief 预计算掩码后的 IPv4 黑名单网段。 */
        struct V4Prefix final
        {
            std::uint32_t Network{0};
            std::uint32_t Mask{0};
        };

        /** @brief IPv6 地址 16 字节数组哈希。 */
        struct V6BytesHash final
        {
            [[nodiscard]] auto operator()(const std::array<unsigned char, 16>& Value) const noexcept
                -> std::size_t
            {
                std::size_t Hash = 14695981039346656037ULL;
                for (const auto Byte : Value)
                {
                    Hash ^= static_cast<std::size_t>(Byte);
                    Hash *= 1099511628211ULL;
                }
                return Hash;
            }
        };

        /** @brief 保存精确及通配域名规则的索引。 */
        DomainTrie Trie_;
        /** @brief 黑名单中的精确 IPv4 地址哈希集合。 */
        boost::unordered_flat_set<std::uint32_t> BlacklistV4_;
        /** @brief 黑名单中的精确 IPv6 地址哈希集合。 */
        boost::unordered_flat_set<std::array<unsigned char, 16>, V6BytesHash> BlacklistV6_;
        /** @brief 黑名单中的预计算 IPv4 网段。 */
        std::vector<V4Prefix> NetsV4_;
        /** @brief 黑名单中的 IPv6 网段。 */
        std::vector<boost::asio::ip::network_v6> NetsV6_;
    };
} // namespace Prism::Network::Dns
