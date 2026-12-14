/**
 * @file FastClassifier.hpp
 * @brief L1 驻留零分配纳秒级同步协议分类器与 SIMD/SWAR 门控。
 */

#pragma once

#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Runtime/Recognition/Candidate/Candidate.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace Prism::Recognition
{
    class Profile;

    /** @brief 同步快速分类结论。 */
    enum class FastDecision : std::uint8_t
    {
        /** @brief 已同步唯一确定胜出候选。 */
        Accepted,
        /** @brief 首包字节不足，需继续读取。 */
        NeedMore,
        /** @brief 已排除全部候选。 */
        NoMatch,
        /** @brief 存在同优先级不可消解歧义。 */
        Ambiguous,
        /** @brief 超出同步快路径预算。 */
        BudgetExceeded,
        /** @brief 需要回退通用异步路径（如跨记录 TLS 或异步 Prepare）。 */
        FallbackToAsync,
    };

    /**
     * @struct FastClassifyState
     * @brief 跨多轮 NeedMore 增量分类复用的有状态过滤掩码与密码学计数。
     * @details 消除分片慢连接下的重复候选试探与预算重置放大。
     */
    struct FastClassifyState final
    {
        /** @brief 已在早先轮次明确拒绝的候选槽位位图。 */
        std::uint64_t RejectedMask{0};
        /** @brief 跨轮累计消耗的不透明密码学试探次数。 */
        std::uint16_t CumulativeCryptoTrials{0};
    };

    /**
     * @struct FastVerdict
     * @brief 同步零分配分类输出。
     * @details ClientHello 视图借用输入字节缓冲。
     */
    struct FastVerdict final
    {
        /** @brief 分类结论。 */
        FastDecision Decision{FastDecision::NoMatch};
        /** @brief Accepted 时的胜出候选编号。 */
        CandidateId Winner{InvalidCandidate};
        /** @brief NeedMore 时建议继续读取的总字节数。 */
        std::size_t RequiredBytes{1};
        /** @brief 本次同步试探消耗的密码学试探次数。 */
        std::uint16_t CryptoTrials{0};
        /** @brief 可选的已准备状态，供提交阶段免重复解析。 */
        std::shared_ptr<const void> PreparedState{};
        /** @brief 可选的类型化入站认证状态，供协议握手复用。 */
        std::shared_ptr<const Prism::Contract::PreparedIngress> PreparedIngress{};
        /** @brief 是否附带有效零拷贝 ClientHello 视图。 */
        bool HasClientHello{false};
        /** @brief TLS 首包的单遍零拷贝解析视图（仅 HasClientHello 为真时有效）。 */
        ClientHelloView ClientHello;
    };

    /**
     * @brief SWAR 极速校验 HTTP/1.1 请求方法前缀或 HTTP/2 魔数。
     * @param Data 调用期间借用的首包字节。
     * @return 符合方法前缀返回 Structural，前缀过短返回 NeedMore，不匹配返回 Rejected。
     */
    [[nodiscard]] auto MatchHttpPrefixFast(std::span<const std::byte> Data) noexcept
        -> MatchState;

    /**
     * @brief 极速校验 SOCKS5 RFC 1928 Greeting 结构。
     * @param Data 调用期间借用的首包字节。
     * @return 结构完整返回 Structural，字节不足返回 NeedMore，格式非法返回 Rejected。
     */
    [[nodiscard]] auto MatchSocks5GreetingFast(std::span<const std::byte> Data) noexcept
        -> MatchState;

    /**
     * @brief SIMD/SWAR 极速校验 Trojan 56 字节小写十六进制凭据及 CRLF。
     * @param Data 调用期间借用的首包字节。
     * @return 前 58 字节完全合法返回 Structural，合法前缀不足返回 NeedMore，否则返回 Rejected。
     */
    [[nodiscard]] auto MatchTrojanHex56CrLfFast(std::span<const std::byte> Data) noexcept
        -> MatchState;

    /**
     * @brief 极速校验 TLS Handshake ClientHello 记录头前缀。
     * @param Data 调用期间借用的首包字节。
     * @return 符合记录头与 ClientHello 类型返回 Structural，不足返回 NeedMore，否则返回 Rejected。
     */
    [[nodiscard]] auto MatchTlsRecordFast(std::span<const std::byte> Data) noexcept
        -> MatchState;

    /**
     * @class FastClassifier
     * @brief 编译期冻结的 L1 驻留同步协议分类器。
     * @details 编译后只读，可跨线程并发调用。
     */
    class FastClassifier final
    {
    public:
        /** @brief 构造空分类器。 */
        FastClassifier() noexcept = default;

        /**
         * @brief 从已排序候选列表编译 L1 分类表。
         * @param Mode 本次 Profile 的识别模式。
         * @param Candidates 已按 Tier/Priority 排序的候选切片。
         * @param HasRoutes 是否启用了 SNI 路由。
         */
        auto Compile(RecognitionMode Mode, std::span<const CandidateSpec> Candidates,
            bool HasRoutes) noexcept
            -> void;

        /**
         * @brief 查询分类器是否已编译就绪。
         * @return 已编译且包含候选时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsCompiled() const noexcept
            -> bool
        {
            return Compiled_;
        }

        /**
         * @brief 读取所有不透明回落候选的最小字节边界。
         * @return 存在不透明候选时返回最小边界，否则返回零。
         */
        [[nodiscard]] auto MinOpaqueBytes() const noexcept
            -> std::size_t
        {
            return MinOpaqueBytes_;
        }

        /**
         * @brief 零分配同步执行协议分类、SNI 路由与同步认证准备。
         * @param ProfileRef 调用期间借用的所属已编译 Profile。
         * @param Data 调用期间借用的首包字节视图。
         * @return 同步分类结论；遇到多记录 TLS 或异步候选时返回 FallbackToAsync。
         */
        [[nodiscard]] auto ClassifySync(const Profile& ProfileRef,
            std::span<const std::byte> Data) const noexcept
            -> FastVerdict;

        /**
         * @brief 带跨轮淘汰掩码与累计试探预算的零分配同步协议分类。
         * @param ProfileRef 调用期间借用的所属已编译 Profile。
         * @param Data 调用期间借用的首包字节视图。
         * @param[in,out] State 跨多轮 NeedMore 持久化的淘汰位图与密码学计数。
         * @return 同步分类结论；遇到多记录 TLS 或异步候选时返回 FallbackToAsync。
         */
        [[nodiscard]] auto ClassifySync(const Profile& ProfileRef,
            std::span<const std::byte> Data, FastClassifyState& State) const noexcept
            -> FastVerdict;

    private:
        /** @brief 单轮同步分类内部共享的探测输入与累计状态。 */
        struct ClassifyStage final
        {
            const Profile& ProfileRef;
            std::span<const std::byte> Data;
            FastClassifyState& State;
            FastVerdict& Verdict;
            std::uint64_t ActiveMask{0U};
            std::uint64_t StructuralMask{0U};
            std::size_t StructuralCount{0U};
            std::size_t NeedMoreCount{0U};
            std::size_t MinNeedBytes{0U};
        };

        /** @brief 解析首包 TLS ClientHello 并按 SNI 路由收窄激活掩码。 */
        [[nodiscard]] auto TryRouteTlsHello(ClassifyStage& Stage) const noexcept
            -> bool;

        /** @brief 对激活槽位执行结构检查并统计 NeedMore 边界。 */
        auto InspectActiveCandidates(ClassifyStage& Stage, const ProbeSnapshot& Snapshot) const noexcept
            -> void;

        /** @brief 对通过结构检查的候选执行同步准备并裁决胜出者。 */
        auto PrepareAndSelectWinner(ClassifyStage& Stage, const ProbeSnapshot& Snapshot) const noexcept
            -> void;

        /** @brief 候选属性位标志。 */
        static constexpr std::uint8_t FlagCleartext = 1U << 0U;
        static constexpr std::uint8_t FlagOpaque = 1U << 1U;
        static constexpr std::uint8_t FlagTlsCarrier = 1U << 2U;
        static constexpr std::uint8_t FlagRequiresAuth = 1U << 3U;
        static constexpr std::uint8_t FlagHasPrepare = 1U << 4U;
        static constexpr std::uint8_t FlagHasSyncPrepare = 1U << 5U;
        static constexpr std::uint8_t FlagInspectSatisfiesPrepare = 1U << 6U;

        /** @brief 编译后的识别模式。 */
        RecognitionMode Mode_{RecognitionMode::Configured};
        /** @brief 按首字节预编译的 64 槽位掩码（按 Tier/Priority 序排列，适配 <=64 候选热路径）。 */
        std::array<std::uint64_t, 256> FirstByteSlotMask_{};
        /** @brief 按槽位顺序存储的候选编号。 */
        std::array<CandidateId, CandidateBitmap::Capacity> OrderedIds_{};
        /** @brief 按候选编号反查编译槽位；未登记为 255。 */
        std::array<std::uint8_t, CandidateBitmap::Capacity> SlotById_{};
        /** @brief 按槽位索引的优先级表。 */
        std::array<std::uint16_t, CandidateBitmap::Capacity> PriorityBySlot_{};
        /** @brief 按槽位索引的最小字节边界表。 */
        std::array<std::uint32_t, CandidateBitmap::Capacity> MinBytesBySlot_{};
        /** @brief 按槽位索引的属性位标志表。 */
        std::array<std::uint8_t, CandidateBitmap::Capacity> FlagsBySlot_{};
        /** @brief 全部 TLS 候选对应的 64 位槽位掩码。 */
        std::uint64_t TlsSlotMask_{0};
        /** @brief 全部不透明候选对应的 64 位槽位掩码。 */
        std::uint64_t OpaqueSlotMask_{0};
        /** @brief 已编译候选数量。 */
        std::uint8_t CandidateCount_{0};
        /** @brief 所有不透明候选中的最小字节边界。 */
        std::uint32_t MinOpaqueBytes_{0};
        /** @brief 是否启用了 SNI 路由。 */
        bool HasRoutes_{false};
        /** @brief 是否包含 TLS 候选。 */
        bool HasTls_{false};
        /** @brief 是否已编译完成。 */
        bool Compiled_{false};
    };

} // namespace Prism::Recognition
