/**
 * @file Profile.hpp
 * @brief Prism 识别 Profile 的编译编排与只读查询。
 */

#pragma once

#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Runtime/Recognition/Candidate/Candidate.hpp>
#include <Prism/Runtime/Recognition/Candidate/Handle.hpp>
#include <Prism/Runtime/Recognition/FastClassifier.hpp>
#include <Prism/Runtime/Recognition/Profile/DecisionTable.hpp>
#include <Prism/Runtime/Recognition/Profile/Routes.hpp>
#include <Prism/Runtime/Recognition/Profile/Types.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Recognition
{

    class Profile;
    /** @brief 不可变识别 Profile 的共享 owner。 */
    using SharedProfile = std::shared_ptr<const Profile>;

    /**
     * @struct ProfileModel
     * @brief Profile 构造所需的已编译值状态。
     * @details 候选、决策表和路由索引在构造完成后只读发布。
     */
    struct ProfileModel
    {
        /** @brief 识别模式。 */
        RecognitionMode Mode{RecognitionMode::Configured};
        /** @brief 配置指定的候选编号。 */
        CandidateId ConfiguredCandidate{InvalidCandidate};
        /** @brief 识别预算。 */
        RecognitionBudget Budget{};
        /** @brief 持有候选的共享 owner。 */
        SharedCandidateStore Candidates{};
        /** @brief 已构造的首字节决策表。 */
        DecisionTable Decision;
        /** @brief 已构造的 SNI 路由索引。 */
        ProfileRouteIndex Routes;
        /** @brief 已编译的 L1 同步协议分类器。 */
        FastClassifier Classifier;
    };

    namespace ProfileSupport
    {
        /**
         * @brief 根据候选构造并发布首字节决策表。
         * @param Candidates 调用期间借用的候选列表。
         * @param[in,out] Decision 尚未发布的决策表；不清除已有内容，失败时可能已部分更新。
         * @return 成功发布时为空，否则返回构造错误；已发布的表会拒绝修改或再次发布。
         * @note 候选首字节集合复制所需的分配异常向调用方传播。
         */
        [[nodiscard]] auto BuildDecisionTable(const std::vector<CandidateSpec>& Candidates,
            DecisionTable& Decision)
            -> std::optional<ProfileError>;
    } // namespace ProfileSupport

    /**
     * @class Profile
     * @brief 已编译且不可变的识别 Profile。
     * @details 在线调用只读取已发布 owner。
     */
    class Profile : public std::enable_shared_from_this<Profile>
    {
    public:
        /**
         * @brief 禁止复制 Profile。
         * @param 1 被禁止复制的 Profile。
         */
        Profile(const Profile&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的 Profile。
         * @return 此操作已禁用。
         */
        auto operator=(const Profile&) -> Profile& = delete;

        /**
         * @brief 禁止移动 Profile。
         * @param 1 被禁止移动的 Profile。
         */
        Profile(Profile&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的 Profile。
         * @return 此操作已禁用。
         */
        auto operator=(Profile&&) -> Profile& = delete;

        /** @brief 释放本 Profile 持有的共享状态。 */
        ~Profile() = default;

        /**
         * @brief 编译并验证 Profile。
         * @param Spec 按值接收的启动配置。
         * @return 成功时返回不可变 Profile，校验或索引构造失败时返回 ProfileError。
         * @note 分配等未捕获异常会传播给调用方。
         */
        [[nodiscard]] static auto Compile(ProfileSpec Spec)
            -> std::expected<SharedProfile, ProfileError>;

        /**
         * @brief 查询识别模式。
         * @return 编译时保存的模式。
         */
        [[nodiscard]] auto Mode() const noexcept
            -> RecognitionMode
        {
            return Mode_;
        }

        /**
         * @brief 查询配置指定的候选。
         * @return 编译时保存的候选编号；未指定时为 InvalidCandidate。
         */
        [[nodiscard]] auto ConfiguredCandidate() const noexcept
            -> CandidateId
        {
            return ConfiguredCandidate_;
        }

        /**
         * @brief 查询识别预算。
         * @return 编译时保存的预算副本。
         */
        [[nodiscard]] auto Budget() const noexcept
            -> RecognitionBudget
        {
            return Budget_;
        }

        /**
         * @brief 查询候选数量。
         * @return 已发布的候选数量；没有候选存储时返回零。
         */
        [[nodiscard]] auto CandidateCount() const noexcept
            -> std::size_t
        {
            if (Candidates_)
            {
                return Candidates_->Size();
            }
            return 0;
        }

        /**
         * @brief 查询是否包含 TLS 候选。
         * @return 存在 TLS 载体类别或 TLS 协议候选时为 true，否则为 false。
         */
        [[nodiscard]] auto HasTlsCandidate() const noexcept
            -> bool;

        /**
         * @brief 按稳定 tier/priority 顺序查询候选编号。
         * @param Index 从零开始的位置。
         * @return 对应编号；候选存储为空或位置越界时为 InvalidCandidate。
         */
        [[nodiscard]] auto CandidateIdAt(std::size_t Index) const noexcept
            -> CandidateId
        {
            if (!Candidates_ || Index >= Candidates_->Size())
            {
                return InvalidCandidate;
            }
            return Candidates_->Values()[Index].Id;
        }

        /**
         * @brief 按身份查询候选名称。
         * @param Id 候选身份。
         * @return 候选名称的副本；未找到时返回空字符串。
         * @note 复制名称的分配异常向调用方传播。
         */
        [[nodiscard]] auto CandidateName(CandidateId Id) const
            -> std::string;

        /**
         * @brief 按身份查询候选的协议类型。
         * @param Id 候选身份。
         * @return 协议类型；未找到时返回 Unknown。
         */
        [[nodiscard]] auto CandidateProtocol(CandidateId Id) const noexcept
            -> Prism::Contract::ProtocolType;

        /**
         * @brief 查询指定首字节的候选。
         * @param FirstByte 输入首字节。
         * @return 索引候选与 fallback 候选并集的位图副本。
         */
        [[nodiscard]] auto LookupCandidates(std::uint8_t FirstByte) const noexcept
            -> CandidateBitmap
        {
            return Decision_.Lookup(FirstByte);
        }

        /**
         * @brief 查询 fallback 候选。
         * @return fallback 候选位图的副本。
         */
        [[nodiscard]] auto FallbackCandidates() const noexcept
            -> CandidateBitmap
        {
            return Decision_.Fallback();
        }

        /**
         * @brief 查询去除 fallback 后的首字节候选。
         * @param FirstByte 输入首字节。
         * @return 索引结果去除所有 fallback 位后的位图副本。
         * @note TLS 候选可以使用隐式首字节索引。
         */
        [[nodiscard]] auto IndexedCandidates(std::uint8_t FirstByte) const noexcept
            -> CandidateBitmap;

        /**
         * @brief 查询决策表是否已发布。
         * @return 已发布时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDecisionSealed() const noexcept
            -> bool
        {
            return Decision_.IsSealed();
        }

        /**
         * @brief 按编号创建候选访问句柄。
         * @param Id 要查询的候选编号。
         * @return 持有候选存储的句柄；编号未找到时句柄无效。
         */
        [[nodiscard]] auto FindCandidate(CandidateId Id) const
            -> CandidateHandle
        {
            return CandidateHandle(Candidates_, Id);
        }

        /**
         * @brief 按编号零开销借用候选规范指针。
         * @param Id 要查询的候选编号。
         * @return 找到时返回借用指针，否则为空；有效期不超过本 Profile。
         */
        [[nodiscard]] auto FindCandidateRaw(CandidateId Id) const noexcept
            -> const CandidateSpec*
        {
            if (!Candidates_)
            {
                return nullptr;
            }
            return Candidates_->Find(Id);
        }

        /**
         * @brief 借用已排序候选列表。
         * @return 候选只读视图；无存储时为空。
         */
        [[nodiscard]] auto CandidateSpecs() const noexcept
            -> std::span<const CandidateSpec>
        {
            if (!Candidates_)
            {
                return {};
            }
            return Candidates_->Values();
        }

        /**
         * @brief 查询 SNI 路由。
         * @param Sni 调用期间借用的客户端 SNI。
         * @return 精确或最长单标签通配匹配的编号；无匹配时使用默认候选，均无则返回空值。
         * @note 规范化 SNI 的分配异常向调用方传播。
         */
        [[nodiscard]] auto LookupRoute(std::string_view Sni) const
            -> std::optional<CandidateId>
        {
            return ProfileSupport::LookupRoute(Routes_, Sni);
        }

        /**
         * @brief 查询精确路由数量。
         * @return 精确路由条目数。
         */
        [[nodiscard]] auto ExactRouteCount() const noexcept
            -> std::size_t
        {
            return Routes_.Exact.size();
        }

        /**
         * @brief 查询通配路由数量。
         * @return 通配路由条目数。
         */
        [[nodiscard]] auto WildcardRouteCount() const noexcept
            -> std::size_t
        {
            return Routes_.Wildcards.size();
        }

        /**
         * @brief 零分配同步执行协议分类与同步认证准备。
         * @param Data 调用期间借用的首包字节视图。
         * @return 同步分类结论。
         */
        [[nodiscard]] auto ClassifySync(std::span<const std::byte> Data) const noexcept
            -> FastVerdict
        {
            return Classifier_.ClassifySync(*this, Data);
        }

        /**
         * @brief 带跨轮淘汰状态的零分配同步协议分类。
         * @param Data 调用期间借用的首包字节视图。
         * @param[in,out] State 跨多轮 NeedMore 复用的淘汰位图与试探计数。
         * @return 同步分类结论。
         */
        [[nodiscard]] auto ClassifySync(std::span<const std::byte> Data,
            FastClassifyState& State) const noexcept
            -> FastVerdict
        {
            return Classifier_.ClassifySync(*this, Data, State);
        }

        /**
         * @brief 借用已编译的 L1 同步协议分类器。
         * @return 分类器常量引用，有效期不超过本 Profile。
         */
        [[nodiscard]] auto Classifier() const noexcept
            -> const FastClassifier&
        {
            return Classifier_;
        }

        /**
         * @brief 查询是否配置了路由或默认候选。
         * @return 存在精确路由、通配路由或默认候选时为 true，否则为 false。
         */
        [[nodiscard]] auto HasRoutes() const noexcept
            -> bool
        {
            return !Routes_.Exact.empty() || !Routes_.Wildcards.empty() ||
                Routes_.DefaultCandidate != InvalidCandidate;
        }

    private:
        /**
         * @brief 按值接管编译后的 Profile 状态。
         * @param Data 候选存储、决策表和路由等已编译值。
         */
        explicit Profile(ProfileModel Data);

        /** @brief 已发布的识别模式。 */
        RecognitionMode Mode_{RecognitionMode::Configured};
        /** @brief 配置指定的候选编号。 */
        CandidateId ConfiguredCandidate_{InvalidCandidate};
        /** @brief 已发布的识别预算。 */
        RecognitionBudget Budget_{};
        /** @brief 持有候选数据的共享 owner。 */
        SharedCandidateStore Candidates_{};
        /** @brief 已发布的首字节决策表。 */
        DecisionTable Decision_{};
        /** @brief 已发布的 SNI 路由索引。 */
        ProfileRouteIndex Routes_{};
        /** @brief 已发布的 L1 同步协议分类器。 */
        FastClassifier Classifier_{};
    };

    /**
     * @brief 内层协议的不可变识别规格及接入工厂。
     * @details 分派器共享持有此绑定。
     */
    struct InnerProtocolBinding final
    {
        /** @brief 内层候选的识别规格。 */
        CandidateSpec Spec;
        /** @brief 胜出后接管入站载体的协议工厂。 */
        std::shared_ptr<Prism::Contract::StreamFactory> Accept;
    };

    /**
     * @brief 为已解包的载体构造内层协议分派器。
     * @param Candidates 按值接收的候选及其协议接入工厂，分派器共享持有其所有权。
     * @return 可多次发起连接接入的共享工厂；调用者须持有至每次 Accept 协程完成。
     * @details 按已接受候选的优先级选择胜者。
     * @note 最高优先级并列时拒绝；预读字节和终态随载体交给胜出工厂，代次状态和准备结果保持同源。
     *       取消效果取决于在途异步操作；拒绝时由 InboundAdmission 尝试退休载体，未完成时保留 owner。
     *       调用方遵守入站载体的执行域约束；成功后的数据面由实际 owner 关闭。
     */
    [[nodiscard]] auto MakeInnerProtocolDispatch(
        std::vector<std::shared_ptr<const InnerProtocolBinding>> Candidates)
        -> std::shared_ptr<Prism::Contract::StreamFactory>;
} // namespace Prism::Recognition
