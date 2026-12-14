/**
 * @file Handle.hpp
 * @brief 持有不可变候选 owner 的识别句柄。
 */

#pragma once

#include <Prism/Runtime/Recognition/Candidate/Candidate.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Recognition
{

    class Profile;

    /**
     * @class CandidateHandle
     * @brief 持有候选 owner 的访问句柄。
     * @details 候选访问按 ID 查找。
     */
    class CandidateHandle
    {
    public:
        /** @brief 创建没有候选 owner 的无效句柄。 */
        CandidateHandle() = default;

        /**
         * @brief 查询句柄能否解析到候选。
         * @return 找到候选时为 true，否则为 false。
         */
        [[nodiscard]] auto IsValid() const noexcept
            -> bool
        {
            return Resolve() != nullptr;
        }

        /**
         * @brief 读取句柄保存的候选编号。
         * @return 保存的编号；默认句柄为 InvalidCandidate，无效句柄也可能保留请求的编号。
         */
        [[nodiscard]] auto Id() const noexcept
            -> CandidateId
        {
            return Id_;
        }

        /**
         * @brief 读取候选名称。
         * @return 候选名称的副本；句柄无效时返回空字符串。
         */
        [[nodiscard]] auto Name() const
            -> std::string
        {
            const auto* Candidate = Resolve();
            if (Candidate)
            {
                return Candidate->Name;
            }
            return {};
        }

        /**
         * @brief 读取候选使用的 scheme。
         * @return scheme 的副本；句柄无效时返回空字符串。
         */
        [[nodiscard]] auto Scheme() const
            -> std::string
        {
            const auto* Candidate = Resolve();
            if (Candidate)
            {
                return Candidate->Scheme;
            }
            return {};
        }

        /**
         * @brief 读取候选的载体身份。
         * @return 借用的身份视图；句柄无效时为空，使用期间须保活候选存储。
         */
        [[nodiscard]] auto CarrierId() const noexcept
            -> std::string_view
        {
            const auto* Candidate = Resolve();
            if (Candidate)
            {
                return std::string_view(Candidate->CarrierId);
            }
            return {};
        }

        /**
         * @brief 查询候选是否使用 Native TLS。
         * @return 候选声明使用时为 true；未声明或句柄无效时为 false。
         */
        [[nodiscard]] auto UsesNativeTls() const noexcept
            -> bool
        {
            const auto* Candidate = Resolve();
            return Candidate && Candidate->UsesNativeTls;
        }

        /**
         * @brief 读取候选的协议类型。
         * @return 协议类型；句柄无效时返回 Unknown。
         */
        [[nodiscard]] auto Protocol() const noexcept
            -> Prism::Contract::ProtocolType
        {
            const auto* Candidate = Resolve();
            if (Candidate)
            {
                return Candidate->Protocol;
            }
            return Prism::Contract::ProtocolType::Unknown;
        }

        /**
         * @brief 读取候选类别。
         * @return 候选类别；句柄无效时返回 Cleartext。
         */
        [[nodiscard]] auto Kind() const noexcept
            -> CandidateKind
        {
            const auto* Candidate = Resolve();
            if (Candidate)
            {
                return Candidate->Kind;
            }
            return CandidateKind::Cleartext;
        }

        /**
         * @brief 读取候选在同一层级内的优先级。
         * @return 优先级；句柄无效时返回零。
         */
        [[nodiscard]] auto Priority() const noexcept
            -> std::uint16_t
        {
            const auto* Candidate = Resolve();
            if (Candidate)
            {
                return Candidate->Priority;
            }
            return 0;
        }

        /**
         * @brief 读取候选的排序层级。
         * @return 层级；句柄无效时返回零。
         */
        [[nodiscard]] auto Tier() const noexcept
            -> std::uint8_t
        {
            const auto* Candidate = Resolve();
            if (Candidate)
            {
                return Candidate->Tier;
            }
            return 0;
        }

        /**
         * @brief 读取候选检查所需的最少字节数。
         * @return 最少字节数；句柄无效时返回零。
         */
        [[nodiscard]] auto MinimumBytes() const noexcept
            -> std::size_t
        {
            const auto* Candidate = Resolve();
            if (Candidate)
            {
                return Candidate->MinimumBytes;
            }
            return 0;
        }

        /**
         * @brief 对快照调用候选的结构检查。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 回调返回的匹配状态；句柄无效或未设置回调时为 Rejected。
         * @note 结构匹配不代表完成认证；回调异常向调用方传播。
         */
        [[nodiscard]] auto Inspect(const ProbeSnapshot& Snapshot) const
            -> MatchState
        {
            const auto* Candidate = Resolve();
            if (!Candidate || !Candidate->Inspect)
            {
                return MatchState::Rejected;
            }
            return Candidate->Inspect(Snapshot);
        }

        /**
         * @brief 获取下一个检查边界。
         * @param Snapshot 本次检查的借用快照。
         * @return 候选提示与当前长度按 size_t 加一后的较大值；无提示时使用后者。
         * @note 长度为 size_t 最大值时加一回绕；候选回调异常向调用方传播。
         */
        [[nodiscard]] auto NextBoundary(const ProbeSnapshot& Snapshot) const
            -> std::size_t
        {
            const auto* Candidate = Resolve();
            std::size_t Required{0U};
            if (Candidate)
            {
                if (Candidate->NextBoundary)
                {
                    Required = Candidate->NextBoundary(Snapshot);
                }
            }
            return (std::max)(Snapshot.Size() + 1U, Required);
        }

        /**
         * @brief 查询是否设置异步准备回调。
         * @return 已设置异步准备回调时为 true；未设置或句柄无效时为 false。
         */
        [[nodiscard]] auto HasPrepare() const noexcept
            -> bool
        {
            const auto* Candidate = Resolve();
            return Candidate && static_cast<bool>(Candidate->Prepare);
        }

        /**
         * @brief 查询候选是否声明需要认证准备。
         * @return 声明需要时为 true；未声明或句柄无效时为 false。
         */
        [[nodiscard]] auto RequiresAuthentication() const noexcept
            -> bool
        {
            const auto* Candidate = Resolve();
            return Candidate && Candidate->RequiresAuthentication;
        }

        /**
         * @brief 查询候选是否声明结构检查覆盖准备步骤。
         * @return 声明覆盖时为 true；未声明或句柄无效时为 false。
         * @note 此标志不代替后续入站认证。
         */
        [[nodiscard]] auto InspectSatisfiesPrepare() const noexcept
            -> bool
        {
            const auto* Candidate = Resolve();
            return Candidate && Candidate->InspectSatisfiesPrepare;
        }

        /**
         * @brief 查询候选是否声明按可用窗口推进增量探测。
         * @return 声明启用时为 true；未启用或句柄无效时为 false。
         */
        [[nodiscard]] auto UseAvailableWindow() const noexcept
            -> bool
        {
            const auto* Candidate = Resolve();
            return Candidate && Candidate->UseAvailableWindow;
        }

        /**
         * @brief 查询候选是否支持零协程同步前缀回放提交。
         * @return 声明启用时为 true；未启用或句柄无效时为 false。
         */
        [[nodiscard]] auto DirectReplayCommit() const noexcept
            -> bool
        {
            const auto* Candidate = Resolve();
            return Candidate && Candidate->DirectReplayCommit;
        }

        /**
         * @brief 查询是否设置提交回调。
         * @return 已设置时为 true；未设置或句柄无效时为 false。
         */
        [[nodiscard]] auto HasCommit() const noexcept
            -> bool
        {
            const auto* Candidate = Resolve();
            return Candidate && static_cast<bool>(Candidate->Commit);
        }

        /**
         * @brief 同步调用候选的准备回调。
         * @param Context 调用期间借用的准备输入。
         * @return 回调的准备结果；句柄无效或未设置回调时为空。
         * @note 回调异常向调用方传播。
         */
        [[nodiscard]] auto TrySyncPrepare(const PrepareContext& Context) const
            -> std::optional<PrepareResult>
        {
            const auto* Candidate = Resolve();
            if (!Candidate || !Candidate->SyncPrepare)
            {
                return std::nullopt;
            }
            return Candidate->SyncPrepare(Context);
        }

        /**
         * @brief 创建候选异步准备的等待操作。
         * @param Context 按值接收的准备输入，回调调用前会设置候选编号。
         * @return 等待回调结果；句柄无效或未设置回调时返回对应编号的 NoMatch 结果。
         * @note 等待操作持有候选存储；取消与异常由回调和协程机制处理。
         */
        [[nodiscard]] auto Prepare(PrepareContext Context) const
            -> Net::awaitable<PrepareResult>
        {
            return PrepareOwned(Owner_, Id_, std::move(Context));
        }

        /**
         * @brief 创建候选异步提交的等待操作。
         * @param Context 按值接收的提交输入，回调调用前会设置候选编号。
         * @return 等待回调结果；句柄无效或未设置回调时返回对应编号的 NoMatch 结果。
         * @note 等待操作持有候选存储；取消与异常由回调和协程机制处理。
         *       候选或回调缺失时结果不返还 Context 中的入站载体。
         */
        [[nodiscard]] auto Commit(CommitContext Context) const
            -> Net::awaitable<CommitResult>
        {
            return CommitOwned(Owner_, Id_, std::move(Context));
        }

    private:
        friend class Profile;

        /**
         * @brief 接管候选存储并保存要查询的编号。
         * @param Owner 可空的候选存储共享 owner。
         * @param Id 要解析的候选编号。
         */
        CandidateHandle(SharedCandidateStore Owner, CandidateId Id) : Owner_(std::move(Owner)), Id_(Id)
        {
        }

        /**
         * @brief 持有候选存储并执行准备回调。
         * @param Owner 可空的候选存储共享 owner。
         * @param Id 待准备的候选编号。
         * @param Context 按值接收的准备输入。
         * @return 等待准备结果；候选或回调缺失时返回 NoMatch。
         */
        [[nodiscard]] static auto PrepareOwned(SharedCandidateStore Owner, CandidateId Id,
            PrepareContext Context)
            -> Net::awaitable<PrepareResult>;

        /**
         * @brief 持有候选存储并执行提交回调。
         * @param Owner 可空的候选存储共享 owner。
         * @param Id 待提交的候选编号。
         * @param Context 按值接收的提交输入。
         * @return 等待提交结果；候选或回调缺失时返回 NoMatch。
         */
        [[nodiscard]] static auto CommitOwned(SharedCandidateStore Owner, CandidateId Id,
            CommitContext Context)
            -> Net::awaitable<CommitResult>;

        /**
         * @brief 按身份查找候选。
         * @return 借用的候选指针；owner 为空或未找到时返回空指针。
         */
        [[nodiscard]] auto Resolve() const noexcept
            -> const CandidateSpec*
        {
            if (Owner_)
            {
                return Owner_->Find(Id_);
            }
            return nullptr;
        }

        /** @brief 保活候选数据和回调的共享 owner。 */
        SharedCandidateStore Owner_;
        /** @brief 访问时用于解析候选的编号。 */
        CandidateId Id_{InvalidCandidate};
    };

} // namespace Prism::Recognition
