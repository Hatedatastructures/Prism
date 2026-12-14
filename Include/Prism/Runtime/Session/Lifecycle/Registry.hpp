/**
 * @file Registry.hpp
 * @brief 会话注册、取消与异步排空注册表。
 */

#pragma once

#include <Prism/Contracts/Plane/StreamCatalog.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>
#include <Prism/Runtime/Session/Registry/Info.hpp>
#include <Prism/Runtime/Session/Registry/Retirement.hpp>
#include <Prism/Runtime/Session/Registry/Storage.hpp>
#include <Prism/Runtime/Session/Registry/StreamCatalog.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>

namespace Prism::Runtime
{

    class TcpListen;
    class TcpRes;

    /**
     * @class SessionRegistry
     * @brief 会话值快照与生命周期控制注册表
     */
    class SessionRegistry final
    {
    private:
        /** @brief 单个会话的登记与退休状态类型。 */
        using EntryState = Detail::SessionRegistryEntry;
        /** @brief 会话值和登记状态组成的记录类型。 */
        using Record = Detail::SessionRegistryRecord;
        /** @brief 注册表共享状态类型。 */
        using State = Detail::SessionRegistryState;
        /** @brief 注册记录的存取与生命周期辅助类型。 */
        using Storage = Detail::Storage;

    public:
        /** @brief 以会话编号索引的独立值快照类型。 */
        using MapT = std::map<std::uint64_t, SessionInfo>;
        /**
         * @brief 接收已登记会话报告的故障。
         * @param 1 会话编号。
         * @param 2 报告的故障。
         */
        using ErrorHook = std::function<void(std::uint64_t, Prism::Fault::Failure)>;
        /**
         * @brief 接收已登记会话报告的指标。
         * @param 1 会话编号。
         * @param 2 调用期间借用的指标值。
         */
        using MetricsHook = std::function<void(std::uint64_t, const SessionMetrics&)>;

        /**
         * @class Registration
         * @brief 会话注册 token。
         * @details token 只允许成功移除一次。
         */
        class Registration final
        {
        public:
            /** @brief 创建不持有登记项的空令牌。 */
            Registration() = default;

            /**
             * @brief 禁止复制登记令牌。
             * @param 1 被禁止复制的令牌。
             */
            Registration(const Registration&) = delete;

            /**
             * @brief 禁止复制赋值登记令牌。
             * @param 1 被禁止复制的令牌。
             * @return 此操作已禁用。
             */
            auto operator=(const Registration&) -> Registration& = delete;

            /**
             * @brief 移交登记令牌并清空来源令牌。
             * @param Other 待移交的令牌。
             */
            Registration(Registration&& Other) noexcept;

            /**
             * @brief 先重置当前登记，再移交来源令牌；自赋值不操作。
             * @param Other 待移交的令牌。
             * @return 当前令牌的引用。
             */
            auto operator=(Registration&& Other) noexcept -> Registration&;

            /** @brief 重置令牌持有的登记。 */
            ~Registration();

            /**
             * @brief 查询令牌对应的登记是否仍已发布且未移除。
             * @return 活动登记返回 true，空令牌或登记已移除时返回 false。
             */
            [[nodiscard]] explicit operator bool() const noexcept
            {
                return Active_ && static_cast<bool>(State_) && Entry_ &&
                    Entry_->RegistrationPublished.load(std::memory_order_acquire) &&
                    !Entry_->Removed.load(std::memory_order_acquire);
            }

            /** @brief 逻辑移除登记并发布退休回执；重复重置不操作。 */
            void Reset() noexcept;

            /**
             * @brief 读取令牌持有的会话编号。
             * @return 会话编号；默认构造或重置后的令牌返回零。
             */
            [[nodiscard]] auto Id() const noexcept
                -> std::uint64_t
            {
                return Id_;
            }

            /**
             * @brief 在同一登记令牌上发布接入后的会话值。
             * @param Info 新的账户、身份、地址和协议值；编号、worker 与代次须匹配原登记。
             * @return 更新成功为 true；令牌失效、身份不匹配或准入被拒绝时为 false。
             * @note 开始时间等未列入更新的原值保持不变。
             */
            [[nodiscard]] auto Update(SessionInfo Info)
                -> bool;

        private:
            friend class SessionRegistry;

            /**
             * @brief 为已发布登记创建持有令牌。
             * @param StateValue 注册表共享状态。
             * @param Id 会话编号。
             * @param EntryValue 已发布的登记状态。
             */
            Registration(std::shared_ptr<State> StateValue, std::uint64_t Id,
                std::shared_ptr<EntryState> EntryValue) noexcept;

            /** @brief 保活注册表状态。 */
            std::shared_ptr<State> State_;
            /** @brief 本令牌对应的登记状态。 */
            std::shared_ptr<EntryState> Entry_;
            /** @brief 本令牌对应的会话编号。 */
            std::uint64_t Id_{0};
            /** @brief 本令牌是否仍持有一次重置责任。 */
            bool Active_{false};
        };

        /** @brief 创建空注册表及关联的 stream catalog。 */
        SessionRegistry();

        /**
         * @brief 禁止复制会话注册表。
         * @param 1 被禁止复制的注册表。
         */
        SessionRegistry(const SessionRegistry&) = delete;

        /**
         * @brief 禁止复制赋值会话注册表。
         * @param 1 被禁止复制的注册表。
         * @return 此操作已禁用。
         */
        auto operator=(const SessionRegistry&) -> SessionRegistry& = delete;

        /**
         * @brief 安装注册表级故障 hook。
         * @param Hook 接收会话编号及故障的回调；可为空。
         */
        void SetErrorHook(ErrorHook Hook);

        /**
         * @brief 安装注册表级指标 hook。
         * @param Hook 接收会话编号及指标的回调；可为空。
         */
        void SetMetricsHook(MetricsHook Hook);

        /**
         * @brief 注册一个带生命周期控制的会话。
         * @param Info 会话信息及编号。
         * @param Control 绑定有效执行器的会话控制器。
         * @return 成功时返回令牌；控制器无效、编号冲突、准入关闭或登记失败时返回空令牌。
         */
        [[nodiscard]] auto Register(SessionInfo Info, std::shared_ptr<SessionControl> Control)
            -> Registration;

        /**
         * @brief 逻辑移除指定会话的已发布登记。
         * @param Id 会话编号。
         * @return 本次成功标记移除为 true；登记不存在或已移除时为 false。
         * @note 该操作不等待会话 owner 退休。
         */
        auto Remove(std::uint64_t Id)
            -> bool;

        /**
         * @brief 请求指定会话取消。
         * @param Id 会话编号。
         * @return 找到活动控制器且取消请求成功提交时为 true，否则为 false；不等待排空。
         */
        auto Cancel(std::uint64_t Id)
            -> bool;

        /**
         * @brief 取消并等待指定会话的 tracked Session owner 真实退栈。
         * @param Id 会话标识。
         * @return 等待结束后返回首个取消、排空或退休回执错误；不存在或未移除且尚未发布时成功。
         * @note 未移除登记的活动控制器不可用时返回 Blocked。
         *       Drain 成功时即使 Cancel 失败也等待退休回执；Drain 失败时不等待无法确认的回执。
         *       调用方须保活注册表至协程结束。
         */
        [[nodiscard]] auto CancelAndDrain(std::uint64_t Id)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 取消指定账户运行时的会话并等待可确认的 owner 退休。
         * @param Account 账户身份。
         * @param Runtime 账户运行时身份。
         * @return 等待可确认的回执后返回首个 Failure；无失败时成功。
         * @note 已移除或 Drain 成功的 owner 等待退休回执；失败的 owner 保持未确认。
         *       调用时复制共享状态，后续等待不借用注册表对象。
         */
        [[nodiscard]] auto CancelAccountAndDrain(Prism::AccountId Account,
            Prism::Account::AccountRuntimeIdentity Runtime)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 移除账户运行时的准入拒绝项，避免保留旧 owner key。
         * @param Account 账户身份。
         * @param Runtime 账户运行时身份。
         * @return 已移除或原本不存在时成功；身份无效或移除失败时返回错误。
         * @note 调用方须先确认对应 Runtime 的全部 lease 已退休。
         */
        [[nodiscard]] auto ReleaseAccountRuntimeGate(Prism::AccountId Account,
            Prism::Account::AccountRuntimeIdentity Runtime)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 请求全部已注册会话取消
         * @return 成功提交取消请求的会话数
         */
        auto CancelAll()
            -> std::size_t;

        /**
         * @brief 原子标记停机并封止新注册
         * @details 不取消活动会话或等待排空。
         */
        void BeginShutdown() noexcept;

        /**
         * @brief 查找已发布的会话值。
         * @param Id 会话编号。
         * @param[out] Out 找到时接收会话值；未找到时不变。
         * @return 找到可见登记为 true，否则为 false。
         */
        [[nodiscard]] auto Find(std::uint64_t Id, SessionInfo& Out) const
            -> bool;

        /** @brief 在同一登记可见期读取的会话活动信息。 */
        struct Activity final
        {
            /** @brief 会话根任务及其活动子任务数。 */
            std::uint64_t Tasks{0};
            /** @brief 会话是否已提供独立子流目录。 */
            bool Streams{false};
        };

        /**
         * @brief 读取仍登记的会话活动信息。
         * @param Id 会话身份。
         * @return 登记可见且控制器可用时返回活动快照，其他情况为空。
         */
        [[nodiscard]] auto ReadActivity(Prism::SessionId Id) const noexcept
            -> std::optional<Activity>;

        /**
         * @brief 单次遍历登记，分别累计 TCP 监听器和协议的当前活动连接。
         * @param[in,out] Ingress 按监听配置顺序累加，传入空范围时跳过。
         * @param[in,out] Protocol 按协议类型编号累加，传入空范围时跳过。
         */
        auto CountActive(std::span<std::uint64_t> Ingress, std::span<std::uint64_t> Protocol) const
            -> void;

        /**
         * @brief 按完整父身份复制真实 protocol stream 描述。
         * @param Identity 包含父会话、worker、代次和 stream 的身份。
         * @return 返回 stream 快照及查找状态；父身份不匹配或能力不可用时返回对应状态。
         */
        [[nodiscard]] auto FindStream(const Prism::Contract::Ingress::StreamIdentity& Identity) const noexcept
            -> Prism::Contract::Ingress::StreamCatalogLookup;

        /**
         * @brief 按完整父身份分页列出实际活动 stream。
         * @param Request 包含父身份、游标和分页条件的请求。
         * @return 返回页面及查询状态；父身份不匹配或能力不可用时返回对应状态。
         */
        [[nodiscard]] auto ListStreams(const Prism::Contract::Ingress::StreamListRequest& Request) const
            -> Prism::Contract::Ingress::StreamCatalogPage;

        /**
         * @brief 校验完整父身份后取消单一 stream 并等待 child retirement。
         * @param Request 包含 stream、子任务和父任务身份的重置请求。
         * @return 等待退休成功返回空结果；身份无效、对象不可用或重置失败时返回错误。
         * @note 调用时复制共享状态，后续等待不借用注册表对象。
         */
        [[nodiscard]] auto ResetStreamAndDrain(Prism::Contract::Ingress::StreamResetRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 统计当前已发布且未移除的会话登记。
         * @return 当前可见登记数。
         */
        [[nodiscard]] auto Size() const
            -> std::size_t;

        /**
         * @brief 统计尚未物理压实的逻辑删除记录。
         * @return 当前记录集合中已移除的记录数。
         */
        [[nodiscard]] auto PendingRemovals() const noexcept
            -> std::size_t;

        /**
         * @brief 复制当前可见会话值。
         * @return 按会话编号索引的独立只读快照。
         */
        [[nodiscard]] auto Snapshot() const
            -> std::shared_ptr<const MapT>;

        /**
         * @brief 逐个等待当前可用会话控制器的任务排空。
         * @return 已取得的控制器均排空时成功；遇到首个排空错误立即返回该错误。
         * @note 此操作不等待登记令牌的退休回执；调用方须保活注册表至协程结束。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 封止新登记，向活动会话请求取消并排空控制器任务。
         * @return 排空成功并清除记录后返回成功；排空失败时返回错误，且不执行全表清除。
         * @note 忽略各会话取消请求的返回值；排空步骤不等待登记令牌的退休回执。
         *       调用方须保活注册表至协程结束；清空记录时的分配异常可能传播。
         */
        [[nodiscard]] auto Shutdown()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        friend class TcpListen;
        friend class TcpRes;

        /** @brief 封止注册并向当前活动会话请求 shutdown 取消；不等待物理排空。 */
        void RequestShutdown() noexcept;

        /**
         * @brief 预留不可见登记记录。
         * @param Info 会话信息及编号。
         * @param Control 绑定有效执行器的会话控制器。
         * @return 预留成功为 true；控制器无效、编号冲突、准入拒绝或预留失败时为 false。
         */
        [[nodiscard]] auto StageRegistration(SessionInfo Info, std::shared_ptr<SessionControl> Control)
            -> bool;

        /**
         * @brief 安装 hooks 并发布登记。
         * @param Id 已预留的会话编号。
         * @return 成功时返回登记令牌；登记不可发布或安装失败时返回空令牌。
         */
        [[nodiscard]] auto CommitRegistration(std::uint64_t Id)
            -> Registration;

        /**
         * @brief 退休未完成的登记并发布对应回执。
         * @param Id 待回滚的会话编号。
         * @param Entry 待回滚的登记状态；为空时不操作。
         * @param Published 是否已发布登记，决定使用哪种退休回执。
         */
        auto RollbackRegistration(std::uint64_t Id, const std::shared_ptr<EntryState>& Entry,
            bool Published) noexcept
            -> void;

        /**
         * @brief 更新已发布登记的接入值。
         * @param StateValue 注册表共享状态。
         * @param Request 包含目标登记、编号及新值的请求。
         * @return 更新成功为 true；登记失效、身份不匹配或准入被拒绝时为 false。
         */
        static auto Update(const std::shared_ptr<State>& StateValue, Storage::UpdateRequest Request)
            -> bool;

        /** @brief 会话登记、准入与回调共用的状态。 */
        std::shared_ptr<State> State_;
        /** @brief 通过共享登记状态访问协议 stream 的目录。 */
        Detail::Catalog StreamCatalog_;
    };

} // namespace Prism::Runtime
