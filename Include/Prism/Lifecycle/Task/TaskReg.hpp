/** @file TaskReg.hpp @brief 有界任务准入、单调身份及真实退栈排空。 */
#pragma once

#include <Prism/Lifecycle/Task/Submission.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Lifecycle
{
    namespace Net = boost::asio;

    /** @brief 根注册表中按会话、worker 和代次筛选的分页查询。 */
    struct TaskRegistryListRequest final
    {
        /** @brief 要查询的会话标识。 */
        Prism::SessionId Session{};
        /** @brief 要查询的 worker 标识。 */
        Prism::WorkerId Worker{};
        /** @brief 要查询的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 排除小于或等于该任务标识的条目。 */
        std::uint64_t Cursor{0};
        /** @brief 请求的条目上限，实际最多返回 256 条。 */
        std::size_t Limit{50};
    };

    /** @brief root registry 的按值任务观察页；不拥有活动 slot。 */
    struct TaskRegistryListPage final
    {
        /** @brief 按任务标识升序排列的观察值。 */
        std::vector<TaskObservation> Items;
        /** @brief 末项任务标识；空页时保留输入游标。 */
        std::uint64_t NextCursor{0};
        /** @brief 是否存在超过本页上限的匹配项。 */
        bool HasMore{false};
    };

    /**
     * @brief 管理有界任务准入、取消和排空的注册表。
     * @details TaskHandle 不延长活动槽寿命。
     * @note 父子共享串行 executor；Drain 等待本 scope，统计包含后代。
     *       取消不关闭 I/O，资源关闭由任务及其资源 owner 负责。
     *       调用方须保活注册表和 executor/context，直至排空及相关资源真实退休。
     */
    class TaskReg final
    {
        /** @brief 注册表内部状态类型。 */
        using State = Detail::TaskRegistryState;
        /** @brief 活动任务查询的值结果。 */
        using TaskLookupResult = std::expected<std::optional<TaskHandle>, Prism::Fault::Failure>;
        /** @brief 下一个可分配的进程内任务标识；零表示已耗尽。 */
        static std::atomic<std::uint64_t> NextTaskId_;

        /**
         * @brief 分配单调递增的任务标识。
         * @return 成功时返回标识；标识耗尽时返回 ResourceUnavailable。
         */
        [[nodiscard]] static auto AllocateId() noexcept
            -> std::expected<Prism::TaskId, Prism::Fault::Failure>;

        /**
         * @brief 在命令执行域取消 scope 的取消域和本 scope 活动任务。
         * @param Value 待取消的非空状态。
         */
        static auto CancelOnExecutor(const std::shared_ptr<State>& Value)
            -> void;

        /**
         * @brief 判断 scope 是否属于指定根的层级。
         * @param Root 要匹配的根状态。
         * @param Scope 从此状态向父级查找。
         * @return 找到 Root 时为 true，否则为 false。
         */
        [[nodiscard]] static auto BelongsToRootScope(const State* Root, const State* Scope) noexcept
            -> bool;

        /**
         * @brief 在命令执行域按完整身份查找活动任务。
         * @param Root 根 scope owner。
         * @param Identity 要匹配的完整身份。
         * @return 找到时返回句柄，无匹配项时返回空值；无效输入或投递阻断时返回失败。
         */
        [[nodiscard]] static auto FindTaskOnExecutor(std::shared_ptr<State> Root, const TaskIdentity Identity)
            -> Net::awaitable<TaskLookupResult>;

        /**
         * @brief 检查任务观察值是否匹配分页范围。
         * @param Observation 待检查的观察值。
         * @param Request 会话、worker、代次和游标条件。
         * @return 各范围匹配且任务标识大于游标时为 true，否则为 false。
         */
        [[nodiscard]] static auto MatchesListScope(const TaskObservation& Observation,
                                                   const TaskRegistryListRequest& Request) noexcept
            -> bool;

        /**
         * @brief 在命令执行域收集并排序活动任务观察值。
         * @param Root 根 scope owner。
         * @param Request 分页条件。
         * @return 等待查询结束并返回值页；无效输入或投递阻断时返回失败。
         */
        [[nodiscard]] static auto ListTasksOnExecutor(std::shared_ptr<State> Root,
                                                      TaskRegistryListRequest Request)
            -> Net::awaitable<std::expected<TaskRegistryListPage, Prism::Fault::Failure>>;

        /**
         * @brief 在根 scope 的命令执行域发起分页查询。
         * @param Root 根 scope owner。
         * @param Request 按值移交的分页条件。
         * @return 等待查询结束并返回值页或失败。
         */
        [[nodiscard]] static auto ListTasksOnOwner(std::shared_ptr<State> Root,
                                                   TaskRegistryListRequest Request)
            -> Net::awaitable<std::expected<TaskRegistryListPage, Prism::Fault::Failure>>;

        /**
         * @brief 在根 scope 的命令执行域发起任务查询。
         * @param Root 根 scope owner。
         * @param Identity 要匹配的完整身份。
         * @return 等待查询结束并返回句柄、空值或失败。
         */
        [[nodiscard]] static auto FindTaskOnOwner(std::shared_ptr<State> Root, const TaskIdentity Identity)
            -> Net::awaitable<TaskLookupResult>;

        /** @brief 保活状态并承载一次 scope 取消命令。 */
        struct CancelCommand final
        {
            /** @brief 待取消的 scope 状态。 */
            std::shared_ptr<State> Value;
            /** @brief 执行取消；异常时标记 scope 阻断。 */
            auto operator()() const noexcept
                -> void;

            /** @brief 命令被隔离时标记 scope 阻断。 */
            auto OnQuarantine() const noexcept
                -> void;
        };

    public:
        /** @brief 失败终态通知；回调在任务完成通知路径运行，不拥有 task/resource。 */
        using FailureHandler = std::function<void(const TaskIdentity&, Prism::Fault::Failure)>;

        /**
         * @brief 在指定 executor 建立独立根 scope，并创建串行命令 strand。
         * @param Executor 任务 runner 的基础 executor；命令、取消 hook 与状态机在其 strand 执行。
         * @param Failure 可选失败观察回调；在任务完成通知路径调用，不取得任务或网络资源 owner。
         * @note Registry 不拥有外部 context，调用者负责保持它到任务与 drain 全部退栈。
         */
        explicit TaskReg(Net::any_io_executor Executor, FailureHandler Failure = {});

        /** @brief 封止准入并请求退休；未能交付时保留关闭状态。 */
        ~TaskReg();

        /**
         * @brief 禁止复制任务注册表。
         * @param 1 被禁止复制的注册表。
         */
        TaskReg(const TaskReg&) = delete;

        /**
         * @brief 禁止复制赋值任务注册表。
         * @param 1 被禁止复制的注册表。
         * @return 此操作已禁用。
         */
        auto operator=(const TaskReg&)
            -> TaskReg& = delete;

        /**
         * @brief 给空闲的根注册表绑定唯一统计 sink。
         * @param Sink 按值转移的统计服务 owner。
         * @return 成功绑定或明确的 InvalidArgument/Blocked；失败时不发布新 sink。
         * @details 子 scope 创建时继承已绑定的 sink。
         */
        [[nodiscard]] auto BindTrafficSink(std::shared_ptr<Prism::Foundation::FlowSink> Sink)
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 冷装配子 scope；共享父串行 executor，取消传播但 drain 不等待父自身。
         * @param Failure 子 scope 的可选失败观察回调；不接管任务资源。
         * @return 子 registry shared owner；调用方负责保活到子 scope 的 Drain 完成。
         * @note 子 scope 的 Drain 只等待自身，不等待父 scope 或自身后代。
         */
        [[nodiscard]] auto CreateChild(FailureHandler Failure = {})
            -> std::shared_ptr<TaskReg>;

        /**
         * @brief 按值接管任务上下文与协程。
         * @tparam Coro 返回 void、Failure 或 expected<void, Failure> 的 awaitable 类型。
         * @param Request 按值转移的任务上下文、取消 hook 与启动策略。
         * @param Operation 按值接收的 awaitable；启动前由提交方保留，启动后由 runner 等待。
         * @return 成功仅表示投递命令已接收并返回观察句柄，不表示任务已启动；Blocked/Canceled、预约
         *         或身份分配错误按 Failure 返回。
         * @details 任务标识单调分配，不接受外部指定。
         * @note 投递失败可能保留输入及预约，不能据此认为资源已退休。
         *       取消只请求原 executor 上的 hook；资源关闭仍由操作及资源 owner 负责。
         *       分配或安装时抛出的异常会传播给调用方。
         */
        template <class Coro>
        [[nodiscard]] auto SpawnTracked(TaskRequest Request, Coro Operation)
            -> std::expected<TaskHandle, Prism::Fault::Failure>
        {
            if (State_->Blocked.load() || !State_->Reclaimer->CanDispatch())
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            if (!State_->Accepting.load() || State_->Domain->IsCancellationRequested())
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            auto Reservation = TaskReservation::Acquire(State_);
            if (!Reservation)
                return std::unexpected(Reservation.error());
            auto Id = AllocateId();
            if (!Id)
                return std::unexpected(Id.error());
            auto Domain = State_->Domain->CreateChild();
            Reservation->Attach(Domain);
            if (Domain->IsDispatchBlocked())
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            const auto& Context = Request.Context;
            TaskIdentity Identity{*Id,
                                  Context.SessionId,
                                  Context.StreamId,
                                  Context.WorkerId,
                                  Context.Generation,
                                  Context.ParentTaskId};
            auto Submission =
                std::make_shared<Detail::TaskSubmission<Coro>>(std::move(*Reservation), std::move(Operation));
            Submission->Retain();
            Detail::TaskSetup<Coro> Setup{Submission};
            auto Retirement = std::make_shared<TaskRetAck>();
            auto Task = std::make_shared<TaskState>(TaskState::Options{Identity,
                                                                       std::move(Domain),
                                                                       {},
                                                                       Request.StartOnSubmit,
                                                                       {},
                                                                       std::move(Retirement)});
            Submission->Attach(Task);
            Task->Install(std::move(Request));
            Submission->InstallQuarantine();
            Task->Domain()->Observe(Task);
            Setup.Ready = true;
            auto Command = Detail::TaskDelivery<Coro>(Submission);
            if (!Detail::PostTaskRegistryCommand(State_, std::move(Command)))
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            return TaskHandle(std::move(Task));
        }

        /**
         * @brief 在 root registry 的有界任务槽中按完整身份查找活动任务。
         * @param Identity 完整任务身份；不拥有或延长活动 slot。
         * @return 找到时返回观察句柄；无匹配项是成功的空 optional。子 scope 或无效任务标识返回
         *         InvalidArgument，交付阻断返回 Blocked，原生查询异常保留其 Failure。
         * @note 查询不取消任务、不关闭资源；句柄不延长 slot 寿命。
         */
        [[nodiscard]] auto FindTask(TaskIdentity Identity) const
            -> Net::awaitable<std::expected<std::optional<TaskHandle>, Prism::Fault::Failure>>;

        /**
         * @brief 按会话、worker 和代次分页返回根注册表的活动任务观察值。
         * @param Request 按值接收的范围、游标与页上限；三个范围标识均须非空。
         * @return 返回值页；仅 root 可查询，子 scope/交付阻断返回 Blocked，无效父身份返回
         *         InvalidArgument，分配失败或原生查询异常返回对应 Failure。Limit 至多 256；NextCursor
         *         为末项 TaskId，空页时保留输入 Cursor。
         * @note 只复制观察值，不延长任务 slot，也不执行取消或资源关闭。
         */
        [[nodiscard]] auto ListTasks(TaskRegistryListRequest Request) const
            -> Net::awaitable<std::expected<TaskRegistryListPage, Prism::Fault::Failure>>;

        /**
         * @brief 封止准入并请求取消本 scope 的活动任务。
         * @return 首次登记取消请求时为 true，已经登记时为 false。
         * @details 请求已记录不代表任务或资源已退休。
         * @note 投递失败时 scope 状态会保留；返回值不保证取消已交付。
         */
        [[nodiscard]] auto Cancel()
            -> bool;

        /** @brief 封止新 task/drain reservation 准入；不取消已接纳任务或关闭其资源。 */
        auto Seal() noexcept
            -> void;

        /**
         * @brief 封止新准入并等待本 scope 的活动预约归零。
         * @return 预约归零时成功；阻断、等待取消或其他等待失败时返回 Failure。
         * @note 不等待后代 scope，也不保证退休回执已发布；失败不强制清除预约。
         *       调用方须保活 registry 与 executor；此方法不关闭外部资源。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取本 scope 及后代的任务统计。
         * @return 本 scope 及后代的活动预约和累计事件计数。
         * @note 各项分别读取，不保证来自同一时刻。
         */
        [[nodiscard]] auto Stats() const noexcept
            -> TaskStats;

        /**
         * @brief 查询是否已阻断排空。
         * @return 已阻断时为 true，否则为 false；阻断时须保留资源并处理失败。
         * @note 该值不单独反映所有尚未交付的退休请求。
         */
        [[nodiscard]] auto IsDrainBlocked() const noexcept
            -> bool
        {
            return Stats().DrainBlocked;
        }

        /**
         * @brief 标记本 scope 无法继续证明排空，并阻断后续准入/Drain 成功。
         * @details 不取消任务或关闭资源。
         * @note 不清除 reservation；调用方须继续保留各实际 owner。
         */
        auto Block() noexcept
            -> void;

        /**
         * @brief 借用本注册表的取消域。
         * @return 共享指针的只读引用，注册表存活期间有效。
         */
        [[nodiscard]] auto Domain() const noexcept
            -> const std::shared_ptr<CancelTree>&
        {
            return State_->Domain;
        }

        /**
         * @brief 获取原执行域的命令投递 owner。
         * @return 可共享的投递 owner。
         */
        [[nodiscard]] auto Reclaimer() const noexcept
            -> std::shared_ptr<Prism::Executor::ExecReaper>
        {
            return State_->Reclaimer;
        }

        /**
         * @brief 获取本任务 scope 的执行器。
         * @return 执行器句柄；调用方仍须保活其 context。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return State_->CommandExecutor;
        }

    private:
        friend class RegAccess;
        /**
         * @brief 创建共享父执行域和槽池的子注册表。
         * @param Parent 非空的父 scope 状态。
         * @param Failure 子 scope 可选的失败观察回调。
         */
        TaskReg(std::shared_ptr<State> Parent, FailureHandler Failure);
        /** @brief 当前 scope 的状态 owner。 */
        std::shared_ptr<State> State_;
    };
}
