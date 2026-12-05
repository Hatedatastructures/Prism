/** @file Ring.hpp @brief Worker-local 固定容量会话轨迹及 writer。 */
#pragma once

#include <Prism/Contract/Services/FirstXfer.hpp>
#include <Prism/Runtime/Session/Trace/Model.hpp>
#include <Prism/Lifecycle/Task/State.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>

namespace Prism::Runtime
{
    /** @brief 单 worker 固定容量事件环；写入只能发生在该 worker executor。 */
    class SessionTraceRing final
    {
    public:
        /** @brief 单工作线程轨迹环可保存的记录数。 */
        static inline constexpr std::size_t Capacity{512U};

        /**
         * @brief 创建指定进程和工作线程的轨迹环。
         * @param Process 所属进程标识。
         * @param Worker 所属工作线程标识。
         */
        explicit SessionTraceRing(const Prism::ProcessId Process, const Prism::WorkerId Worker) noexcept
            : Process_(Process), Worker_(Worker)
        {
        }

        /**
         * @brief 禁止复制轨迹环。
         * @param 1 被禁止复制的轨迹环。
         */
        SessionTraceRing(const SessionTraceRing&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的轨迹环。
         * @return 此操作已禁用。
         */
        auto operator=(const SessionTraceRing&)
            -> SessionTraceRing& = delete;

        /**
         * @brief 写入一条记录；环满时覆盖最旧槽位。
         * @param Value 按值接收的记录；环负责分配序号。
         * @note 写入只能由所属工作线程执行；序号耗尽后不再写入。
         */
        auto Record(SessionTraceRecord Value) noexcept
            -> void;

        /**
         * @brief 读取单工作线程的事件页及覆盖、游标信息。
         * @param QueryValue 身份过滤、游标和每线程记录数上限。
         * @return 按值返回记录、更新后的游标和读取损失。
         * @note 可与写入并发；并发覆盖时跳过不一致槽位。进程或工作线程过滤不符时返回空结果。
         */
        [[nodiscard]] auto Query(const SessionTraceQuery& QueryValue) const
            -> SessionTraceSnapshot;

        /**
         * @brief 查询轨迹环所属进程。
         * @return 进程标识。
         */
        [[nodiscard]] auto Process() const noexcept
            -> Prism::ProcessId
        {
            return Process_;
        }

        /**
         * @brief 查询轨迹环所属工作线程。
         * @return 工作线程标识。
         */
        [[nodiscard]] auto Worker() const noexcept
            -> Prism::WorkerId
        {
            return Worker_;
        }

        /**
         * @brief 查询轨迹序号是否已耗尽。
         * @return 耗尽时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SequenceExhausted() const noexcept
            -> bool
        {
            return SequenceExhausted_.load(std::memory_order_acquire);
        }

    private:
        /** @brief 使用原子字段保存的一条环形槽位。 */
        struct Slot final
        {
            /** @brief 已发布的槽位序号；零表示正在写入或未使用。 */
            std::atomic<std::uint64_t> Sequence{0U};
            /** @brief 记录中的进程标识。 */
            std::atomic<std::uint64_t> Process{0U};
            /** @brief 记录中的配置代次标识。 */
            std::atomic<std::uint64_t> Generation{0U};
            /** @brief 记录中的会话标识。 */
            std::atomic<std::uint64_t> Session{0U};
            /** @brief 记录中的工作线程标识。 */
            std::atomic<std::uint64_t> Worker{0U};
            /** @brief 记录中的账户标识。 */
            std::atomic<std::uint64_t> Account{0U};
            /** @brief 记录中的任务标识。 */
            std::atomic<std::uint64_t> Task{0U};
            /** @brief 记录中的父任务标识。 */
            std::atomic<std::uint64_t> ParentTask{0U};
            /** @brief 记录中的流标识。 */
            std::atomic<std::uint64_t> Stream{0U};
            /** @brief 记录的 Unix 时间戳，单位为纳秒。 */
            std::atomic<std::uint64_t> UtcUnixNanoseconds{0U};
            /** @brief 自接受连接以来的耗时，单位为纳秒。 */
            std::atomic<std::uint64_t> ElapsedNanoseconds{0U};
            /** @brief 编码后的阶段。 */
            std::atomic<std::uint64_t> Stage{0U};
            /** @brief 编码后的阶段结果。 */
            std::atomic<std::uint64_t> Outcome{0U};
            /** @brief 编码后的失败代码。 */
            std::atomic<std::uint64_t> Failure{0U};
        };

        /**
         * @brief 将记录字段写入槽位。
         * @param[out] SlotValue 接收字段的槽位。
         * @param Value 待写入的记录。
         */
        static auto Store(Slot& SlotValue, const SessionTraceRecord& Value) noexcept
            -> void;

        /**
         * @brief 从槽位读取记录字段。
         * @param SlotValue 待读取的槽位。
         * @return 读取到的记录。
         */
        [[nodiscard]] static auto Load(const Slot& SlotValue) noexcept
            -> SessionTraceRecord;

        /**
         * @brief 查找指定工作线程的输入游标。
         * @param QueryValue 查询条件。
         * @param Worker 工作线程标识。
         * @return 首个匹配游标的序号；没有游标时返回零。
         */
        [[nodiscard]] static auto ReadCursor(const SessionTraceQuery& QueryValue,
                                             const Prism::WorkerId Worker) noexcept
            -> std::uint64_t;

        /**
         * @brief 检查记录身份是否符合查询过滤条件。
         * @param QueryValue 查询条件。
         * @param Identity 待检查的记录身份。
         * @return 指定的代次、会话、账户、任务、父任务和流均匹配时返回 true，否则返回 false。
         * @note 进程和工作线程由查询入口单独检查。
         */
        [[nodiscard]] static auto Matches(const SessionTraceQuery& QueryValue,
                                          const SessionTraceIdentity& Identity) noexcept
            -> bool;

        /** @brief 轨迹环所属的进程标识。 */
        const Prism::ProcessId Process_{};
        /** @brief 轨迹环所属的工作线程标识。 */
        const Prism::WorkerId Worker_{};
        /** @brief 固定容量的记录槽位。 */
        std::array<Slot, Capacity> Slots_{};
        /** @brief 已分配的最新序号，只由所属工作线程访问。 */
        std::uint64_t NextSequence_{0U};
        /** @brief 可供读取方观察的最新已发布序号。 */
        std::atomic<std::uint64_t> PublishedSequence_{0U};
        /** @brief 是否因序号耗尽而停止写入。 */
        std::atomic<bool> SequenceExhausted_{false};
    };

    /** @brief Worker 持有的轨迹环 owner；与网络资源和 SessReg 分离。 */
    class WorkerSessionTraceOwner
    {
    public:
        /**
         * @brief 创建工作线程的轨迹环持有者。
         * @param Process 所属进程标识。
         * @param Worker 所属工作线程标识。
         */
        WorkerSessionTraceOwner(const Prism::ProcessId Process, const Prism::WorkerId Worker);

        /**
         * @brief 获取工作线程的轨迹环。
         * @return 共享持有轨迹环的句柄；写入限于所属工作线程执行器。
         */
        [[nodiscard]] auto TraceRing() const noexcept
            -> std::shared_ptr<SessionTraceRing>
        {
            return Ring_;
        }

    private:
        /** @brief 共享持有的工作线程轨迹环。 */
        std::shared_ptr<SessionTraceRing> Ring_;
    };

    /** @brief 固定相关身份与接入时钟；调用者在所属 worker executor 写入。 */
    class SessionTraceWriter final : public Prism::Contract::Services::FirstXfer
    {
    public:
        /** @brief 用于记录绝对时间的系统时钟。 */
        using WallClock = std::chrono::system_clock;
        /** @brief 用于计算接入耗时的单调时钟。 */
        using MonotonicClock = std::chrono::steady_clock;

        /** @brief 写入一个阶段结果及其 wall/monotonic 观测时刻。 */
        struct SessionTraceRecordRequest final
        {
            /** @brief 待记录的会话阶段。 */
            SessionTraceStage Stage{SessionTraceStage::TcpAccepted};
            /** @brief 待记录的阶段结果。 */
            SessionTraceOutcome Outcome{SessionTraceOutcome::None};
            /** @brief 阶段结果对应的失败代码。 */
            Prism::Fault::Code Failure{Prism::Fault::Code::Success};
            /** @brief 事件的系统时钟观测时刻。 */
            WallClock::time_point Wall{};
            /** @brief 事件的单调时钟观测时刻。 */
            MonotonicClock::time_point Monotonic{};
        };

        /**
         * @brief 创建会话轨迹写入器。
         * @param Ring 共享持有的工作线程轨迹环；为空时不写入。
         * @param Identity 初始会话身份。
         * @param AcceptedMonotonic 连接接受时的单调时钟时刻。
         */
        SessionTraceWriter(std::shared_ptr<SessionTraceRing> Ring, SessionTraceIdentity Identity,
                           const MonotonicClock::time_point AcceptedMonotonic) noexcept
            : Ring_(std::move(Ring)), Identity_(Identity), AcceptedMonotonic_(AcceptedMonotonic)
        {
        }

        /**
         * @brief 根据任务身份更新会话相关标识。
         * @param Value 提供任务和上级身份的值；零代次、会话和工作线程不覆盖已有值。
         */
        auto SetTaskIdentity(const Prism::Lifecycle::TaskIdentity& Value) noexcept
            -> void;

        /**
         * @brief 更新已识别的账户标识。
         * @param Value 账户标识。
         */
        auto SetAccount(const Prism::AccountId Value) noexcept
            -> void
        {
            Identity_.Account = Value;
        }

        /**
         * @brief 记录没有终态结果的阶段或观测事件。
         * @param Stage 会话阶段。
         */
        auto Record(const SessionTraceStage Stage) noexcept
            -> void
        {
            Record(Stage, SessionTraceOutcome::None, Prism::Fault::Code::Success);
        }

        /**
         * @brief 按错误代码记录阶段结果。
         * @param Stage 会话阶段。
         * @param Failure 阶段错误；成功代码记录为成功。
         */
        auto Record(const SessionTraceStage Stage, const Prism::Fault::Code Failure) noexcept
            -> void
        {
            auto Outcome = SessionTraceOutcome::Succeeded;
            if (Prism::Fault::Failed(Failure))
            {
                Outcome = SessionTraceOutcome::Failed;
            }
            Record(Stage, Outcome, Failure);
        }

        /**
         * @brief 使用当前时钟记录阶段结果。
         * @param Stage 会话阶段。
         * @param Outcome 阶段结果。
         * @param Failure 阶段失败代码。
         */
        auto Record(const SessionTraceStage Stage, const SessionTraceOutcome Outcome,
                    const Prism::Fault::Code Failure) noexcept
            -> void;

        /**
         * @brief 按指定观测时刻记录阶段结果。
         * @param Request 阶段结果及系统、单调时钟观测值；早于接受时的耗时记为零。
         */
        auto RecordAt(SessionTraceRecordRequest Request) noexcept
            -> void;

        /**
         * @brief 记录首次上行或下行传输。
         * @param Direction 零表示上行，一表示下行；其他值忽略。
         */
        auto OnFirstTransfer(const std::size_t Direction) noexcept
            -> void override;

    private:
        /** @brief 共享持有的目标轨迹环。 */
        std::shared_ptr<SessionTraceRing> Ring_;
        /** @brief 当前已知的会话身份。 */
        SessionTraceIdentity Identity_;
        /** @brief 连接接受时的单调时钟时刻。 */
        MonotonicClock::time_point AcceptedMonotonic_;
    };
}
