/**
 * @file DiagRun.hpp
 * @brief PrismApplication 唯一 Diagnose backend owner 的私有启动桥。
 */
#pragma once

#include <Prism/Foundation/Utility/Diagnose/BackLife.hpp>
#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogOptions.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogContext.hpp>
#include <Prism/Foundation/Utility/Diagnose/Submission/Slot.hpp>
#include <Prism/Foundation/Utility/Text/TraceFlags.hpp>

#include <chrono>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Application
{

    /** @brief 保存进程诊断日志的渲染、输出和刷新配置。 */
    struct DiagnoseRuntimeConfiguration final
    {
        /** @brief 文件、队列、轮转和级别设置。 */
        Prism::Diagnose::LogOptions Logging{};
        /** @brief 单条记录的渲染模式。 */
        Prism::Diagnose::RenderMode Mode{Prism::Diagnose::RenderMode::CompactHuman};
        /** @brief HumanWithFields 模式的身份字段选择。 */
        Prism::Text::TraceFlags TraceSelection{};
        /** @brief 应用通过 Asio timer 投递异步 flush 请求的间隔，单位毫秒。 */
        std::uint32_t FlushIntervalMs{250U};
        /** @brief 用于诊断代次有序发布的运行时代次标识。 */
        std::uint64_t GenerationId{0U};
    };

    /** @brief 应用诊断后端错误类别。 */
    using DiagnoseRuntimeErrorCode = Prism::Diagnose::Detail::BackendErrorCode;
    /** @brief 应用诊断后端的分类错误。 */
    using DiagnoseRuntimeError = Prism::Diagnose::Detail::BackendError;

    /**
     * @brief 管理应用级 Diagnose backend 和同步日志 facade 的提交目标。
     * @details 日志提交复制快照并以非阻塞方式入队。
     * @note 最终关闭和析构必须发生在 Asio 运行循环退出之后；最终关闭会 join 日志 worker。
     */
    class DiagRun final
    {
        /** @brief 测试访问诊断运行时内部状态。 */
        friend struct DiagRunTestAccess;

    public:
        /** @brief 创建尚未安装后台的诊断运行时。 */
        DiagRun();

        /** @brief 禁止复制诊断运行时。 @param 1 被禁止复制的运行时。 */
        DiagRun(const DiagRun&) = delete;

        /** @brief 禁止复制赋值。 @param 1 被禁止复制的运行时。 @return 此操作已禁用。 */
        auto operator=(const DiagRun&)
            -> DiagRun& = delete;

        /** @brief 同步尝试关闭后台并忽略关闭回执。 */
        ~DiagRun() noexcept;

        /**
         * @brief 安装后台并绑定进程级 facade 提交目标。
         * @param Configuration 调用期间借用的后端配置。
         * @return 安装成功返回成功；后端或 facade 绑定失败返回分类错误。
         * @note facade 绑定失败时尝试关闭已安装后台；分配等异常可向调用方传播。
         */
        [[nodiscard]] auto Install(const DiagnoseRuntimeConfiguration& Configuration)
            -> std::expected<void, DiagnoseRuntimeError>;

        /**
         * @brief 冷准备新 renderer/sink epoch；不重装 facade 或创建新 worker。
         * @param Configuration 调用期间借用的代次配置。
         * @return 成功返回代次 pin；准备失败返回分类错误。
         * @note 未处理的准备异常向调用方传播。
         */
        [[nodiscard]] auto PrepareEpoch(const DiagnoseRuntimeConfiguration& Configuration)
            -> std::expected<Prism::Diagnose::RenderEpochPin, DiagnoseRuntimeError>;

        /**
         * @brief 在 generation snapshot CAS 成功后尝试更新默认 epoch。
         * @param Epoch 待发布的代次 pin。
         * @return 后端接受且必要的 facade 级别更新成功时返回 true，否则返回 false。
         * @note 返回 false 时后端代次仍可能已发布。
         */
        auto PublishEpoch(const Prism::Diagnose::RenderEpochPin& Epoch) noexcept
            -> bool;

        /**
         * @brief 读取后台当前发布的渲染代次。
         * @return 当前代次 pin；没有后台状态或代次时为空。
         * @note 停止接入后后台状态尚存时仍可能返回 pin。
         */
        [[nodiscard]] auto CurrentEpoch() const noexcept
            -> Prism::Diagnose::RenderEpochPin;

        /**
         * @brief 同步捕获并尝试提交普通日志。
         * @param Level 日志级别。
         * @param Context 调用期间借用的上下文。
         * @param Message 调用期间借用的消息文本。
         * @return 接收、过滤、丢弃或停止等提交回执；接收不表示已写出。
         */
        [[nodiscard]] auto Submit(const Prism::Diagnose::LogLevel Level,
                                  const Prism::Diagnose::LogContext& Context,
                                  std::string_view Message) noexcept
            -> Prism::Diagnose::SubmitAck;

        /**
         * @brief 同步捕获并尝试提交 Audit 记录。
         * @param Context 调用期间借用的上下文。
         * @param Message 调用期间借用的消息文本。
         * @return 接收、丢弃或停止等提交回执；接收不表示已写出。
         */
        [[nodiscard]] auto Audit(const Prism::Diagnose::LogContext& Context,
                                 std::string_view Message) noexcept
            -> Prism::Diagnose::SubmitAck;

        /**
         * @brief 请求后台 worker 刷新 sink，不等待队列或文件写入完成。
         * @details 可从协程或 I/O 线程调用。
         */
        auto Flush() noexcept
            -> void;

        /**
         * @brief 在非 Asio 控制线程等待队列 barrier 完成。
         * @param Timeout 最长等待时长。
         * @return 后台未接入时返回 Stopped；barrier 写入及 flush 成功返回 Flushed，超时或失败返回相应状态。
         * @note 禁止从协程或 I/O worker 调用；运行时停机不使用此同步接口。
         */
        [[nodiscard]] auto DrainOnControlThread(const std::chrono::milliseconds Timeout)
            -> Prism::Diagnose::SubmitAck;

        /**
         * @brief 关闭 facade/backend 的新提交入口，不等待活动调用、排空队列或 join worker。
         * @details 可在应用关闭协程中调用。
         */
        auto BeginShutdown() noexcept
            -> void;

        /**
         * @brief 最终关闭 backend 并等待日志 worker 退出。
         * @return 所有 sink 释放且 worker 退出后返回 Closed；输出失败保留为 typed failure。
         * @note 该同步操作可能等待队列写入和 worker join，只能在 Asio 运行循环退出后调用。
         */
        [[nodiscard]] auto FinalizeShutdown() noexcept
            -> Prism::Diagnose::SubmitAck;

        /**
         * @brief 在非 Asio 控制线程上停止并最终关闭 backend。
         * @return 所有 sink 释放且 worker 退出后返回 Closed；输出失败保留为 typed failure。
         * @note 不能从协程或 I/O 线程调用；运行时关闭路径应分别调用 BeginShutdown 和 FinalizeShutdown。
         */
        [[nodiscard]] auto Shutdown() noexcept
            -> Prism::Diagnose::SubmitAck;

        /**
         * @brief 检查后台是否存在且仍接收提交。
         * @return 两个条件均满足时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsInstalled() const noexcept
            -> bool;

        /**
         * @brief 读取指定级别的队列丢弃数。
         * @param Level 要查询的日志级别。
         * @return 丢弃条数；级别越界或无后台时为零。
         */
        [[nodiscard]] auto Dropped(const Prism::Diagnose::LogLevel Level) const noexcept
            -> std::uint64_t;

        /**
         * @brief 读取队列占用槽位的历史高水位。
         * @return 槽位数；无后台状态时为零。
         */
        [[nodiscard]] auto QueueHighWatermark() const noexcept
            -> std::size_t;

        /** @brief 读取因队列未接收而失败的终态 Audit 记录数。 @return 丢弃次数；无后台时为零。 */
        [[nodiscard]] auto DroppedAudits() const noexcept
            -> std::uint64_t;

        /** @brief 读取消息或上下文捕获失败的累计次数。 @return 失败次数；无后台时为零。 */
        [[nodiscard]] auto CaptureFailures() const noexcept
            -> std::uint64_t;

        /** @brief 读取后台 worker 观察到的输出错误数。 @return 失败次数；无后台时为零。 */
        [[nodiscard]] auto SinkFailures() const noexcept
            -> std::uint64_t;

        /** @brief 读取进程内 facade 消息格式或参数快照被拒绝的次数。 @return 累计拒绝次数。 */
        [[nodiscard]] auto FormatFailures() const noexcept
            -> std::uint64_t;

        /** @brief 读取进程范围 facade 预约拒绝量。 @return 累计拒绝次数，不是当前后台队列拒绝量。 */
        [[nodiscard]] auto AdmissionFailures() const noexcept
            -> std::uint64_t;

        /** @brief 读取后台无法渲染或异常导致未处理的记录数。 @return 记录数；无后台时为零。 */
        [[nodiscard]] auto RenderFailures() const noexcept
            -> std::uint64_t;

        /** @brief 读取 sink 报告写入成功的记录数。 @return 记录数；无后台时为零，不保证 fsync。 */
        [[nodiscard]] auto Written() const noexcept
            -> std::uint64_t;

        /** @brief 将队列高水位重置为当前占用槽位数；无后台时不操作。 */
        auto ResetQueueHighWatermark() noexcept
            -> void;

    private:
        /** @brief 已进入的直接调用立即拥有计数，异常退栈也不会遗留预约。 */
        class DirectCallGuard final
        {
        public:
            /** @brief 登记一次直接调用。 @param Owner 借用的运行时，须在 guard 存活期间有效。 */
            explicit DirectCallGuard(DiagRun& Owner) noexcept;

            /** @brief 释放直接调用计数并在最后一次退出时通知等待者。 */
            ~DirectCallGuard();

        private:
            /** @brief 借用的诊断运行时。 */
            DiagRun& Owner_;
        };

        /** @brief 释放一个直接调用计数，并在归零时唤醒关闭等待者。 */
        auto ReleaseDirectCall() noexcept
            -> void;

        /**
         * @brief 将 facade 请求转交所属后台。
         * @param Owner 注册时提供的运行时指针；空值返回停止状态。
         * @param Request 调用期间借用的提交请求。
         * @return 后台提交回执；空 owner 返回 Stopped。
         */
        static auto SubmitFromFacade(void* Owner,
                                     const Prism::Diagnose::Detail::SubReq& Request) noexcept
            -> Prism::Diagnose::SubmitAck;

        /**
         * @brief 为 facade 捕获当前渲染代次上下文。
         * @param Owner 注册时提供的运行时指针，可为空。
         * @return 附带当前代次的上下文；空 owner 返回空上下文。
         */
        static auto CaptureContextFromFacade(void* Owner) noexcept
            -> Prism::Diagnose::LogContext;

        /** @brief 当前 facade 提交目标的注册回执。 */
        std::optional<Prism::Diagnose::Detail::SubmissionRegistration> Registration_{};
        /** @brief 后台队列、sink 与 worker 的生命周期控制器。 */
        Prism::Diagnose::Detail::BackLife Lifecycle_{};
        /** @brief 活动直接调用数，关闭时等待其归零。 */
        std::atomic<std::uint32_t> DirectCalls_{0U};
    };

} // namespace Prism::Application
