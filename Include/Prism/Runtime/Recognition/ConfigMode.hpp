/**
 * @file ConfigMode.hpp
 * @brief 配置候选识别协调器及其决策状态。
 */

#pragma once

#include <Prism/Runtime/Recognition/CandSelect.hpp>
#include <Prism/Runtime/Recognition/PrepCand.hpp>
#include <Prism/Runtime/Recognition/ProbeBuf.hpp>
#include <Prism/Runtime/Recognition/RecConfig.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <optional>
#include <utility>

namespace Prism::Recognition
{
    /**
     * @class ConfigMode
     * @brief 协调配置候选的预读、准备和提交。
     */
    class ConfigMode
    {
    private:
        /** @brief 单轮预读检查的进度。 */
        enum class ProbeProgress
        {
            /** @brief 可以开始候选准备。 */
            Ready,
            /** @brief 需要继续预读。 */
            NeedMore,
            /** @brief 已写入最终结果。 */
            Complete,
        };

        /** @brief 同步检查控制终态所需的借用状态；调用检查时各指针须非空。 */
        struct TerminalRequest
        {
            /** @brief 接收终态的结果。 */
            RecognizeResult* Result{nullptr};
            /** @brief 借用的取消控制。 */
            const RecognitionControl* Control{nullptr};
            /** @brief 本次识别的有效截止时刻。 */
            RecognitionControl::Clock::time_point Deadline{};
            /** @brief 用于回放的借用预读缓冲。 */
            ProbeBuf* Buffer{nullptr};
            /** @brief 借用的入站载体句柄。 */
            const SharedIoCarrier* Inbound{nullptr};
            /** @brief 是否在观察到控制终态时请求取消。 */
            bool InvokeCancel{true};
        };

        /** @brief 候选准备所需的拥有值和借用状态。 */
        struct PrepareRequest
        {
            /** @brief 按值持有的候选句柄。 */
            CandHandle Handle;
            /** @brief 按值持有的预读快照。 */
            ProbeSnapshot Snapshot;
            /** @brief 借用至准备等待结束的控制状态；调用准备时须非空。 */
            const RecognitionControl* Control{nullptr};
            /** @brief 本次识别的有效截止时刻。 */
            RecognitionControl::Clock::time_point Deadline{};
            /** @brief 借用至准备等待结束的结果和试探计数；调用准备时须非空。 */
            RecognizeResult* Result{nullptr};
        };

        /** @brief 候选提交所需的拥有值和借用缓冲。 */
        struct CommitRequest
        {
            /** @brief 按值持有的识别结果。 */
            RecognizeResult Result;
            /** @brief 按值持有的一次性准备结果。 */
            PrepCand Prepared;
            /** @brief 按值持有的候选句柄。 */
            CandHandle Handle;
            /** @brief 共享持有的入站载体。 */
            SharedIoCarrier Inbound;
            /** @brief 借用至提交等待结束的预读缓冲。 */
            ProbeBuf* Buffer{nullptr};
            /** @brief 按值持有的取消控制。 */
            RecognitionControl Control;
            /** @brief 本次识别的有效截止时刻。 */
            RecognitionControl::Clock::time_point Deadline{};
        };

        /** @brief 配置模式增量预读和准备期间的状态。 */
        struct ConfiguredProbeState
        {
            /** @brief 当前识别结果。 */
            RecognizeResult Result;
            /** @brief 按值持有的候选句柄。 */
            CandHandle Handle;
            /** @brief 共享持有的入站载体。 */
            SharedIoCarrier Inbound;
            /** @brief 借用至识别等待结束的预读缓冲。 */
            ProbeBuf* Buffer{nullptr};
            /** @brief 按值持有的取消控制。 */
            RecognitionControl Control;
            /** @brief 本次识别的有效截止时刻。 */
            RecognitionControl::Clock::time_point Deadline{};
            /** @brief 下一次预读所需的总字节边界。 */
            std::size_t Required{0};
            /** @brief 准备回调是否指定了大于当前长度的读取边界。 */
            bool HasPrepareBoundary{false};
        };

        /** @brief 一轮准备得到的候选或继续读取标志。 */
        struct PreparedProbeResult final
        {
            /** @brief 已准备且可进入提交阶段的候选。 */
            std::optional<PrepCand> Candidate;
            /** @brief 是否需要继续预读。 */
            bool NeedMore{false};
        };

    public:
        /**
         * @brief 按值接收识别 Profile 和诊断上下文。
         * @param Profile 共享的不可变识别 Profile，可为空。
         * @param Trace 按值接收的诊断上下文。
         */
        explicit ConfigMode(
            SharedProfile Profile,
            Prism::Diagnose::LogContext Trace = Prism::Diagnose::CaptureCurrentContext())
            : Profile_(std::move(Profile)), Trace_(std::move(Trace))
        {
        }

        /**
         * @brief 使用调用方持有的预读缓冲执行配置候选识别。
         * @param Inbound 按值持有的入站载体。
         * @param Buffer 借用至等待结束的连接级预读缓冲。
         * @param Control 按值接收的取消与截止时间控制。
         * @return 等待识别结束并返回结果；Profile、载体或模式无效时返回 NoMatch，控制无法启用时返回 IoError。
         * @note 调用方须保活本对象和 Buffer 至等待结束；无效输入或控制无法启用时结果不返还载体。
         */
        [[nodiscard]] auto Recognize(SharedIoCarrier Inbound, ProbeBuf& Buffer,
                                     RecognitionControl Control = {})
            -> Net::awaitable<RecognizeResult>;

    private:
        /**
         * @brief 执行单候选的增量预读、路由、准备和一次性提交。
         * @param State 按值持有的探测状态；其中缓冲借用至等待结束。
         * @return 等待识别结束并返回识别结果。
         * @note 调用方须保活本对象和借用缓冲至等待结束。
         */
        auto RunProbe(ConfiguredProbeState State)
            -> Net::awaitable<RecognizeResult>;

        /**
         * @brief 检查结构匹配和 TLS 路由并更新探测状态。
         * @param[in,out] State 调用期间借用的探测状态。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 可以准备、需要更多数据或已完成。
         */
        auto InspectProbe(ConfiguredProbeState& State, const ProbeSnapshot& Snapshot)
            -> ProbeProgress;

        /**
         * @brief 准备候选或更新继续预读的边界。
         * @param[in,out] State 借用至等待结束的探测状态。
         * @param Snapshot 借用至等待结束的预读快照。
         * @return 等待准备或控制终态后返回候选和继续读取标志。
         * @note 调用方须保活本对象及两个借用参数至等待结束。
         */
        auto PrepareCandidate(ConfiguredProbeState& State, const ProbeSnapshot& Snapshot)
            -> Net::awaitable<PreparedProbeResult>;

    private:
        /**
         * @brief 合并调用方截止时刻与 Profile 超时预算。
         * @param Control 调用期间借用的控制配置。
         * @return 有效截止时刻；预算未启用时沿用调用方截止时刻。
         */
        [[nodiscard]] auto EffectiveDeadline(const RecognitionControl& Control) const
            -> RecognitionControl::Clock::time_point;

        /**
         * @brief 将候选身份、协议和 scheme 写入结果。
         * @param[in,out] Result 接收字段的结果。
         * @param Handle 调用期间借用的候选句柄。
         */
        static auto InitializeResult(RecognizeResult& Result, const CandHandle& Handle)
            -> void;

        /**
         * @brief 归一化识别状态、错误和污染标志。
         * @param Request 调用期间借用的结果指针及待写入状态。
         */
        static auto SetStatus(ResultStatusRequest Request)
            -> void;

        /**
         * @brief 检查取消或超时并构造带回放的终态。
         * @param Request 调用期间借用的结果、控制、缓冲和入站载体。
         * @return 已设置控制终态时为 true，否则为 false。
         */
        static auto SetControlTerminal(TerminalRequest Request)
            -> bool;

        /**
         * @brief 根据有效截止时刻计算剩余预算。
         * @param Budget 调用期间借用的原始预算。
         * @param Deadline 有效截止时刻。
         * @return 预算副本；有限截止时刻已到时超时值为零。
         */
        static auto RemainingBudget(const RecognitionBudget& Budget,
                                    RecognitionControl::Clock::time_point Deadline)
            -> RecognitionBudget;

        /**
         * @brief 提交准备结果并处理控制终态及载体清理。
         * @param Request 按值接收的提交输入；其中缓冲借用至等待结束。
         * @return 等待提交或控制处理结束并返回识别结果。
         * @note 调用方须保活本对象和借用缓冲至等待结束；清理异常会传播。
         */
        auto CommitPrepared(CommitRequest Request)
            -> Net::awaitable<RecognizeResult>;

        /**
         * @brief 运行候选准备并处理取消、期限和试探预算。
         * @param Request 按值接收的准备输入；其中控制和结果借用至等待结束。
         * @return 等待准备或控制处理结束，返回准备结果及受控状态。
         * @note 调用方须保活本对象及借用状态至等待结束。
         */
        auto Prepare(PrepareRequest Request)
            -> Net::awaitable<detail::ControlRaceResult<PrepareResult>>;

        /**
         * @brief 归一化提交状态并更新识别结果。
         * @param[in,out] Result 接收提交状态和载体的结果。
         * @param[in,out] Committed 需要归一化的提交结果。
         * @param Handle 调用期间借用的候选句柄。
         */
        static auto NormalizeCommit(RecognizeResult& Result, CommitResult& Committed,
                                    const CandHandle& Handle)
            -> void;

        /** @brief 共享的识别配置。 */
        SharedProfile Profile_;
        /** @brief 提交阶段使用的诊断上下文。 */
        Prism::Diagnose::LogContext Trace_;
    };
} // namespace Prism::Recognition
