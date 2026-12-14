/**
 * @file Mode.hpp
 * @brief MixedTrial 串行试探识别协调器。
 */

#pragma once

#include <Prism/Runtime/Recognition/Trial/Clean.hpp>
#include <Prism/Runtime/Recognition/Trial/Picker.hpp>
#include <Prism/Runtime/Recognition/Trial/Planner.hpp>
#include <Prism/Runtime/Recognition/Trial/Prepare.hpp>
#include <Prism/Runtime/Recognition/Trial/Types.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <optional>
#include <utility>
#include <vector>

namespace Prism::Recognition
{

    namespace Net = boost::asio;

    /**
     * @class TrialMode
     * @brief 串行协调结构检查、认证试探、候选决策和提交清理。
     */
    class TrialMode
    {
    private:
        /** @brief 单轮混合试探的预读进度。 */
        enum class ProbeProgress
        {
            /** @brief 存在可准备的结构候选。 */
            Ready,
            /** @brief 需要继续预读。 */
            NeedMore,
            /** @brief 已写入最终结果。 */
            Complete,
        };

        /** @brief 构造一轮试探状态所需的拥有值和借用缓冲。 */
        struct TrialInput final
        {
            /** @brief 共享持有的识别 Profile。 */
            SharedProfile Profile;
            /** @brief 当前识别结果。 */
            RecognizeResult Result;
            /** @brief 共享持有的入站载体。 */
            SharedIoTransport Inbound;
            /** @brief 借用至识别等待结束的预读缓冲。 */
            ProbeBuf* Buffer{nullptr};
            /** @brief 按值持有的取消控制。 */
            RecognitionControl Control;
            /** @brief 按值持有的诊断上下文。 */
            Prism::Diagnose::LogContext Trace;
        };

        /** @brief 混合试探过程中保存的候选、缓冲和控制状态。 */
        struct TrialState final
        {
            /** @brief 当前识别结果。 */
            RecognizeResult Result;
            /** @brief 共享持有的入站载体。 */
            SharedIoTransport Inbound;
            /** @brief 借用至识别等待结束的预读缓冲。 */
            ProbeBuf* Buffer{nullptr};
            /** @brief 按值持有的取消控制。 */
            RecognitionControl Control;
            /** @brief 本次识别的有效截止时刻。 */
            RecognitionControl::Clock::time_point Deadline{};
            /** @brief 尚未被拒绝的候选编号。 */
            std::vector<CandidateId> Active;
            /** @brief 当前通过结构检查的候选编号。 */
            std::vector<CandidateId> Structural;
            /** @brief 当前轮使用的预读快照。 */
            ProbeSnapshot Snapshot{};
            /** @brief 下一次预读所需的总字节边界。 */
            std::size_t Required{0};
            /** @brief 需要更多数据的候选提示的下一总字节边界。 */
            std::size_t CandidateRequired{0};
            /** @brief 是否已执行首字节索引。 */
            bool Indexed{false};
            /** @brief 上一轮准备是否需要更多数据。 */
            bool PreparedNeedMore{false};
            /** @brief 是否已回退到通用异步试探路径并初始化 Active 列表。 */
            bool AsyncFallbackInitialized{false};
            /** @brief 跨多轮 NeedMore 复用的同步分类器过滤状态。 */
            FastClassifyState ClassifyState{};
            /** @brief 候选索引与结构检查计划。 */
            TrialPlan Plan;
            /** @brief 路由、胜者与结果归一化逻辑。 */
            TrialPick Decision;
            /** @brief 提交与控制终态清理逻辑。 */
            TrialClean Cleanup;

            /**
             * @brief 接管试探输入并计算初始截止时刻和读取边界。
             * @param Input 按值接收的识别输入；其中缓冲由调用方保活。
             */
            explicit TrialState(TrialInput Input);
        };

    public:
        /**
         * @brief 按值接收识别 Profile 和诊断上下文。
         * @param Profile 共享的不可变识别 Profile，可为空。
         * @param Trace 按值接收的诊断上下文。
         */
        explicit TrialMode(SharedProfile Profile,
            Prism::Diagnose::LogContext Trace = Prism::Diagnose::CaptureCurrentContext())
            : Profile_(std::move(Profile)), Trace_(std::move(Trace))
        {
        }

        /**
         * @brief 使用调用方持有的预读缓冲串行试探候选。
         * @param Inbound 按值持有的入站载体。
         * @param Buffer 借用至等待结束的连接级预读缓冲。
         * @param Control 按值接收的取消与截止时间控制。
         * @return 等待识别结束并返回结果；输入或 Profile 模式无效时返回 NoMatch。
         * @note 调用方须保活本对象和 Buffer 至等待结束；无效输入时结果不返回载体，也不显式关闭或排空。
         */
        [[nodiscard]] auto Recognize(SharedIoTransport Inbound, ProbeBuf& Buffer,
            RecognitionControl Control = {})
            -> Net::awaitable<RecognizeResult>;

    private:
        /**
         * @brief 候选需要更多数据时计算非定长读取窗口。
         * @param State 调用期间借用的试探状态。
         * @return 窗口的最大字节数；返回零时使用定长边界读取。
         */
        [[nodiscard]] auto ProbeWindow(const TrialState& State) const
            -> std::size_t;

        /**
         * @brief 按当前控制状态完成一次受控增量预读。
         * @param[in,out] State 借用至等待结束的试探状态。
         * @return 等待预读或控制处理结束；可以继续检查时为 true，否则为 false。
         * @note 调用方须保活本对象及 State 包含的借用缓冲至等待结束。
         */
        auto EnsureProbe(TrialState& State)
            -> Net::awaitable<bool>;

        /**
         * @brief 完成首字节索引、结构检查和 TLS 路由收敛。
         * @param[in,out] State 调用期间借用的试探状态。
         * @return 可以准备、需要更多数据或已完成。
         */
        auto InspectProbe(TrialState& State)
            -> ProbeProgress;

        /**
         * @brief 运行候选准备并处理受控终态。
         * @param[in,out] State 借用至等待结束的试探状态。
         * @return 等待准备或控制处理结束；受控终态时为空，否则返回本轮结果。
         * @note 调用方须保活本对象及 State 包含的借用缓冲至等待结束。
         */
        auto PrepareTrial(TrialState& State)
            -> Net::awaitable<std::optional<MixedTrialAttemptResult>>;

        /**
         * @brief 串行执行混合试探直至产生结果。
         * @param State 按值持有的试探状态；其中缓冲借用至等待结束。
         * @return 等待识别结束并返回识别结果。
         * @note 调用方须保活本对象和借用缓冲至等待结束。
         */
        auto RunTrial(TrialState State)
            -> Net::awaitable<RecognizeResult>;

    private:
        /** @brief 共享的识别配置。 */
        SharedProfile Profile_;
        /** @brief 提交阶段使用的诊断上下文。 */
        Prism::Diagnose::LogContext Trace_;
    };

} // namespace Prism::Recognition
