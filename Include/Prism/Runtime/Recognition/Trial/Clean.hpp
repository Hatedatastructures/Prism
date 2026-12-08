/**
 * @file Clean.hpp
 * @brief MixedTrial 的 deadline、cancel 和 transport cleanup owner。
 */

#pragma once

#include <Prism/Runtime/Recognition/Trial/Picker.hpp>
#include <Prism/Runtime/Recognition/Trial/Types.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <utility>

namespace Prism::Recognition
{

    /**
     * @class TrialClean
     * @brief 统一处理控制终态、replay 结果和 commit 后 transport 所有权。
     * @note 控制终态按请求取消等待；清理提交结果时按载体别名关系去重。
     */
    class TrialClean
    {
    public:
        /**
         * @brief 按值接收识别配置和诊断上下文。
         * @param Profile 非空的共享识别配置。
         * @param Trace 按值接收的诊断上下文。
         */
        explicit TrialClean(SharedProfile Profile,
            Prism::Diagnose::LogContext Trace = Prism::Diagnose::CaptureCurrentContext())
            : Profile_(std::move(Profile)), Trace_(std::move(Trace))
        {
        }

        /**
         * @brief 合并调用方截止时刻与 Profile 超时预算。
         * @param Control 调用期间借用的控制配置。
         * @return 有效截止时刻；预算未启用时沿用调用方截止时刻。
         */
        [[nodiscard]] auto EffectiveDeadline(const RecognitionControl& Control) const
            -> RecognitionControl::Clock::time_point;

        /**
         * @brief 检查取消或超时并构造带回放的终态。
         * @param Request 调用期间借用的结果、控制、缓冲和入站载体；这些指针均须非空。
         * @return 已设置控制终态时为 true，否则为 false。
         */
        [[nodiscard]] auto SetControlTerminal(MixedTrialTerminalRequest Request) const
            -> bool;

        /**
         * @brief 提交准备结果并处理受控终态及载体清理。
         * @param Request 按值接收的提交输入；其中非空缓冲指针借用至等待结束。
         * @return 等待提交或控制事件结束并返回识别结果。
         * @note 调用方须保活本对象及借用的缓冲至等待结束；清理异常会传播。
         */
        auto CommitPrepared(MixedTrialCommitRequest Request) const
            -> Net::awaitable<RecognizeResult>;

    private:
        /** @brief 共享的识别配置。 */
        SharedProfile Profile_;
        /** @brief 提交阶段使用的诊断上下文。 */
        Prism::Diagnose::LogContext Trace_;
    };

} // namespace Prism::Recognition
