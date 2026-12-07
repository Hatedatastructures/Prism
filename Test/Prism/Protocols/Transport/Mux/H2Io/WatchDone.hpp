/**
 * @file WatchDone.hpp
 * @brief H2Mux 读取终态测试的看门狗完成回执。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <utility>

namespace
{
    namespace Net = boost::asio;
    /** @brief 测试使用的无值通知通道。 */
    using TestSignal = Net::experimental::channel<void(boost::system::error_code)>;
    /** @brief 测试使用的失败类型。 */
    using Failure = Prism::Fault::Failure;

    /**
     * @brief 在尚无失败时保存首个失败。
     * @param[in,out] First 当前首个失败槽；成功时接收 Candidate。
     * @param Candidate 候选失败，已有失败时不覆盖。
     */
    auto RecordFirstFailure(Failure& First, Failure Candidate)
        -> void
    {
        if (First.Succeeded() && Candidate.Failed())
            First = std::move(Candidate);
    }

    /** @brief 保存看门狗完成通知并记录失败。 */
    struct WatchdogCompletion final
    {
        /**
         * @brief 创建看门狗完成回执。
         * @param Executor 完成通知通道使用的执行器。
         */
        explicit WatchdogCompletion(Net::any_io_executor Executor) : Done(std::move(Executor), 1U)
        {
        }

        /**
         * @brief 记录首个失败。
         * @param Candidate 待记录的候选失败。
         */
        auto Record(Failure Candidate)
            -> void
        {
            RecordFirstFailure(FirstFailure, std::move(Candidate));
        }

        /** @brief 发送看门狗完成通知。 */
        auto Complete()
            -> void
        {
            (void)Done.try_send(boost::system::error_code{});
        }

        /**
         * @brief 将非取消错误记录为首个失败。
         * @param Error 待检查并转换的原生错误。
         */
        auto RecordError(const boost::system::error_code& Error)
            -> void
        {
            if (Error && Error != Net::error::operation_aborted)
                Record(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }

        /** @brief 通知看门狗操作已经完成。 */
        TestSignal Done;
        /** @brief 首个已记录失败，默认表示尚无失败。 */
        Failure FirstFailure;
    };
} // namespace
