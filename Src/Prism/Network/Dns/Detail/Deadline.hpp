/**
 * @file Deadline.hpp
 * @brief DNS 尝试级截止时刻与连接定时器管理。
 * @note 端点解析、建连和收发共用绝对时刻；定时器操作须在串行执行域进行。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Dns/TryExpiry.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <concepts>
#include <cstdint>
#include <memory>
#include <utility>

namespace Prism::Network::Dns::Detail
{

    namespace Net = boost::asio;

    /**
     * @struct DeadlineState
     * @brief 连接级 deadline 定时器与代次。
     * @details 过年代次的回调不影响当前操作。
     */
    struct DeadlineState
    {
        /**
         * @brief 构造定时器
         * @param Executor 连接所用执行器
         */
        explicit DeadlineState(Net::any_io_executor Executor) : Timer(std::move(Executor))
        {
        }

        /** @brief 本连接当前操作的 deadline 定时器。 */
        Net::steady_timer Timer;
        /** @brief 当前操作代次；武装时和成功解除后递增。 */
        std::uint64_t Epoch{0};
        /** @brief 定时器到期后尝试取消 I/O 的代次。 */
        std::uint64_t FiredEpoch{0};
    };

    /**
     * @brief deadline 武装要求：状态内嵌定时器并提供在途 I/O 取消。
     * @tparam T 待检查的连接状态类型。
     */
    template <typename T>
    concept DeadlineTarget = requires(T StateObject, boost::system::error_code& ErrorCode) {
        StateObject.Deadline.Timer;
        StateObject.CancelPending(ErrorCode);
    };

    /**
     * @brief deadline 定时器完成：到期取消本连接在途 I/O
     * @tparam State 包含 deadline 和取消操作的连接状态类型。
     * @param StateValue 真实共享连接状态
     * @param Epoch 武装时的操作代次
     * @param ErrorCode 定时器完成码
     * @note 取消操作的错误码被忽略。
     */
    template <DeadlineTarget State>
    auto OnDeadlineFired(const std::shared_ptr<State>& StateValue, const std::uint64_t Epoch,
        const boost::system::error_code ErrorCode)
        -> void
    {
        if (ErrorCode)
        {
            return; // 已解除或重新武装：本代次不再有动作
        }
        if (Epoch != StateValue->Deadline.Epoch)
        {
            return; // 迟到成功回调：操作已被新代次取代，不能触碰当前 I/O
        }
        StateValue->Deadline.FiredEpoch = Epoch;
        boost::system::error_code Ignore;
        StateValue->CancelPending(Ignore);
    }

    /**
     * @brief 以绝对 deadline 武装定时器
     * @tparam State 包含 deadline 和取消操作的连接状态类型。
     * @param StateValue 真实共享连接状态；handler 持同一 owner
     * @param Deadline 本次尝试的绝对截止时刻
     * @return 本次武装的代次；解除武装后该代次立即作废
     */
    template <DeadlineTarget State>
    [[nodiscard]] auto ArmDeadline(const std::shared_ptr<State>& StateValue, const TryExpiry Deadline)
        -> std::uint64_t
    {
        auto& Watch = StateValue->Deadline;
        const auto Epoch = ++Watch.Epoch;
        Watch.Timer.expires_at(Deadline.At());
        Watch.Timer.async_wait([StateValue, Epoch](const boost::system::error_code ErrorCode)
            { OnDeadlineFired(StateValue, Epoch, ErrorCode); });
        return Epoch;
    }

    /**
     * @brief 解除武装并作废本代次已排队的回调
     * @tparam State 包含 deadline 和取消操作的连接状态类型。
     * @param StateValue 真实共享连接状态
     */
    template <DeadlineTarget State>
    auto DisarmDeadline(const std::shared_ptr<State>& StateValue)
        -> void
    {
        StateValue->Deadline.Timer.cancel();
        ++StateValue->Deadline.Epoch;
    }

    /**
     * @brief 映射本连接 deadline 错误
     * @tparam State 包含 deadline 和取消操作的连接状态类型。
     * @param ErrorCode 底层 I/O 错误
     * @param StateValue 真实共享连接状态
     * @param Epoch 当前操作代次
     * @return 错误为 operation_aborted 且记录的到期代次匹配时返回 Timeout；否则返回原错误。
     */
    template <DeadlineTarget State>
    [[nodiscard]] auto MapDeadlineError(const boost::system::error_code ErrorCode,
        const std::shared_ptr<State>& StateValue, const std::uint64_t Epoch)
        -> boost::system::error_code
    {
        if (ErrorCode == Net::error::operation_aborted && StateValue->Deadline.FiredEpoch == Epoch)
        {
            return make_error_code(Error::Timeout);
        }
        return ErrorCode;
    }

    /**
     * @class DeadlineScope
     * @brief 一次 I/O 的 deadline 作用域：构造武装、析构解除。
     * @tparam State 包含 deadline 和取消操作的连接状态类型。
     * @details 作用域内各段共用绝对截止时刻。
     * @note 定时器回调共享持有连接状态；解除武装使该代次的迟到回调失效。
     */
    template <DeadlineTarget State>
    class DeadlineScope
    {
    public:
        /**
         * @brief 武装本次操作的 deadline
         * @param StateValue 真实共享连接状态
         * @param Deadline 本次尝试的绝对截止时刻
         */
        DeadlineScope(std::shared_ptr<State> StateValue, const TryExpiry Deadline)
            : State_(std::move(StateValue)), Epoch_(ArmDeadline(State_, Deadline))
        {
        }

        /**
         * @brief 禁止复制截止作用域。
         * @param 1 被禁止复制的作用域。
         */
        DeadlineScope(const DeadlineScope&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的作用域。
         * @return 此操作已禁用。
         */
        auto operator=(const DeadlineScope&) -> DeadlineScope& = delete;

        /**
         * @brief 禁止移动截止作用域。
         * @param 1 被禁止移动的作用域。
         */
        DeadlineScope(DeadlineScope&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的作用域。
         * @return 此操作已禁用。
         */
        auto operator=(DeadlineScope&&) -> DeadlineScope& = delete;

        /** @brief 解除定时器并使本代次失效。 */
        ~DeadlineScope()
        {
            DisarmDeadline(State_);
        }

        /**
         * @brief 本代次 I/O 错误的正式值
         * @param ErrorCode 底层 I/O 错误
         * @return deadline 到期导致的取消映射为 Timeout，其余原样返回
         */
        [[nodiscard]] auto Map(const boost::system::error_code ErrorCode) const
            -> boost::system::error_code
        {
            return MapDeadlineError(ErrorCode, State_, Epoch_);
        }

    private:
        /** @brief 在作用域内共享持有的连接状态。 */
        std::shared_ptr<State> State_;
        /** @brief 本次武装取得的定时器代次。 */
        std::uint64_t Epoch_{0};
    };

} // namespace Prism::Network::Dns::Detail
