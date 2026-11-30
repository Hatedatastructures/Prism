/** @file AuthenticationRetry.hpp @brief 账户短暂竞争时的有界异步认证重试。 */
#pragma once

#include <Prism/Account/Authenticator.hpp>
#include <Prism/Account/Failure.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_type.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <expected>
#include <system_error>
#include <utility>

namespace Prism::Account
{
    namespace Net = boost::asio;

    /** @brief 仅账户账本正在被其他执行域预约时允许重试。 */
    [[nodiscard]] inline auto IsAuthenticationBusy(const Prism::Fault::Failure& Failure) noexcept -> bool
    {
        return Failure.Code == Prism::Fault::Code::ResourceUnavailable &&
            Failure.Native == MakeFailure(FailureReason::Busy).Native;
    }

    /**
     * @brief 在当前 executor 非阻塞地重试短暂的账户竞争。
     * @param Attempt 拥有认证器和凭据的可调用对象，不得借用跨挂起点失效的数据。
     * @param Previous 前次认证失败；非 Busy 直接返回，不重试真实额度与凭据错误。
     * @return 成功的账户租约、原始认证错误或取消错误；调用方负责租约与连接的最终关闭。
     * @note 最多让出执行域四次；每次让出后重新检查取消，不阻塞或自旋工作线程。
     */
    template <typename Operation>
    [[nodiscard]] auto RetryAuthentication(Operation Attempt, Prism::Fault::Failure Previous)
        -> Net::awaitable<Prism::AuthenticationResult>
    {
        if (!IsAuthenticationBusy(Previous))
            co_return std::unexpected(Previous);
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Executor = co_await Net::this_coro::executor;
        for (std::size_t Index = 0; Index < 4; ++Index)
        {
            co_await Net::post(Executor, Net::as_tuple(Net::use_awaitable));
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            auto Result = Attempt();
            if (Result || !IsAuthenticationBusy(Result.error()))
                co_return Result;
            Previous = Result.error();
        }
        co_return std::unexpected(Previous);
    }
} // namespace Prism::Account
