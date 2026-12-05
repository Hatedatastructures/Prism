/**
 * @file AcctDrain.hpp
 * @brief 账户撤销及其会话和租约排空。
 */
#pragma once

#include <Prism/Account/Account.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Shutdown/Detail/Types.hpp>
#include <Prism/Operations/CmdModel.hpp>
#include <Prism/Runtime/Session/SessReg.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <chrono>
#include <expected>
#include <memory>
#include <system_error>

namespace Prism::Application::OperationsDrain
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief 管理面操作使用的应用运行时状态。 */
    using RuntimeState = Prism::Application::App::AppState;
    /** @brief 关闭阶段的成功或失败结果。 */
    using ShutdownOutcome = Prism::Application::Shutdown::ShutdownOutcome;
    /** @brief 关闭阶段使用的绝对期限。 */
    using ShutdownDeadline = Prism::Application::Shutdown::ShutdownDeadline;

    /**
     * @brief 判断账户撤销失败是否可由短暂准入占用恢复。
     * @param Failure 待检查的撤销失败。
     * @return WouldBlock 或注册表 Busy 时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsTransientAdmissionBusy(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        const auto RegistryBusy = Prism::Account::MakeFailure(Prism::Account::FailureReason::Busy);
        return Failure.Code == Prism::Fault::Code::WouldBlock ||
            (Failure.Native && Failure.Native == RegistryBusy.Native);
    }

    /**
     * @brief 账户准入繁忙时异步重试撤销。
     * @param Store 非空账户存储句柄，须保持有效至协程结束。
     * @param Id 要撤销的账户标识。
     * @param Deadline 准入繁忙时判断是否超期的时间；定时等待可能越过该时间。
     * @return 等待撤销成功；非短暂失败、检查到超期或定时器出错时返回原因。
     */
    [[nodiscard]] inline auto RevokeUntilReady(const std::shared_ptr<Prism::Account::AccountStore>& Store,
                                               const Prism::AccountId Id, const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        for (;;)
        {
            const auto Revoked = Store->Revoke(Id);
            if (Revoked)
            {
                co_return ShutdownOutcome{};
            }
            if (!IsTransientAdmissionBusy(Revoked.error()))
            {
                co_return std::unexpected(Revoked.error());
            }
            if (std::chrono::steady_clock::now() >= Deadline)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
            }
            Net::steady_timer Retry(co_await Net::this_coro::executor);
            Retry.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code WaitError;
            co_await Retry.async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
            if (WaitError)
            {
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(WaitError)));
            }
        }
    }

    /**
     * @brief 等待已撤销账户的会话和租约退休。
     * @param State 运行时句柄，须保持有效至协程结束。
     * @param Binding 账户代次绑定句柄，须保持有效至协程结束。
     * @param Deadline 等待租约的绝对期限。
     * @return 等待会话和租约退休；失败时返回首个原因。
     */
    [[nodiscard]] inline auto
    DrainAccountSessions(const std::shared_ptr<RuntimeState>& State,
                         const std::shared_ptr<const Prism::Account::AcctBind>& Binding,
                         const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State || !Binding)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto Runtime = Binding->Runtime();
        if (!Runtime)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (!State->Listeners.empty())
        {
            const auto Sessions = co_await State->Listeners.front()->Registry().CancelAccountAndDrain(
                Binding->AccountId(), Runtime->RuntimeIdentity());
            if (!Sessions)
            {
                co_return std::unexpected(Sessions.error());
            }
        }
        const auto Leases = co_await Runtime->WaitForNoActiveConnections(Deadline);
        if (!Leases)
        {
            co_return std::unexpected(Leases.error());
        }
        if (!State->Listeners.empty())
        {
            const auto GateReleased = State->Listeners.front()->Registry().ReleaseAccountRuntimeGate(
                Binding->AccountId(), Runtime->RuntimeIdentity());
            if (!GateReleased)
            {
                co_return std::unexpected(GateReleased.error());
            }
        }
        co_return ShutdownOutcome{};
    }

    /** @brief 一次账户撤销操作所拥有的绑定、命令值和绝对截止时间。 */
    struct AccountRevokeRequest final
    {
        /** @brief 撤销目标的账户代次绑定。 */
        std::shared_ptr<const Prism::Account::AcctBind> Binding;
        /** @brief 账户撤销命令。 */
        Prism::Operations::RevokeCommand Command;
        /** @brief 撤销重试与租约等待使用的绝对期限。 */
        ShutdownDeadline Deadline;
    };

    /**
     * @brief 执行已接受的账户撤销，并等待可选的账户范围真实排空。
     * @param State 按值持有的运行时句柄；为空时返回阻断。
     * @param Request 按值持有的绑定、命令与绝对截止时间。
     * @return 等待撤销及所需排空结束；成功无值，失败时返回原因。
     * @note 执行时读取的活动代次快照和传入绑定在相关等待期间保持存活。
     */
    [[nodiscard]] inline auto RevokeAndDrainAccount(std::shared_ptr<RuntimeState> State,
                                                    AccountRevokeRequest Request)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto Generation = State->ActiveGenerationSnapshot();
        if (!Generation)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (!Generation->Accounts.Store)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (!Request.Binding)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (Request.Binding->AccountId() != Request.Command.Account)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto Runtime = Request.Binding->Runtime();
        if (!Runtime)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto Revoked =
            co_await RevokeUntilReady(Generation->Accounts.Store, Request.Command.Account, Request.Deadline);
        if (!Revoked)
        {
            co_return std::unexpected(Revoked.error());
        }
        if (!Request.Command.CloseSessions)
        {
            co_return ShutdownOutcome{};
        }
        co_return co_await DrainAccountSessions(State, Request.Binding, Request.Deadline);
    }

} // namespace Prism::Application::OperationsDrain
