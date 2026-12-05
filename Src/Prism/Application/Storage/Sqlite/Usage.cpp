/** @file Usage.cpp @brief 将账户持久请求调度到 SQLite owner 执行域。 */

#include <Prism/Application/Storage/Sqlite/Detail/Usage.hpp>
#include <Prism/Application/Storage/StoreRun.hpp>
#include <Prism/Application/Storage/UseLedger.hpp>

#include <stdexcept>
#include <utility>

namespace Prism::Application::Storage
{

    Usage::Usage(std::shared_ptr<StoreRun> Owner)
        : Owner_(std::move(Owner))
    {
        if (!Owner_)
        {
            throw std::invalid_argument("storage owner required");
        }
    }

    auto Usage::ResolveCycle(Account::UsageCycleRequest Request)
        -> boost::asio::awaitable<std::expected<Account::UsageCycle, Fault::Failure>>
    {
        const auto Owner = Owner_;
        co_return co_await Owner->Domain()->Execute(
            [Owner, Request = std::move(Request)]
            { return UseLedger(Owner->Ledger()).ResolveCycle(Request); });
    }

    auto Usage::Read(Account::UsageReadRequest Request)
        -> boost::asio::awaitable<std::expected<Account::UsageSnapshot, Fault::Failure>>
    {
        const auto Owner = Owner_;
        co_return co_await Owner->Domain()->Execute([Owner, Request = std::move(Request)]
                                                    { return UseLedger(Owner->Ledger()).Read(Request); });
    }

    auto Usage::Reserve(Account::UsageReservationRequest Request)
        -> boost::asio::awaitable<std::expected<Account::UsageReservation, Fault::Failure>>
    {
        const auto Owner = Owner_;
        co_return co_await Owner->Domain()->Execute(
            [Owner, Request = std::move(Request)] { return UseLedger(Owner->Ledger()).Reserve(Request); });
    }

    auto Usage::Settle(Account::UsageSettlementRequest Request)
        -> boost::asio::awaitable<std::expected<Account::UsageSnapshot, Fault::Failure>>
    {
        const auto Owner = Owner_;
        co_return co_await Owner->Domain()->Execute([Owner, Request = std::move(Request)]
                                                    { return UseLedger(Owner->Ledger()).Settle(Request); });
    }

    auto Usage::Adjust(Account::UsageAdjustmentRequest Request)
        -> boost::asio::awaitable<std::expected<Account::UsageSnapshot, Fault::Failure>>
    {
        const auto Owner = Owner_;
        co_return co_await Owner->Domain()->Execute([Owner, Request = std::move(Request)]
                                                    { return UseLedger(Owner->Ledger()).Adjust(Request); });
    }

} // namespace Prism::Application::Storage
