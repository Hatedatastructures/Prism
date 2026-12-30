/**
 * @file Resolve.hpp
 * @brief 上游 DNS 单次和并发查询实现。
 */
#pragma once

#include <Prism/Network/Dns/Detail/Upstream/State.hpp>

namespace Prism::Network::Dns::Detail
{
    [[nodiscard]] inline auto UpstreamState::ResolveOwned(std::shared_ptr<UpstreamState> Owner,
        UpstreamRequest Request)
        -> Net::awaitable<QueryResult>
    {
        const auto Parsed = Prism::Network::DomainName::Parse(Request.Domain);
        if (!Parsed)
        {
            QueryResult Failed;
            if (Parsed.error().Native)
            {
                Failed.Error = ResolverFailureFromNative(Parsed.error().Native);
            }
            else
            {
                Failed.Error = Parsed.error();
            }
            co_return Failed;
        }
        auto Reservation = Owner->Ids_.TryAcquire();
        if (!Reservation)
        {
            QueryResult Failed;
            Failed.Error = Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable, {}};
            co_return Failed;
        }
        auto Query = std::make_shared<EncodedQuery>(*Parsed,
            QueryParameters{Reservation->Id(), Request.QueryType, 1, 0}, std::move(*Reservation));
        if (!EncodeQuery(*Query))
        {
            QueryResult Failed;
            Failed.Error = Prism::Fault::Failure{Prism::Fault::Code::ProtocolError, {}};
            co_return Failed;
        }

        if (Owner->Servers_.empty())
        {
            QueryResult Failed;
            Failed.Error = Prism::Fault::Failure{Prism::Fault::Code::UnsupportedAddress, {}};
            co_return Failed;
        }
        if (Owner->Mode_ == Mode::Fallback)
        {
            co_return co_await Owner->ResolveFallback(Query);
        }
        if (Owner->Servers_.size() == 1)
        {
            const auto ServerConfig = Owner->Servers_.front();
            co_return co_await Owner->Query_.Query(ServerConfig, Query->Bytes(), Query->Identity);
        }

        if (!Request.FacadeOwner)
        {
            QueryResult Failed;
            Failed.Error = Prism::Fault::Failure{Prism::Fault::Code::NotSupported, {}};
            co_return Failed;
        }
        auto ConcurrentOwner = Owner;
        co_return co_await Owner->ResolveConcurrent(std::move(Query), std::move(ConcurrentOwner));
    }

    [[nodiscard]] inline auto UpstreamState::ResolveConcurrent(std::shared_ptr<EncodedQuery> Query,
        std::shared_ptr<UpstreamState> Owner)
        -> Net::awaitable<QueryResult>
    {
        const auto Total = Servers_.size();
        using CompletionTimer = Net::steady_timer;
        auto Batch = std::make_shared<ConcurrentResolveState<CompletionTimer>>();
        Batch->Owner = std::move(Owner);
        Batch->Executor = Ex_;
        Batch->Servers = Servers_;
        Batch->ModeValue = Mode_;
        Batch->Query = std::move(Query);
        Batch->Total = Total;
        Batch->Results = std::make_shared<std::vector<QueryResult>>(Total);
        Batch->Ready = std::make_shared<std::vector<std::atomic_bool>>(Total);
        for (auto& Ready : *Batch->Ready)
        {
            Ready.store(false, std::memory_order_relaxed);
        }
        Batch->Completed = std::make_shared<std::atomic<std::size_t>>(0);
        Batch->Completion = std::make_shared<CompletionTimer>(Ex_, Net::steady_timer::time_point::max());
        Batch->Cancels = std::make_shared<std::vector<std::shared_ptr<Net::cancellation_signal>>>();
        Batch->Cancels->reserve(Total);
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                throw boost::system::system_error(Net::experimental::error::channel_cancelled);
        }
        StartWorkers(Batch);

        std::exception_ptr Failure = Batch->StartFailure;
        bool HasWinner = false;
        std::size_t WinnerIndex = 0;
        if (!Failure)
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            std::size_t Observed = 0;
            try
            {
                while (true)
                {
                    if (!!Cancellation.cancelled())
                    {
                        Failure = std::make_exception_ptr(
                            boost::system::system_error(Net::experimental::error::channel_cancelled));
                        break;
                    }
                    const auto Completed = Batch->Completed->load(std::memory_order_acquire);
                    if (Completed != Observed)
                    {
                        Observed = Completed;
                        if (Batch->NotificationFailure)
                        {
                            Failure = Batch->NotificationFailure;
                            break;
                        }
                        if (Batch->ModeValue == Mode::First)
                        {
                            const auto Winner = FindFirstSuccess(Batch);
                            if (Winner)
                            {
                                HasWinner = true;
                                WinnerIndex = *Winner;
                                break;
                            }
                        }
                        if (Completed >= Batch->Started)
                            break;
                    }
                    (void)Batch->Completion->expires_at(Net::steady_timer::time_point::max());
                    boost::system::error_code WaitError;
                    co_await Batch->Completion->async_wait(
                        Net::redirect_error(Net::use_awaitable, WaitError));
                    if (WaitError && WaitError != Net::error::operation_aborted)
                        throw boost::system::system_error(WaitError);
                }
            }
            catch (...)
            {
                if (!!Cancellation.cancelled())
                    Failure = std::make_exception_ptr(
                        boost::system::system_error(Net::experimental::error::channel_cancelled));
                else
                    Failure = std::current_exception();
            }
        }

        if (Failure || HasWinner)
        {
            CancelWorkers(Batch, Failure);
            try
            {
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            }
            catch (...)
            {
                if (!Failure)
                {
                    Failure = std::current_exception();
                }
            }
            co_await JoinWorkers(Batch);
            if (!Failure && Batch->NotificationFailure)
                Failure = Batch->NotificationFailure;
        }

        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        if (HasWinner)
        {
            co_return std::move((*Batch->Results)[WinnerIndex]);
        }
        co_return SelectBest(*Batch->Results);
    }
} // namespace Prism::Network::Dns::Detail
