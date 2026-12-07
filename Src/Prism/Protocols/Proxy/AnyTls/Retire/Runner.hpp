/** @file Runner.hpp @brief AnyTLS 传输退休操作定义。 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Api.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Callback.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Executor.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Retire/Runner.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Write/Transfer.hpp>

#include <boost/asio/this_coro.hpp>

#include <cstddef>
#include <exception>
#include <expected>
#include <memory>

namespace Prism::Anytls::Detail
{
    [[nodiscard]] inline auto TransferRetire::RetireOnExecutor(std::shared_ptr<OperationTicket> Ticket)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Ticket->MarkStarted();
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        AttemptPhysicallyComplete_ = false;
        std::expected<void, Prism::Fault::Failure> FirstFailure;
        std::exception_ptr FirstException;
        bool AllDrained = true;
        if (RootPlane_)
        {
            if (auto* Mux = RootPlane_->Mux(); Mux && Mux->Session)
            {
                MuxRetirementAttempt Attempt{Mux->Session, MuxCancelAttempted_, MuxCloseAttempted_,
                    AllDrained, FirstFailure, FirstException};
                co_await RetireMuxSession(Attempt);
            }
        }
        if (!CancelAttempted_)
        {
            CancelAttempted_ = true;
            try
            {
                const auto Cancel = Transport_->Cancel();
                CancelAccepted_ = static_cast<bool>(Cancel);
                if (!Cancel)
                    KeepFirstRetirementFailure(FirstFailure, Cancel.error());
            }
            catch (...)
            {
                FirstException = std::current_exception();
                FirstFailure = std::unexpected(FailureFromRetirementException(FirstException));
            }
        }
        if (!CloseAttempted_)
        {
            try
            {
                const auto Close = Transport_->Close();
                CloseAttempted_ = static_cast<bool>(Close);
                if (!Close)
                    KeepFirstRetirementFailure(FirstFailure, Close.error());
            }
            catch (...)
            {
                const auto Exception = std::current_exception();
                if (!FirstException)
                    FirstException = Exception;
                KeepFirstRetirementFailure(FirstFailure, FailureFromRetirementException(Exception));
            }
        }

        for (std::size_t Index = 0;; ++Index)
        {
            bool Found = false;
            const auto Activity = RetirementActivityAt(Transport_, Index, Found);
            if (!Found)
                break;
            if (!Activity)
            {
                AllDrained = false;
                KeepFirstRetirementFailure(FirstFailure,
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                continue;
            }
            std::expected<void, Prism::Fault::Failure> Drained;
            try
            {
                Drained = co_await Activity->Drain();
            }
            catch (...)
            {
                const auto Exception = std::current_exception();
                if (!FirstException)
                    FirstException = Exception;
                Drained = std::unexpected(FailureFromRetirementException(Exception));
            }
            if (!Drained)
            {
                KeepFirstRetirementFailure(FirstFailure, Drained.error());
            }
            if (!Activity->IsRetired())
                AllDrained = false;
        }

        if (FirstException)
            PublishRetirementFatal(Reclaimer_->Executor(), FirstException);
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        if (!AllDrained)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        AttemptPhysicallyComplete_ = true;
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Anytls::Detail
