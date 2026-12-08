/** @file TlsOwner.cpp @brief generation-owned 传输 callback 生命周期实现。 */

#include <Prism/Application/Composition/Provider/TlsOwner.hpp>
#include <Prism/Application/Composition/Recognition/Detail/Failure.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <expected>
#include <memory>
#include <system_error>
#include <type_traits>
#include <utility>

namespace Prism::Composition::Provider
{

    TlsOwner::DrainGuard::~DrainGuard()
    {
        Flag.clear(std::memory_order_release);
    }

    TlsOwner::~TlsOwner()
    {
        Close();
    }

    auto TlsOwner::Register(Recognition::CandidateRegistry& Registry)
        -> std::expected<void, Prism::Contract::ProviderFailure>
    {
        if (Registered_)
        {
            return std::unexpected(
                ProviderFailure(Prism::Contract::ProviderError::AlreadyBound, {}, "Carriers.Bind"));
        }
        Registered_ = true;
        for (std::size_t Index = 0; Index < Entries_.size(); ++Index)
        {
            const auto Accepted =
                Registry.RegisterTlsCarrier(Entries_[Index].Key, Entries_[Index].Id, MakeRegistration(Index));
            if (!Accepted)
            {
                return std::unexpected(ProviderFailure(Prism::Contract::ProviderError::DuplicateInstance,
                    Entries_[Index].Id, "Carriers.Id"));
            }
        }
        return {};
    }

    auto TlsOwner::Close() noexcept
        -> void
    {
        const auto Previous = Gate_.fetch_or(ClosedBit, std::memory_order_acq_rel);
        if ((Previous & CountMask) == 0U)
        {
            NotifyDrain();
        }
    }

    auto TlsOwner::Drain()
        -> Net::awaitable<std::expected<void, TransportFailure>>
    {
        Close();
        if (IsRetired())
        {
            co_return std::expected<void, TransportFailure>{};
        }
        if (Draining_.test_and_set(std::memory_order_acq_rel))
        {
            co_return std::unexpected(TransportFailure{Prism::Fault::Code::Blocked});
        }
        DrainGuard Guard{Draining_};
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Signal = std::make_shared<CallbackSignal>(co_await Net::this_coro::executor, 1);
        std::shared_ptr<CallbackSignal> Empty;
        if (!Waiter_.compare_exchange_strong(Empty, Signal, std::memory_order_acq_rel,
                std::memory_order_acquire))
        {
            co_return std::unexpected(TransportFailure{Prism::Fault::Code::Blocked});
        }

        while (ActiveCount() != 0U)
        {
            boost::system::error_code Error;
            co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                ClearWaiter(Signal);
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
        ClearWaiter(Signal);
        Entries_.clear();
        Retired_.store(true, std::memory_order_release);
        co_return std::expected<void, TransportFailure>{};
    }

    auto TlsOwner::IsRetired() const noexcept
        -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    TlsOwner::Invocation::~Invocation()
    {
        Lease = {};
        Owner->Leave();
    }

    TlsOwner::TlsOwner(std::vector<Entry> Values,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState)
        : Entries_(std::move(Values)), UseState_(std::move(UseState))
    {
    }

    template <typename Input>
    auto TlsOwner::RejectInput(Input Request, TransportFailure Cause)
        -> Net::awaitable<CarrierResult>
    {
        CarrierResult Result;
        const auto Failure =
            co_await Recognition::Detail::RetireTransportInput(std::move(Request.Inbound), Cause);
        Recognition::Detail::SetTransportFailure(Result, Failure);
        co_return Result;
    }

    template <typename Input>
    auto TlsOwner::Invoke(const std::size_t Index, Input Request)
        -> Net::awaitable<CarrierResult>
    {
        if (!Enter())
        {
            co_return co_await RejectInput(std::move(Request),
                TransportFailure{Prism::Fault::Code::ResourceUnavailable});
        }
        auto Lease = [this]() -> std::expected<Prism::Foundation::GenerationUseLease, TransportFailure>
        {
            if (UseState_)
            {
                return UseState_->Acquire();
            }
            return std::unexpected(TransportFailure{Prism::Fault::Code::ResourceUnavailable});
        }();
        if (!Lease)
        {
            Leave();
            co_return co_await RejectInput(std::move(Request), Lease.error());
        }
        Invocation Active{shared_from_this(), std::move(*Lease)};
        if (Index >= Entries_.size())
        {
            co_return co_await RejectInput(std::move(Request),
                TransportFailure{Prism::Fault::Code::InvalidArgument});
        }
        if constexpr (std::is_same_v<Input, Core::CarrierAcceptInput>)
        {
            co_return co_await Entries_[Index].Registration.Accept(std::move(Request));
        }
        else
        {
            co_return co_await Entries_[Index].Registration.AcceptPrepared(std::move(Request));
        }
    }

    template <typename Input>
    auto TlsOwner::InvokeOrRetire(std::weak_ptr<TlsOwner> Weak, const std::size_t Index, Input Request)
        -> Net::awaitable<CarrierResult>
    {
        if (auto Owner = Weak.lock())
        {
            co_return co_await Owner->Invoke(Index, std::move(Request));
        }
        co_return co_await RejectInput(std::move(Request),
            TransportFailure{Prism::Fault::Code::ResourceUnavailable});
    }

    auto TlsOwner::MakeRegistration(const std::size_t Index)
        -> TransportRegistration
    {
        TransportRegistration Result;
        Result.Key = Entries_[Index].Key;
        Result.HasNativeTlsContext = Entries_[Index].Registration.HasNativeTlsContext;
        const auto Weak = weak_from_this();
        if (Entries_[Index].Registration.Accept)
        {
            Result.Accept = [Weak, Index](Core::CarrierAcceptInput Input)
            { return InvokeOrRetire(Weak, Index, std::move(Input)); };
        }
        if (Entries_[Index].Registration.AcceptPrepared)
        {
            Result.AcceptPrepared = [Weak, Index](Core::CarrierAcceptPreparedInput Input)
            { return InvokeOrRetire(Weak, Index, std::move(Input)); };
        }
        return Result;
    }

    auto TlsOwner::Enter() noexcept
        -> bool
    {
        auto State = Gate_.load(std::memory_order_acquire);
        while ((State & ClosedBit) == 0U && (State & CountMask) != CountMask)
        {
            if (Gate_.compare_exchange_weak(State, State + 1U, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                return true;
            }
        }
        return false;
    }

    auto TlsOwner::Leave() noexcept
        -> void
    {
        const auto Previous = Gate_.fetch_sub(1U, std::memory_order_acq_rel);
        if ((Previous & ClosedBit) != 0U && (Previous & CountMask) == 1U)
        {
            NotifyDrain();
        }
    }

    auto TlsOwner::ActiveCount() const noexcept
        -> std::uint64_t
    {
        return Gate_.load(std::memory_order_acquire) & CountMask;
    }

    auto TlsOwner::NotifyDrain() noexcept
        -> void
    {
        if (const auto Signal = Waiter_.load(std::memory_order_acquire))
        {
            (void)Signal->try_send(boost::system::error_code{});
        }
    }

    auto TlsOwner::ClearWaiter(const std::shared_ptr<CallbackSignal>& Signal) noexcept
        -> void
    {
        auto Expected = Signal;
        (void)Waiter_.compare_exchange_strong(Expected, std::shared_ptr<CallbackSignal>{},
            std::memory_order_acq_rel, std::memory_order_acquire);
    }

    auto TlsOwner::ProviderFailure(const Prism::Contract::ProviderError Code, const std::string_view Id,
        const std::string_view Path)
        -> Prism::Contract::ProviderFailure
    {
        return {Code, std::string(Id), std::string(Path)};
    }

} // namespace Prism::Composition::Provider
