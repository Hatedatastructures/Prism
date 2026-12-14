/** @file Read.hpp @brief 多路复用流接收操作定义。 */
#pragma once

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Multiplex/Stream/Handle.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <utility>

namespace Prism::Mux
{
    template <Prism::Memory::Restrict Memory>
    auto StreamHandle<Memory>::TryReadSomeSync(std::span<std::uint8_t> Buffer) noexcept
        -> std::optional<std::size_t>
    {
        if (Buffer.empty())
        {
            return std::size_t{0};
        }
        if (!Prism::Executor::RunningInThisThread(Ex_) || Closed_ || Canceled_ || CancelPending_ ||
            Rx_.empty())
        {
            return std::nullopt;
        }
        std::size_t N = 0;
        while (!Rx_.empty() && N < Buffer.size())
        {
            const auto& Front = Rx_.front();
            const auto Count = std::min(Buffer.size() - N, Front.size() - RxOffset_);
            if (Count != 0U)
            {
                std::memcpy(Buffer.data() + N, Front.data() + RxOffset_, Count);
                N += Count;
                RxOffset_ += Count;
            }
            if (RxOffset_ == Front.size())
            {
                constexpr std::size_t MaxReusableFrame = 16U * 1024U;
                if (Front.capacity() <= MaxReusableFrame && Front.capacity() > SpareRx_.capacity())
                {
                    SpareRx_ = std::move(Rx_.front());
                    SpareRx_.clear();
                }
                Rx_.pop_front();
                RxOffset_ = 0;
            }
        }
        if (N == 0U)
        {
            return std::nullopt;
        }
        ReadCanceled_ = false;
        CancelPending_ = false;
        ReleaseRx(N);
        return N;
    }

    template <Prism::Memory::Restrict Memory>
    auto StreamHandle<Memory>::ReadSome(std::span<std::uint8_t> Buffer)
        -> Net::awaitable<std::size_t>
    {
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        using Net::experimental::awaitable_operators::operator||;

        if (Buffer.empty())
        {
            if (CancelPending_)
            {
                CancelPending_ = false;
                ReadCanceled_ = true;
            }
            co_return 0;
        }

        ReadCanceled_ = false;
        while (true)
        {
            if (Closed_ || Canceled_)
            {
                ReadCanceled_ = Canceled_ && !Closed_;
                Canceled_ = false;
                CancelPending_ = false;
                co_return 0;
            }
            if (!Rx_.empty())
            {
                std::size_t N = 0;
                while (!Rx_.empty() && N < Buffer.size())
                {
                    const auto& Front = Rx_.front();
                    const auto Count = std::min(Buffer.size() - N, Front.size() - RxOffset_);
                    if (Count != 0U)
                    {
                        std::memcpy(Buffer.data() + N, Front.data() + RxOffset_, Count);
                        N += Count;
                        RxOffset_ += Count;
                    }
                    if (RxOffset_ == Front.size())
                    {
                        constexpr std::size_t MaxReusableFrame = 16U * 1024U;
                        if (Front.capacity() <= MaxReusableFrame && Front.capacity() > SpareRx_.capacity())
                        {
                            SpareRx_ = std::move(Rx_.front());
                            SpareRx_.clear();
                        }
                        Rx_.pop_front();
                        RxOffset_ = 0;
                    }
                }
                if (N != 0U)
                {
                    CancelPending_ = false;
                    ReleaseRx(N);
                    co_return N;
                }
                continue;
            }
            if (PeerEof_ || PeerFailure_)
            {
                co_return 0;
            }
            if (CancelPending_)
            {
                CancelPending_ = false;
                ReadCanceled_ = true;
                co_return 0;
            }

            Notify_.reset();
            bool TimedOut = false;
            {
                ReadPending_ = true;
                PendingRead PendingReadGuard{ReadPending_, Canceled_};
                if (Timeout_.count() > 0)
                {
                    Timer_.expires_after(Timeout_);
                    const auto Result = co_await (
                        Notify_.async_receive(Net::use_awaitable) || Timer_.async_wait(Net::use_awaitable));
                    TimedOut = Result.index() == 1U;
                }
                else
                {
                    co_await Notify_.async_receive(Net::use_awaitable);
                }
                PendingReadGuard.Completed = true;
            }
            if (TimedOut)
            {
                if (Canceled_)
                {
                    continue;
                }
                co_return 0;
            }
        }
    }

    template <Prism::Memory::Restrict Memory>
    auto StreamHandle<Memory>::Shutdown()
        -> Net::awaitable<ProtocolEc>
    {
        auto Self = this->shared_from_this();
        co_await Net::dispatch(Ex_, Net::use_awaitable);
        if (FinSent_)
        {
            co_return ProtocolEc{};
        }
        if (FinWait_)
        {
            auto Wait = FinWait_;
            boost::system::error_code Ignored;
            co_await Wait->Signal.async_wait(Net::redirect_error(Net::use_awaitable, Ignored));
            if (Wait->Done)
            {
                co_return Wait->Result;
            }
            co_return make_error_code(Error::Canceled);
        }
        if (!Session_)
        {
            co_return make_error_code(Error::BrokenPipe);
        }
        auto Session = Session_;
        auto Wait = std::make_shared<FinWaitState>(Ex_);
        FinWait_ = Wait;
        struct InFlightGuard final
        {
            StreamHandle<Memory>* Owner;
            std::shared_ptr<FinWaitState> WaitState;
            bool Completed{false};

            ~InFlightGuard()
            {
                if (Completed)
                {
                    return;
                }
                WaitState->Result = make_error_code(Error::Canceled);
                WaitState->Done = true;
                if (Owner->FinWait_ == WaitState)
                {
                    Owner->FinWait_.reset();
                }
                (void)WaitState->Signal.cancel();
            }
        };
        InFlightGuard Guard{this, Wait};
        const auto ErrorValue = co_await Session->SendFin(Id_);
        Guard.Completed = true;
        Wait->Result = ErrorValue;
        Wait->Done = true;
        if (!ErrorValue)
        {
            FinSent_ = true;
        }
        if (FinWait_ == Wait)
        {
            FinWait_.reset();
        }
        (void)Wait->Signal.cancel();
        co_return ErrorValue;
    }

    template <Prism::Memory::Restrict Memory>
    auto StreamHandle<Memory>::ReleaseRx(std::size_t Bytes)
        -> void
    {
        const auto Released = std::min(RxBytes_, Bytes);
        if (Released == 0)
        {
            return;
        }
        RxBytes_ -= Released;
        if (Session_)
        {
            Session_->OnStreamRxConsumed(Id_, Released);
        }
    }

    template <Prism::Memory::Restrict Memory>
    auto StreamHandle<Memory>::DropRx()
        -> void
    {
        Rx_.clear();
        std::vector<std::uint8_t>().swap(SpareRx_);
        RxOffset_ = 0;
        ReleaseRx(RxBytes_);
    }
} // namespace Prism::Mux
