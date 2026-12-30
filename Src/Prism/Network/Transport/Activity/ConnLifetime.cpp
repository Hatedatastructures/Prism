/**
 * @file ConnLifetime.cpp
 * @brief 连接方向预约及真实取消后的排空。
 */
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/post.hpp>
#include <boost/system/system_error.hpp>

#include <cassert>
#include <new>
#include <system_error>
#include <utility>

namespace Prism::Transport
{
    ConnLifetime::IoGuard::IoGuard(ConnLifetime& Owner, const std::size_t Index) noexcept
        : Owner_(&Owner), Index_(Index)
    {
    }

    ConnLifetime::IoGuard::IoGuard(IoGuard&& Other) noexcept
        : Owner_(std::exchange(Other.Owner_, nullptr)), Index_(Other.Index_)
    {
    }

    auto ConnLifetime::IoGuard::operator=(IoGuard&& Other) noexcept -> IoGuard&
    {
        if (this != &Other)
        {
            Release();
            Owner_ = std::exchange(Other.Owner_, nullptr);
            Index_ = Other.Index_;
        }
        return *this;
    }

    ConnLifetime::IoGuard::~IoGuard()
    {
        Release();
    }

    auto ConnLifetime::IoGuard::Release() noexcept
        -> void
    {
        if (auto* Owner = std::exchange(Owner_, nullptr))
            Owner->Release(Index_);
    }

    ConnLifetime::Directions::Directions(ConnLifetime& Owner, IoGuard First, IoGuard Second) noexcept
        : Owner_(&Owner), First_(std::move(First)), Second_(std::move(Second))
    {
    }

    ConnLifetime::Directions::Directions(Directions&& Other) noexcept
        : Owner_(std::exchange(Other.Owner_, nullptr)), First_(std::move(Other.First_)),
          Second_(std::move(Other.Second_))
    {
    }

    auto ConnLifetime::Directions::operator=(Directions&& Other) noexcept -> Directions&
    {
        if (this != &Other)
        {
            First_ = std::move(Other.First_);
            Second_ = std::move(Other.Second_);
            Owner_ = std::exchange(Other.Owner_, nullptr);
        }
        return *this;
    }

    auto ConnLifetime::Directions::IsFor(const ConnLifetime& Owner) const noexcept
        -> bool
    {
        return Owner_ == &Owner && First_.has_value() && Second_.has_value();
    }

    auto ConnLifetime::Directions::TakeFirst() noexcept
        -> std::optional<IoGuard>
    {
        auto Result = std::move(First_);
        First_.reset();
        return Result;
    }

    auto ConnLifetime::Directions::TakeSecond() noexcept
        -> std::optional<IoGuard>
    {
        auto Result = std::move(Second_);
        Second_.reset();
        return Result;
    }

    ConnLifetime::ConnLifetime(Net::any_io_executor Executor) : Executor_(std::move(Executor))
    {
    }

    ConnLifetime::~ConnLifetime()
    {
        assert(IsIdle() && !Draining_ && !Wake_ && !WakePosted_);
    }

    auto ConnLifetime::AcquireDirections() noexcept
        -> std::optional<Directions>
    {
        if (ExecutorThread_ == std::thread::id{})
            ExecutorThread_ = std::this_thread::get_id();
        if (!CanAcquireDirections())
            return std::nullopt;
        Acquired_ = true;
        Active_ = {true, true};
        return Directions(*this, IoGuard(*this, 0U), IoGuard(*this, 1U));
    }

    auto ConnLifetime::CanAcquireDirections() const noexcept
        -> bool
    {
        return !Canceled_ && !Acquired_;
    }

    auto ConnLifetime::Slot(const Direction Value) noexcept
        -> Net::cancellation_slot
    {
        const auto Index = static_cast<std::size_t>(Value);
        if (Index >= Signals_.size())
            return {};
        return Signals_[Index].slot();
    }

    auto ConnLifetime::Cancel() noexcept
        -> void
    {
        if (Canceled_)
            return;
        Canceled_ = true;
        for (auto& Signal : Signals_)
        {
            try
            {
                Signal.emit(Net::cancellation_type::all);
            }
            catch (const std::bad_alloc&)
            {
                if (CancellationFailure_.Succeeded())
                    CancellationFailure_ = {Prism::Fault::Code::ResourceUnavailable};
            }
            catch (const boost::system::system_error& Error)
            {
                if (CancellationFailure_.Succeeded())
                    CancellationFailure_ =
                        Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
            catch (const std::system_error& Error)
            {
                if (CancellationFailure_.Succeeded())
                    CancellationFailure_ = Prism::Fault::FromNative(Error.code());
            }
            catch (...)
            {
                RecordCancellationFailure({Prism::Fault::Code::IoError});
            }
        }
    }

    auto ConnLifetime::IsIdle() const noexcept
        -> bool
    {
        return !Active_[0] && !Active_[1];
    }

    auto ConnLifetime::Release(const std::size_t Index) noexcept
        -> void
    {
        assert(Index < Active_.size() && Active_[Index]);
        Active_[Index] = false;
        if (IsIdle() && Wake_)
            QueueWake();
    }

    auto ConnLifetime::QueueWake() noexcept
        -> void
    {
        if (WakePosted_ || !Wake_)
            return;
        const auto Complete = [this]
        {
            WakePosted_ = false;
            const auto Wake = std::exchange(Wake_, nullptr);
            Draining_ = false;
            if (Wake)
                Wake(WaiterStorage_);
        };
        WakePosted_ = true;
        try
        {
            Net::post(Executor_, Complete);
        }
        catch (...)
        {
            // post 可能因分配失败抛出；先尝试 dispatch，允许同一执行域无分配地内联完成。
            // 只有确认当前线程就是绑定 worker 时才允许直接完成；跨 executor 不得恢复 waiter。
            try
            {
                Net::dispatch(Executor_, Complete);
            }
            catch (...)
            {
                WakePosted_ = false;
                RecordCancellationFailure({Prism::Fault::Code::ResourceUnavailable});
                if (ExecutorThread_ == std::this_thread::get_id())
                    Complete();
            }
        }
    }

    auto ConnLifetime::BeginDrain() noexcept
        -> std::expected<bool, Prism::Fault::Failure>
    {
        if (ExecutorThread_ == std::thread::id{})
            ExecutorThread_ = std::this_thread::get_id();
        if (Draining_)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        Draining_ = true;
        Cancel();
        if (!IsIdle())
            return true;
        Draining_ = false;
        return false;
    }
} // namespace Prism::Transport
