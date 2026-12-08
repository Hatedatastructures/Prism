/**
 * @file Life.cpp
 * @brief HTTP/3 客户端关闭、排空与物理退休 owner。
 * @details Close 取消工作并保留回调状态。
 * @note Drain 等待任务和原生 QUIC 退休后释放回调状态。
 */

#include <Prism/Infra/Fault/Failure.hpp>
#include <TestSupport/Clients/Http3/Detail/NativeClient.hpp>

#include <optional>

namespace Prism::Http3::Detail
{
    auto CliOwner::Close()
        -> Prism::IoTransport::ControlResult
    {
        auto Self = shared_from_this();
        Net::dispatch(Options_.Executor, [Self = std::move(Self)]() mutable { Self->CloseOnExecutor(); });
        return {};
    }

    auto CliOwner::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::dispatch(Options_.Executor, Net::use_awaitable);
        CloseOnExecutor();
        const auto Drained = co_await Tasks_.Drain();
        if (!Drained)
            RecordFailure(Drained.error());
        if (Tasks_.Active() != 0)
        {
            if (!FirstFailure_.Failed())
                RecordFailure({Prism::Fault::Code::Blocked});
            co_return std::unexpected(FirstFailure_);
        }
        if (Events_)
        {
            Events_->Retire();
            Events_.reset();
        }
        EventQueueRetiredAtomic_.store(true, std::memory_order_release);
        bool Complete = true;
        for (const auto& [StreamId, Provider] : Streams_)
        {
            (void)StreamId;
            const auto Retired = co_await DrainProvider(Provider);
            Complete = Retired && Complete;
        }
        for (const auto& Provider : PendingProviders_)
        {
            const auto Retired = co_await DrainProvider(Provider);
            Complete = Retired && Complete;
        }
        if (!Complete)
        {
            if (!FirstFailure_.Failed())
                RecordFailure({Prism::Fault::Code::Blocked});
            co_return std::unexpected(FirstFailure_);
        }
        const auto Connection = Options_.Connection;
        if (Connection)
        {
            const auto NativeDrain = co_await Connection->Drain();
            if (!NativeDrain)
                RecordFailure(NativeDrain.error());
            if (!Connection->IsRetired())
            {
                if (!FirstFailure_.Failed())
                    RecordFailure({Prism::Fault::Code::Blocked});
                co_return std::unexpected(FirstFailure_);
            }
        }
        RetireOnExecutor();
        if (TaskFailed_.load(std::memory_order_acquire) && !FirstFailure_.Failed())
            RecordFailure({Prism::Fault::Code::Blocked});
        if (FirstFailure_.Failed())
            co_return std::unexpected(FirstFailure_);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto CliOwner::IsRetired() const noexcept
        -> bool
    {
        return RetiredAtomic_.load(std::memory_order_acquire);
    }

    auto CliOwner::DrainProvider(const Prism::Quic::SharedStreamProvider& Provider)
        -> Net::awaitable<bool>
    {
        const auto Closed = Provider->Close();
        if (!Closed)
            RecordFailure(Closed.error());
        const auto Activity = Provider->Activity();
        if (!Activity)
        {
            RecordFailure({Prism::Fault::Code::InvalidArgument});
            co_return false;
        }
        const auto Drained = co_await Activity->Drain();
        if (!Drained)
            RecordFailure(Drained.error());
        if (!Activity->IsRetired())
        {
            RecordFailure({Prism::Fault::Code::Blocked});
            co_return false;
        }
        co_return true;
    }

    auto CliOwner::CloseOnExecutor()
        -> void
    {
        if (Closed_)
        {
            ClosedAtomic_.store(true, std::memory_order_release);
            return;
        }
        Closed_ = true;
        Tasks_.Seal();
        if (Events_)
        {
            Events_->Close();
        }
        for (auto& [StreamId, Provider] : Streams_)
        {
            (void)StreamId;
            if (Provider)
            {
                const auto Closed = Provider->Close();
                if (!Closed)
                    RecordFailure(Closed.error());
            }
        }
        for (const auto& Provider : PendingProviders_)
        {
            if (Provider)
            {
                const auto Closed = Provider->Close();
                if (!Closed)
                    RecordFailure(Closed.error());
            }
        }
        if (Options_.Connection)
        {
            Options_.Connection->Close();
        }
        ClosedAtomic_.store(true, std::memory_order_release);
    }

    auto CliOwner::RetireOnExecutor() noexcept
        -> void
    {
        if (Conn_)
        {
            nghttp3_conn_del(Conn_);
            Conn_ = nullptr;
        }
        Streams_.clear();
        PendingProviders_.clear();
        Http3Streams_.fill(nullptr);
        RequestStream_.reset();
        RequestHeaders_.reset();
        ResponseHeaders_.reset();
        Options_.Random = {};
        Options_.Connection.reset();
        NativeEngineRetiredAtomic_.store(true, std::memory_order_release);
        RetiredAtomic_.store(true, std::memory_order_release);
    }
} // namespace Prism::Http3::Detail
