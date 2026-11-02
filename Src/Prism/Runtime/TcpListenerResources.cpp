/** @file TcpListenerResources.cpp @brief 多 listener 共享准入资源的创建与统一排空。 */
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Runtime/Detail/TcpListenerResourcesState.hpp>
#include <Prism/Runtime/TcpListenerResources.hpp>

#include <boost/asio/this_coro.hpp>

#include <memory>
#include <utility>

namespace Prism::Runtime
{
    TcpListenerResources::TcpListenerResources(boost::asio::any_io_executor Executor,
        const std::size_t MaxConnections)
        : State_(std::make_shared<State>(std::move(Executor), MaxConnections))
    {
    }

    TcpListenerResources::~TcpListenerResources() = default;

    auto TcpListenerResources::Registry() noexcept -> SessionRegistry&
    {
        return State_->Registry;
    }

    auto TcpListenerResources::MaxConnections() const noexcept -> std::size_t
    {
        return State_->MaxConnections;
    }

    auto TcpListenerResources::BeginShutdown() noexcept -> void
    {
        BeginShutdownOwned(State_);
    }

    auto TcpListenerResources::BeginShutdownOwned(const std::shared_ptr<State>& Owner) noexcept -> void
    {
        if (!Owner)
            return;
        Owner->ConnectionQuota->Drain.Seal();
        Owner->Registry.RequestShutdown();
    }

    auto TcpListenerResources::Shutdown()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        BeginShutdownOwned(State_);
        return ShutdownOwned(State_);
    }

    auto TcpListenerResources::ShutdownOwned(std::shared_ptr<State> Owner)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        if (!Owner)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Owner->ShutdownComplete.load(std::memory_order_acquire))
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        if (Owner->ShutdownRunning.exchange(true, std::memory_order_acq_rel))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }

        struct Attempt final
        {
            std::shared_ptr<State> Owner;
            ~Attempt() noexcept
            {
                Owner->ShutdownRunning.store(false, std::memory_order_release);
            }
        } Running{Owner};

        const auto Sessions = co_await Owner->Registry.Shutdown();
        if (!Sessions)
        {
            co_return std::unexpected(Sessions.error());
        }
        const auto Connections = co_await Owner->ConnectionQuota->Drain.Drain();
        if (!Connections)
        {
            co_return std::unexpected(Connections.error());
        }
        const auto StandaloneTasks = Owner->StandaloneTasks.load(std::memory_order_acquire);
        if (StandaloneTasks)
        {
            StandaloneTasks->Seal();
            const auto Standalone = co_await StandaloneTasks->Drain();
            if (!Standalone)
            {
                co_return std::unexpected(Standalone.error());
            }
        }
        Owner->ShutdownComplete.store(true, std::memory_order_release);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Runtime
