/** @file TcpRes.cpp @brief 多 listener 共享准入资源的创建与统一排空。 */
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Runtime/Detail/TcpResData.hpp>
#include <Prism/Runtime/TcpRes.hpp>

#include <boost/asio/this_coro.hpp>

#include <memory>
#include <utility>

namespace Prism::Runtime
{
    TcpRes::TcpRes(boost::asio::any_io_executor Executor,
                                               const std::size_t MaxConnections)
        : State_(std::make_shared<State>(std::move(Executor), MaxConnections))
    {
    }

    TcpRes::~TcpRes() = default;

    auto TcpRes::Registry() noexcept
        -> SessReg&
    {
        return State_->Registry;
    }

    auto TcpRes::MaxConnections() const noexcept
        -> std::size_t
    {
        return State_->MaxConnections;
    }

    auto TcpRes::BeginShutdown() noexcept
        -> void
    {
        BeginShutdownOwned(State_);
    }

    auto TcpRes::BeginShutdownOwned(const std::shared_ptr<State>& Owner) noexcept
        -> void
    {
        if (!Owner)
            return;
        Owner->ConnectionQuota->Drain.Seal();
        Owner->Registry.RequestShutdown();
    }

    auto TcpRes::Shutdown()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        BeginShutdownOwned(State_);
        return ShutdownOwned(State_);
    }

    auto TcpRes::ShutdownOwned(std::shared_ptr<State> Owner)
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

        /** @brief 在共享监听资源停机尝试结束时释放运行标记。 */
        struct Attempt final
        {
            /** @brief 保活共享资源停机尝试使用的状态。 */
            std::shared_ptr<State> Owner;

            /** @brief 尝试退出时清除共享资源的停机运行标志。 */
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
