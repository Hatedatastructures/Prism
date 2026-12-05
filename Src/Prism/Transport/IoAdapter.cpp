/** @file IoAdapter.cpp @brief 普通载体显式字节流适配。 */
#include <Prism/Transport/IoAdapter.hpp>

#include <stdexcept>
#include <utility>

namespace Prism::Transport
{
    IoAdapter::IoAdapter(SharedIoCarrier Owner) : Owner_(std::move(Owner))
    {
        if (!Owner_)
        {
            throw std::invalid_argument("carrier stream requires an owner");
        }
    }

    auto IoAdapter::ReadSome(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Owner_->ReadSome(Buffer);
    }

    auto IoAdapter::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_return co_await Owner_->WriteSome(Buffer);
    }

    auto IoAdapter::ShutdownWrite()
        -> Net::awaitable<ControlResult>
    {
        co_return co_await Owner_->WriteShutdown();
    }

    auto IoAdapter::Executor() const
        -> Net::any_io_executor
    {
        return Owner_->Executor();
    }
} // namespace Prism::Transport
