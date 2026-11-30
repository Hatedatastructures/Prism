/** @file CarrierStream.cpp @brief 普通载体显式字节流适配。 */
#include <Prism/Transport/CarrierStream.hpp>

#include <stdexcept>
#include <utility>

namespace Prism::Transport
{
    CarrierStream::CarrierStream(SharedTransmission Owner) : Owner_(std::move(Owner))
    {
        if (!Owner_) throw std::invalid_argument("carrier stream requires an owner");
    }

    auto CarrierStream::ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
    { co_return co_await Owner_->ReadSome(Buffer); }

    auto CarrierStream::WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
    { co_return co_await Owner_->WriteSome(Buffer); }

    auto CarrierStream::ShutdownWrite() -> Net::awaitable<ControlResult>
    { co_return co_await Owner_->WriteShutdown(); }

    auto CarrierStream::Executor() const -> Net::any_io_executor { return Owner_->Executor(); }
}
