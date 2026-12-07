/** @file Run.hpp @brief HTTP/2 虚拟流的 I/O 与状态操作定义。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/State.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Mux::H2Mux
{
    inline auto Http2Stream::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        Initiate<ReadWork>(
            StreamRead{std::static_pointer_cast<Http2Stream>(IoTransport::shared_from_this()), Buffer},
            std::move(Handler));
    }

    inline auto Http2Stream::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        Initiate<WriteWork>(
            StreamWrite{std::static_pointer_cast<Http2Stream>(IoTransport::shared_from_this()), Buffer},
            std::move(Handler));
    }

    [[nodiscard]] inline auto Http2Stream::OnCancel()
        -> ControlResult
    {
        return StartReset(Prism::Http2::ErrorCancel);
    }

    inline auto Http2Stream::SetTimeout(const std::chrono::milliseconds Timeout)
        -> void
    {
        if (State_ && State_->Raw)
            State_->Raw->SetTimeout(Timeout);
    }

    [[nodiscard]] inline auto Http2Stream::IsOpen() const
        -> bool
    {
        return !Closed_ && State_ && !State_->Closed && State_->Raw && State_->Raw->IsOpen();
    }

    [[nodiscard]] inline auto Http2Stream::StreamId() const noexcept
        -> std::int32_t
    {
        return StreamId_;
    }
} // namespace Prism::Mux::H2Mux
