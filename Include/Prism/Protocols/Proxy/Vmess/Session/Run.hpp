/**
 * @file Run.hpp
 * @brief VMess 连接写入、读取和关闭操作定义。
 */
#pragma once

#include <Prism/Network/Transport/Io/Completion.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Vmess/Chunk/Action.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/Session.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Vmess
{
    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayArmed_)
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        auto Owner = std::static_pointer_cast<Conn>(IoTransport::shared_from_this());
        Net::co_spawn(Executor(), Chunk_.ReadSome(Buffer),
            Prism::Transport::IoCompletion<Conn>{std::move(Owner), std::move(Handler)});
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::StartWrite(std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayArmed_)
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        auto Owner = std::static_pointer_cast<Conn>(IoTransport::shared_from_this());
        Net::co_spawn(Executor(), Chunk_.WriteSome(Buffer),
            Prism::Transport::IoCompletion<Conn>{std::move(Owner), std::move(Handler)});
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::StartWriteShutdown(Completion Handler)
        -> void
    {
        if (RelayArmed_)
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        Io_.WriteShutdown(std::move(Handler));
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] auto Conn<Memory>::OnClose()
        -> ControlResult
    {
        RelayCanceled_ = true;
        if (Io_.Underlying())
            Activity_->RequireChildDrain();
        return Io_.Close();
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] auto Conn<Memory>::OnCancel()
        -> ControlResult
    {
        if (RelayArmed_)
            RelayCanceled_ = true;
        return Io_.Cancel();
    }
} // namespace Prism::Vmess
