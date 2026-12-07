/** @file Methods.hpp @brief Hysteria2 连接载体控制方法的模板实现。 */
#pragma once

#include <Prism/Protocols/Proxy/Hysteria2/Session/Session.hpp>

namespace Prism::Hysteria2
{
    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Executor() const
        -> Net::any_io_executor
    {
        if (!NextLayer_)
        {
            return Prism::IoTransport::Executor();
        }
        return NextLayer_->Executor();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::OnClose()
        -> ControlResult
    {
        Handshaken_ = false;
        if (!NextLayer_)
        {
            return {};
        }
        return NextLayer_->Close();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::OnCancel()
        -> ControlResult
    {
        if (!NextLayer_)
        {
            return {};
        }
        return NextLayer_->Cancel();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Release()
        -> SharedIoTransport
    {
        Handshaken_ = false;
        return std::move(NextLayer_);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::NextLayer() noexcept
        -> Prism::IoTransport*
    {
        return NextLayer_.get();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::NextLayer() const noexcept
        -> const Prism::IoTransport*
    {
        return NextLayer_.get();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::IsValid() const noexcept
        -> bool
    {
        return NextLayer_ != nullptr && Handshaken_;
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Underlying() noexcept
        -> SharedIoTransport
    {
        return NextLayer_;
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Arena() noexcept
        -> Prism::Memory::ResourcePointer
    {
        return Mem_.Arena();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Parsed() const
        -> const Message&
    {
        return Parsed_;
    }
} // namespace Prism::Hysteria2
