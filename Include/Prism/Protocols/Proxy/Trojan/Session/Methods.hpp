/**
 * @file Methods.hpp
 * @brief Trojan 连接载体成员方法的模板实现。
 */
#pragma once

#include <Prism/Protocols/Proxy/Trojan/Session/Session.hpp>

namespace Prism::Trojan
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
        if (NextLayer_)
        {
            return NextLayer_->Close();
        }
        return {};
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::OnCancel()
        -> ControlResult
    {
        if (NextLayer_)
        {
            return NextLayer_->Cancel();
        }
        return {};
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
    auto Conn<Memory>::Release()
        -> SharedIoTransport
    {
        return std::move(NextLayer_);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Arena() noexcept
        -> Prism::Memory::ResourcePointer
    {
        return Mem_.Arena();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Request() const
        -> const RequestHeader&
    {
        return Request_;
    }
} // namespace Prism::Trojan
