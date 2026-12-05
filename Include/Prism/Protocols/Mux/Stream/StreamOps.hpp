/**
 * @file StreamOps.hpp
 * @brief 多路复用流接收预算和队列的模板定义。
 */
#pragma once

#include <Prism/Protocols/Mux/Stream/StreamHdl.hpp>

namespace Prism::Mux
{
    template <Prism::Memory::Restrict Memory>
    auto StreamHdl<Memory>::ReleaseRx(std::size_t Bytes)
        -> void
    {
        const auto Released = std::min(RxBytes_, Bytes);
        if (Released == 0)
        {
            return;
        }
        RxBytes_ -= Released;
        if (Session_)
        {
            Session_->OnStreamRxConsumed(Id_, Released);
        }
    }

    template <Prism::Memory::Restrict Memory>
    auto StreamHdl<Memory>::DropRx()
        -> void
    {
        Rx_.clear();
        std::vector<std::uint8_t>().swap(SpareRx_);
        RxOffset_ = 0;
        ReleaseRx(RxBytes_);
    }
} // namespace Prism::Mux
