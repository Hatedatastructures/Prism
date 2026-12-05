/**
 * @file ConnState.cpp
 * @brief HTTP/2 连接帧队列收集实现
 */

#include <Prism/Protocols/Http2/Detail/ConnState.hpp>

#include <stdexcept>
#include <string_view>

namespace Prism::Http2::Detail
{
    auto ConnState::QueueFrame(const FrameParameters& Parameters)
        -> void
    {
        const auto Before = TxBuffer_.size();
        const auto Appended = AppendFrame(TxBuffer_, Parameters);
        PendingFrame_ = true;
        if (!Appended)
            return;
        const auto Size = TxBuffer_.size() - Before;
        const bool Control = Parameters.Type != FrameType::Data;
        PendingOutputBytes_ += Size;
        if (Control)
            PendingControlBytes_ += Size;
    }

    auto ConnState::ReserveOutputBytes(const std::size_t AdditionalBytes)
        -> void
    {
        const auto Available = TxBuffer_.max_size() - TxBuffer_.size();
        if (AdditionalBytes > Available)
        {
            throw std::length_error("HTTP/2 output exceeds buffer capacity");
        }
        // 几何扩容：逐帧精确 reserve 会在持续提交的连接上反复搬移整个队列，
        // 成本随字节量平方增长；只按当前容量的几何级数增长，上限由 max_size 约束。
        const auto Required = TxBuffer_.size() + AdditionalBytes;
        if (TxBuffer_.capacity() >= Required)
        {
            return;
        }
        const auto Capacity = TxBuffer_.capacity();
        auto Growth = Capacity;
        if (Capacity > TxBuffer_.max_size() - Capacity)
        {
            Growth = TxBuffer_.max_size();
        }
        else
        {
            Growth = Capacity * 2U;
        }
        TxBuffer_.reserve((std::max)(Required, Growth));
    }

    auto ConnState::Collect(std::vector<std::byte>& Output)
        -> bool
    {
        return CollectImpl(Output, 0U);
    }

    auto ConnState::CollectReusable(
        std::vector<std::byte>& Output, const std::size_t MaxRetainedBytes)
        -> bool
    {
        return CollectImpl(Output, MaxRetainedBytes);
    }

    auto ConnState::CollectImpl(
        std::vector<std::byte>& Output, const std::size_t MaxRetainedBytes)
        -> bool
    {
        if (!PendingFrame_)
            return false;
        const bool PrefaceNeeded = !IsServer_ && !PrefaceSent_;
        const bool CanReuseCapacity =
            Output.capacity() != 0U && Output.capacity() <= MaxRetainedBytes;
        if (!PrefaceNeeded && Output.empty() &&
            (Output.capacity() == 0U || CanReuseCapacity))
        {
            Output.swap(TxBuffer_);
        }
        else
        {
            constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
            std::size_t PrefixSize = 0U;
            if (PrefaceNeeded)
            {
                PrefixSize = Preface.size();
            }
            const auto Available = Output.max_size() - Output.size();
            if (PrefixSize > Available || TxBuffer_.size() > Available - PrefixSize)
                throw std::length_error("HTTP/2 output exceeds buffer capacity");
            Output.reserve(Output.size() + PrefixSize + TxBuffer_.size());
            if (PrefaceNeeded)
            {
                const auto Bytes = std::as_bytes(std::span{Preface.data(), Preface.size()});
                Output.insert(Output.end(), Bytes.begin(), Bytes.end());
            }
            Output.insert(Output.end(), TxBuffer_.begin(), TxBuffer_.end());
            std::vector<std::byte>{}.swap(TxBuffer_);
        }
        PrefaceSent_ = PrefaceSent_ || PrefaceNeeded;
        PendingFrame_ = false;
        PendingOutputBytes_ = 0;
        PendingControlBytes_ = 0;
        return true;
    }
} // namespace Prism::Http2::Detail
