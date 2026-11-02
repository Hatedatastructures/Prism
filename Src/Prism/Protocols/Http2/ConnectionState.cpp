/**
 * @file ConnectionState.cpp
 * @brief HTTP/2 连接帧队列收集实现
 */

#include <Prism/Protocols/Http2/Detail/ConnectionState.hpp>
#include <utility>

namespace Prism::Http2::Detail
{
    auto ConnectionState::QueueFrame(const FrameParameters &Parameters) -> void
    {
        auto Frame = BuildFrame(Parameters);
        const auto Size = Frame.size();
        const bool Control = Parameters.Type != FrameType::Data;
        TxQueue_.push_back({std::move(Frame), Control});
        PendingOutputBytes_ += Size;
        if (Control) PendingControlBytes_ += Size;
    }

    auto ConnectionState::Collect(std::vector<std::byte> &Output) -> bool
    {
        if (!IsServer_ && !PrefaceSent_ && !TxQueue_.empty())
        {
            constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
            std::vector<std::byte> Wire;
            Wire.reserve(Preface.size());
            for (const auto Character : Preface)
            {
                Wire.push_back(static_cast<std::byte>(Character));
            }
            TxQueue_.push_front({std::move(Wire), true});
            PendingOutputBytes_ += Preface.size();
            PendingControlBytes_ += Preface.size();
            PrefaceSent_ = true;
        }
        const auto Had = !TxQueue_.empty();
        if (Output.empty() && Output.capacity() == 0 && TxQueue_.size() == 1)
        {
            auto &Frame = TxQueue_.front();
            PendingOutputBytes_ -= Frame.Bytes.size();
            if (Frame.Control) PendingControlBytes_ -= Frame.Bytes.size();
            Output = std::move(Frame.Bytes);
            TxQueue_.pop_front();
            return true;
        }
        if (Had && PendingOutputBytes_ <= Output.max_size() - Output.size())
            Output.reserve(Output.size() + PendingOutputBytes_);
        while (!TxQueue_.empty())
        {
            auto &Frame = TxQueue_.front();
            Output.insert(Output.end(), Frame.Bytes.begin(), Frame.Bytes.end());
            PendingOutputBytes_ -= Frame.Bytes.size();
            if (Frame.Control) PendingControlBytes_ -= Frame.Bytes.size();
            TxQueue_.pop_front();
        }
        return Had;
    }
} // namespace Prism::Http2::Detail
