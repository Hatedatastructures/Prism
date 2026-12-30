/**
 * @file RelayStream.hpp
 * @brief Shadowsocks 2022 独占中继流的操作实现。
 */
#pragma once

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Session/Session.hpp>

namespace Prism::Shadowsocks2022
{
    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        try
        {
            const auto Domain = Executor();
            if (Prism::Executor::IsStrand(Domain) && !Prism::Executor::RunningInThisThread(Domain))
            {
                return {};
            }
            if (RelayArmed_ || RelayCanceled_ || !IsValid() || !Record_.IsConfigured() || !IsOpen() ||
                !IoIdle())
            {
                return {};
            }
            auto Owner = std::static_pointer_cast<Conn>(Prism::IoTransport::weak_from_this().lock());
            if (!Owner)
            {
                return {};
            }
            auto Sequence = AcquireIoSequence();
            if (!Sequence)
            {
                return {};
            }
            auto Lower = Session_.NextLayer_->AcquireRelayStream();
            if (Lower && Lower->Executor() != Executor())
            {
                return {};
            }
            auto Stream = std::make_unique<RelayByteStream>(std::in_place, std::move(Owner),
                std::move(*Sequence), std::move(Lower));
            RelayArmed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }
} // namespace Prism::Shadowsocks2022
