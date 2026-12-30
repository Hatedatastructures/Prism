/**
 * @file RawPacket.cpp
 * @brief raw ingress generation 使用预约实现。
 */
#include <Prism/Contracts/Packet/Raw.hpp>

#include <expected>

namespace Prism::Contract
{
    auto RawDatagramIngressSnapshot::Binding::AcquireUse() const
        -> std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>
    {
        if (!UseState)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        return UseState->Acquire();
    }

    auto RawDatagramIngressSnapshot::AcquireUse() const
        -> std::expected<Prism::Foundation::GenerationUseLease, Prism::Fault::Failure>
    {
        if (!UseState_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        return UseState_->Acquire();
    }
} // namespace Prism::Contract
