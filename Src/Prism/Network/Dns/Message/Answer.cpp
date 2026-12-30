/**
 * @file Answer.cpp
 * @brief DNS 应答扫描与查询关联实现。
 */
#include <Prism/Network/Dns/Detail/Message/CheckAnswer.hpp>
#include <Prism/Network/Dns/Message/Answer.hpp>

namespace Prism::Network::Dns
{
    auto MergeTtl(AnswerSet& Target, const AnswerSet& Source) noexcept
        -> void
    {
        if (!Source.HasTtl)
        {
            return;
        }
        if (!Target.HasTtl || Source.MinTtl < Target.MinTtl)
        {
            Target.MinTtl = Source.MinTtl;
        }
        Target.HasTtl = true;
    }

    auto CheckAnswers(const std::span<const std::uint8_t> Data, const CheckedAnswerRequest Request)
        -> std::expected<AnswerSet, Fault::Failure>
    {
        return Detail::CheckResponse(Data, Request);
    }
} // namespace Prism::Network::Dns
