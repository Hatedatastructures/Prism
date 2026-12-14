/** @file Binding.cpp
 * @brief 账户绑定的活动资源策略解析。
 */
#include <Prism/Account/Binding.hpp>

namespace Prism::Account
{
    auto AccountBinding::ResourcePolicy() const noexcept
        -> std::shared_ptr<const PolicySnapshot>
    {
        if (const auto Source = Runtime_->ResourcePolicySource())
            return Source->Load(AccountId());
        return Policy_;
    }

    auto TransferFor(const std::shared_ptr<const AccountBinding>& Binding) noexcept
        -> Contract::PayloadAccess
    {
        if (!Binding)
        {
            return {};
        }
        const auto Policy = Binding->ResourcePolicy();
        if (!Policy)
        {
            return std::unexpected(Fault::Failure{Fault::Code::Forbidden});
        }
        const auto& Transfer = Policy->Settings().Transfer;
        const bool Limited = Transfer.TrafficBytes || Transfer.UploadBytesPerSecond ||
            Transfer.DownloadBytesPerSecond;
        if (!Limited)
        {
            return {};
        }
        const auto Budget = Binding->Runtime()->Transfer();
        if (!Budget)
        {
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        return Budget;
    }
} // namespace Prism::Account
