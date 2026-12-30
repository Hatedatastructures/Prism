/**
 * @file PublishPolicy.cpp
 * @brief 按原子发布快照读取账户策略。
 */

#include <Prism/Application/Account/PublishPolicy.hpp>
#include <Prism/Application/RunSnapshot.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>

#include <utility>

namespace Prism::Application
{

    PubPolicy::PubPolicy(std::shared_ptr<Prism::Runtime::GenPublish> Publisher)
        : Publisher_(std::move(Publisher))
    {
    }

    auto PubPolicy::Load(const Prism::AccountId Id) const noexcept
        -> std::shared_ptr<const Prism::Account::PolicySnapshot>
    {
        const auto Publisher = Publisher_.lock();
        if (!Publisher)
        {
            return {};
        }
        const auto Current = std::dynamic_pointer_cast<const RunGenSnap>(Publisher->Current());
        if (!Current || !Current->Accounts.Store)
        {
            return {};
        }
        const auto Binding = Current->Accounts.Store->FindById(Id);
        if (!Binding)
        {
            return {};
        }
        return Binding->Policy();
    }

} // namespace Prism::Application
