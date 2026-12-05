/** @file PayPermit.cpp @brief 逻辑有效载荷 permit 的 move 与结算实现。 */
#include <Prism/Contract/Account/PayBudget.hpp>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <utility>

namespace Prism::Contract
{
    PayPermit::PayPermit(std::uint64_t Bytes, std::shared_ptr<PayloadSettlement> Owner) noexcept
        : Bytes_(Bytes), Owner_(std::move(Owner))
    {
    }

    PayPermit::PayPermit(PayPermit&& Other) noexcept
        : Bytes_(std::exchange(Other.Bytes_, 0)), Owner_(std::move(Other.Owner_))
    {
    }

    auto PayPermit::operator=(PayPermit&& Other) noexcept
        -> PayPermit&
    {
        if (this != &Other)
        {
            Finish(0);
            Bytes_ = std::exchange(Other.Bytes_, 0);
            Owner_ = std::move(Other.Owner_);
        }
        return *this;
    }

    PayPermit::~PayPermit()
    {
        Finish(0);
    }

    auto PayPermit::Finish(const std::uint64_t Transferred) noexcept
        -> void
    {
        if (Owner_)
            Owner_->Complete(Bytes_, (std::min)(Transferred, Bytes_));
        Owner_.reset();
        Bytes_ = 0;
    }
} // namespace Prism::Contract
