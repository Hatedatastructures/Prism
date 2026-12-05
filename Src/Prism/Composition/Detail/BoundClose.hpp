/** @file BoundClose.hpp @brief BoundCat owner 关闭的私有模板实现。 */
#pragma once

#include <Prism/Composition/Provider/BoundCat.hpp>

namespace Prism::Composition::Provider
{
    template <typename T>
    auto BoundCat::CloseOwner(const T& Owner) noexcept
        -> void
    {
        if constexpr (requires { Owner->Close(); })
        {
            if (Owner)
            {
                Owner->Close();
            }
        }
    }
}
