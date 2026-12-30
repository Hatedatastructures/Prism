/**
 * @file Failure.cpp
 * @brief Common 包异常与首因投影实现。
 */

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>

#include <boost/system/system_error.hpp>

#include <new>
#include <system_error>

namespace Prism::Protocols
{
    auto DatagramFailure::Preserve(std::optional<Prism::Fault::Failure>& First,
        Prism::Fault::Failure Next) noexcept
        -> void
    {
        if (Next.Succeeded())
        {
            return;
        }
        if (!First)
        {
            First = Next;
        }
        else if (!First->Native && Next.Native)
        {
            First->Native = Next.Native;
        }
    }

    auto DatagramFailure::IsRetryableLifecycle(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Failed() &&
            (Failure.Code == Prism::Fault::Code::Canceled || Failure.Code == Prism::Fault::Code::WouldBlock ||
                Failure.Code == Prism::Fault::Code::Blocked);
    }

    auto DatagramFailure::PreservePrimary(std::expected<void, Prism::Fault::Failure>& Primary,
        const Prism::Fault::Failure Secondary) noexcept
        -> void
    {
        if (Secondary.Succeeded())
        {
            return;
        }
        if (Primary || IsRetryableLifecycle(Primary.error()))
        {
            Primary = std::unexpected(Secondary);
        }
    }

    auto DatagramFailure::IsPeerClose(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Code == Prism::Fault::Code::IoError &&
            Failure.Native == static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe));
    }

    auto DatagramFailure::IsIdleClose(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Succeeded() || Failure.Code == Prism::Fault::Code::Canceled ||
            Failure.Code == Prism::Fault::Code::Eof || IsPeerClose(Failure);
    }

    auto DatagramFailure::FromException(std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(std::move(Exception), Prism::Fault::Code::IoError,
            Prism::Fault::Code::IoError);
    }
} // namespace Prism::Protocols
