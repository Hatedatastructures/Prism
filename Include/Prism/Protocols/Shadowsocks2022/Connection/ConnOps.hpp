/** @file ConnOps.hpp @brief Shadowsocks 2022 独占中继流的操作实现。 */
#pragma once

#include <Prism/Protocols/Shadowsocks2022/Connection/Conn.hpp>

namespace Prism::Shadowsocks2022
{
    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::RelayByteStream::ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Owner_->RelayCanceled_ || !!Cancellation.cancelled())
        {
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        }
        if (ReadFailure_)
        {
            co_return Prism::IoResult{0, *ReadFailure_};
        }
        if (ReadActive_)
        {
            co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
        }
        ReadActive_ = true;
        ActiveReset Reset{ReadActive_};
        try
        {
            auto Result = co_await Owner_->Record_.ReadSome(Buffer, ReadCipher_);
            if (Result.Failure.Failed())
            {
                ReadFailure_ = Result.Failure;
            }
            co_return Result;
        }
        catch (...)
        {
            ReadFailure_ = CurrentFailure();
        }
        co_return Prism::IoResult{0, *ReadFailure_};
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::RelayByteStream::WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Owner_->RelayCanceled_ || !!Cancellation.cancelled())
        {
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        }
        if (WriteFailure_)
        {
            co_return Prism::IoResult{0, *WriteFailure_};
        }
        if (WriteActive_ || WriteClosed_)
        {
            co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
        }
        WriteActive_ = true;
        ActiveReset Reset{WriteActive_};
        try
        {
            auto Result = co_await Owner_->Record_.WriteSome(Buffer, WriteCipher_);
            if (Result.Failure.Failed())
            {
                WriteFailure_ = Result.Failure;
            }
            co_return Result;
        }
        catch (...)
        {
            WriteFailure_ = CurrentFailure();
        }
        co_return Prism::IoResult{0, *WriteFailure_};
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::RelayByteStream::ShutdownWrite()
            -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Owner_->RelayCanceled_ || !!Cancellation.cancelled())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        if (WriteFailure_)
        {
            co_return std::unexpected(*WriteFailure_);
        }
        if (WriteClosed_)
        {
            co_return ControlResult{};
        }
        if (WriteActive_)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }
        WriteActive_ = true;
        ActiveReset Reset{WriteActive_};
        try
        {
            const auto Result = co_await Owner_->Record_.WriteShutdown();
            if (Result)
            {
                WriteClosed_ = true;
            }
            else
            {
                WriteFailure_ = Result.error();
            }
            co_return Result;
        }
        catch (...)
        {
            WriteFailure_ = CurrentFailure();
        }
        co_return std::unexpected(*WriteFailure_);
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::RelayByteStream::CurrentFailure() noexcept
            -> Prism::Fault::Failure
    {
        try
        {
            throw;
        }
        catch (const std::bad_alloc&)
        {
            return {Prism::Fault::Code::ResourceUnavailable};
        }
        catch (const boost::system::system_error& Error)
        {
            return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
    }

    template <Prism::Memory::Restrict Memory>
    [[nodiscard]] inline auto Conn<Memory>::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        try
        {
            const auto Domain = Executor();
            const auto* Strand = Domain.template target<Net::strand<Net::any_io_executor>>();
            if (Strand && !Strand->running_in_this_thread())
            {
                return {};
            }
            if (RelayArmed_ || RelayCanceled_ || !IsValid() || !Record_.IsConfigured() || !IsOpen() ||
                !IoIdle())
            {
                return {};
            }
            auto Owner = std::static_pointer_cast<Conn>(Prism::IoCarrier::weak_from_this().lock());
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
            auto Stream = std::make_unique<RelayByteStream>(std::move(Owner), std::move(*Sequence),
                                                            std::move(Lower));
            RelayArmed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }
} // namespace Prism::Shadowsocks2022
