/** @file Methods.hpp @brief Trojan 连接载体成员方法的模板实现。 */
#pragma once

#include <Prism/Protocols/Proxy/Trojan/Session/Session.hpp>

namespace Prism::Trojan
{
    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Executor() const
        -> Net::any_io_executor
    {
        if (!NextLayer_)
        {
            return Prism::IoTransport::Executor();
        }
        return NextLayer_->Executor();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::OnClose()
        -> ControlResult
    {
        if (NextLayer_)
        {
            return NextLayer_->Close();
        }
        return {};
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::OnCancel()
        -> ControlResult
    {
        if (NextLayer_)
        {
            return NextLayer_->Cancel();
        }
        return {};
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::NextLayer() noexcept
        -> Prism::IoTransport*
    {
        return NextLayer_.get();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::NextLayer() const noexcept
        -> const Prism::IoTransport*
    {
        return NextLayer_.get();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Release()
        -> SharedIoTransport
    {
        return std::move(NextLayer_);
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Arena() noexcept
        -> Prism::Memory::ResourcePointer
    {
        return Mem_.Arena();
    }

    template <Prism::Memory::Restrict Memory>
    auto Conn<Memory>::Request() const
        -> const RequestHeader&
    {
        return Request_;
    }

    template <Prism::Memory::Restrict Memory>
    inline auto Conn<Memory>::ReadExactIo(std::span<std::uint8_t> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        Prism::IoResult Result;
        std::size_t Done = 0;
        while (Done < Buffer.size())
        {
            if (Used_ > 0)
            {
                const auto N = std::min(Buffer.size() - Done, Used_);
                std::memcpy(Buffer.data() + Done, Buf_.data(), N);
                if (N < Used_)
                {
                    std::memmove(Buf_.data(), Buf_.data() + N, Used_ - N);
                    Used_ -= N;
                }
                else
                {
                    Buf_.clear();
                    Used_ = 0;
                }
                Done += N;
                Result.Bytes = Done;
                continue;
            }
            if (ReadTerminal_)
            {
                Result.Failure = *ReadTerminal_;
                co_return Result;
            }
            if (!NextLayer_)
            {
                Result.Failure = {Prism::Fault::Code::IoError};
                co_return Result;
            }
            std::array<std::uint8_t, 512> Chunk;
            const auto Part = co_await NextLayer_->ReadSome(
                std::span<std::byte>(reinterpret_cast<std::byte*>(Chunk.data()), Chunk.size()));
            if (Part.Bytes > Chunk.size())
            {
                ReadTerminal_ =
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                Result.Failure = *ReadTerminal_;
                co_return Result;
            }
            const auto Consumed = std::min(Buffer.size() - Done, Part.Bytes);
            if (Consumed != 0)
            {
                std::memcpy(Buffer.data() + Done, Chunk.data(), Consumed);
                Done += Consumed;
                Result.Bytes = Done;
            }
            if (Part.Bytes > Consumed)
            {
                Buf_.insert(Buf_.end(), Chunk.begin() + static_cast<std::ptrdiff_t>(Consumed),
                    Chunk.begin() + static_cast<std::ptrdiff_t>(Part.Bytes));
                Used_ += Part.Bytes - Consumed;
            }
            if (Part.Failure.Failed())
            {
                ReadTerminal_ = Part.Failure;
                if (Done == Buffer.size())
                {
                    co_return Result;
                }
                Result.Failure = Part.Failure;
                co_return Result;
            }
            if (Part.Bytes == 0)
            {
                Result.Failure = {Prism::Fault::Code::WouldBlock};
                co_return Result;
            }
        }
        co_return Result;
    }
} // namespace Prism::Trojan
