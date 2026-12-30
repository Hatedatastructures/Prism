/**
 * @file ProbeBuffer.cpp
 * @brief 连接级增量探测缓冲区实现。
 */
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>

#include <algorithm>
#include <cstring>
#include <memory>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Recognition
{
    namespace
    {
        constexpr std::size_t InitialHeapCapacity = 4096U;

        [[nodiscard]] auto IsEof(const Prism::Fault::Failure& Failure) noexcept
            -> bool
        {
            return Failure.Code == Prism::Fault::Code::Eof ||
                (Failure.Native && Prism::Fault::ToCode(Failure.Native) == Prism::Fault::Code::Eof);
        }

        [[nodiscard]] auto StatusForTerminal(const Prism::Fault::Failure& Failure) noexcept
            -> RecognitionStatus
        {
            if (IsEof(Failure))
            {
                return RecognitionStatus::EndOfStream;
            }
            return RecognitionStatus::IoError;
        }
    } // namespace

    ProbeBuf::ProbeBuf(const std::size_t MaxBytes, std::shared_ptr<Prism::Memory::BytePool> Bytes)
        : MaxBytes_((std::min)(MaxBytes, MaxSupportedBytes)), Bytes_(std::move(Bytes))
    {
    }

    auto ProbeBuf::Snapshot() const
        -> ProbeSnapshot
    {
        if (UsingHeap_)
        {
            return ProbeSnapshot{Storage_};
        }
        auto Copy = std::make_shared<std::vector<std::byte>>(Inline_.data(), Inline_.data() + InlineSize_);
        return ProbeSnapshot{std::move(Copy)};
    }

    auto ProbeBuf::Seed(const std::span<const std::byte> Data)
        -> bool
    {
        if (Data.size() > MaxBytes_ || Size() > MaxBytes_ - Data.size())
        {
            return false;
        }
        if (Data.empty())
        {
            return true;
        }
        if (!UsingHeap_ && InlineSize_ + Data.size() <= InlineCapacity)
        {
            std::memcpy(Inline_.data() + InlineSize_, Data.data(), Data.size());
            InlineSize_ += Data.size();
            return true;
        }
        PromoteToHeap(Size() + Data.size());
        EnsureWritable();
        Storage_->insert(Storage_->end(), Data.begin(), Data.end());
        return true;
    }

    auto ProbeBuf::Ensure(Prism::IoTransport& Transport, const std::size_t Minimum)
        -> Net::awaitable<ProbeFillResult>
    {
        ProbeFillResult Result;
        if (Minimum <= Size())
        {
            co_return Result;
        }
        if (Minimum > MaxBytes_)
        {
            Result.Status = RecognitionStatus::BudgetExceeded;
            co_return Result;
        }
        if (Terminal_.Failed())
        {
            Result.Status = StatusForTerminal(Terminal_);
            Result.Error = Prism::Fault::ToNative(Terminal_);
            co_return Result;
        }

        while (Size() < Minimum)
        {
            const auto OriginalSize = Size();
            const auto Need = Minimum - OriginalSize;
            std::span<std::byte> Target;
            if (!UsingHeap_ && Minimum <= InlineCapacity)
            {
                Target = std::span<std::byte>(Inline_.data() + OriginalSize, Need);
            }
            else
            {
                PromoteToHeap(Minimum);
                EnsureWritable();
                Storage_->resize(Minimum);
                Target = std::span<std::byte>(Storage_->data() + OriginalSize, Need);
            }

            const auto Part = co_await Transport.ReadSome(Target);
            const auto Read = Part.Bytes;
            if (Read > Need)
            {
                if (UsingHeap_)
                {
                    Storage_->resize(OriginalSize);
                }
                Result.Status = RecognitionStatus::IoError;
                Terminal_ = Part.Failure;
                if (!Terminal_.Failed())
                {
                    Terminal_ = Prism::Fault::FromNative(std::make_error_code(std::errc::value_too_large));
                }
                Result.Error = Prism::Fault::ToNative(Terminal_);
                co_return Result;
            }

            if (UsingHeap_)
            {
                Storage_->resize(OriginalSize + Read);
            }
            else
            {
                InlineSize_ = OriginalSize + Read;
            }
            Result.Added += Read;
            if (Part.Failure.Failed())
            {
                Terminal_ = Part.Failure;
                if (IsEof(Terminal_))
                {
                    if (Size() >= Minimum)
                    {
                        Result.Status = RecognitionStatus::Accepted;
                        co_return Result;
                    }
                    Result.Status = RecognitionStatus::EndOfStream;
                }
                else
                {
                    Result.Status = RecognitionStatus::IoError;
                }
                Result.Error = Prism::Fault::ToNative(Terminal_);
                co_return Result;
            }
            if (Read == 0)
            {
                Terminal_ = Prism::Fault::Failure{Prism::Fault::Code::Eof};
                Result.Status = RecognitionStatus::EndOfStream;
                co_return Result;
            }
        }

        co_return Result;
    }

    auto ProbeBuf::ReadSome(Prism::IoTransport& Transport, const std::size_t Maximum)
        -> Net::awaitable<ProbeFillResult>
    {
        const auto Read = co_await ReadSomeWithTerminal(Transport, Maximum);
        co_return ProbeFillResult{Read.Status, Read.Added, Prism::Fault::ToNative(Read.Failure)};
    }

    auto ProbeBuf::ReadSomeWithTerminal(Prism::IoTransport& Transport, const std::size_t Maximum)
        -> Net::awaitable<ProbeReadResult>
    {
        ProbeReadResult Result;
        if (Maximum == 0)
        {
            co_return Result;
        }
        if (Terminal_.Failed())
        {
            Result.Status = StatusForTerminal(Terminal_);
            Result.Failure = Terminal_;
            co_return Result;
        }
        const auto OriginalSize = Size();
        if (OriginalSize >= MaxBytes_)
        {
            Result.Status = RecognitionStatus::BudgetExceeded;
            co_return Result;
        }

        const auto ReadSize = (std::min)(Maximum, MaxBytes_ - OriginalSize);
        std::span<std::byte> Target;
        if (!UsingHeap_ && OriginalSize + ReadSize <= InlineCapacity)
        {
            Target = std::span<std::byte>(Inline_.data() + OriginalSize, ReadSize);
        }
        else
        {
            PromoteToHeap(OriginalSize + ReadSize);
            EnsureWritable();
            Storage_->resize(OriginalSize + ReadSize);
            Target = std::span<std::byte>(Storage_->data() + OriginalSize, ReadSize);
        }

        const auto Part = co_await Transport.ReadSome(Target);
        const auto Read = Part.Bytes;
        if (Read > ReadSize)
        {
            if (UsingHeap_)
            {
                Storage_->resize(OriginalSize);
            }
            Result.Status = RecognitionStatus::IoError;
            Terminal_ = Part.Failure;
            if (!Terminal_.Failed())
            {
                Terminal_ = Prism::Fault::FromNative(std::make_error_code(std::errc::value_too_large));
            }
            Result.Failure = Terminal_;
            co_return Result;
        }

        if (UsingHeap_)
        {
            Storage_->resize(OriginalSize + Read);
        }
        else
        {
            InlineSize_ = OriginalSize + Read;
        }
        Result.Added = Read;
        if (Part.Failure.Failed())
        {
            Terminal_ = Part.Failure;
            if (IsEof(Terminal_))
            {
                if (Read > 0)
                {
                    Result.Status = RecognitionStatus::Accepted;
                    Result.Failure = {};
                    co_return Result;
                }
                Result.Status = RecognitionStatus::EndOfStream;
            }
            else
            {
                Result.Status = RecognitionStatus::IoError;
            }
            Result.Failure = Terminal_;
            co_return Result;
        }
        if (Read == 0)
        {
            Terminal_ = Prism::Fault::Failure{Prism::Fault::Code::Eof};
            Result.Status = RecognitionStatus::EndOfStream;
        }
        co_return Result;
    }

    auto ProbeBuf::Replay(Prism::SharedIoTransport Transport, Prism::Fault::Failure Terminal) const
        -> std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>
    {
        if (!Transport)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Terminal_.Failed())
        {
            Terminal = Terminal_;
        }
        if (Data().empty() && !Terminal.Failed())
        {
            return Transport;
        }
        return Prism::Transport::PreviewIo::Create(Transport,
            Prism::Transport::PrefixInput{Data(), Bytes_, std::move(Terminal)});
    }

    auto ProbeBuf::PromoteToHeap(const std::size_t ReserveHint)
        -> void
    {
        if (UsingHeap_)
        {
            return;
        }
        Storage_ = std::make_shared<std::vector<std::byte>>();
        Storage_->reserve((std::min)(MaxBytes_, (std::max)(ReserveHint, InitialHeapCapacity)));
        if (InlineSize_ > 0U)
        {
            Storage_->assign(Inline_.data(), Inline_.data() + InlineSize_);
        }
        UsingHeap_ = true;
    }

    auto ProbeBuf::EnsureWritable()
        -> void
    {
        if (UsingHeap_ && Storage_.use_count() > 1)
        {
            Storage_ = std::make_shared<std::vector<std::byte>>(*Storage_);
            Storage_->reserve((std::min)(MaxBytes_, InitialHeapCapacity));
        }
    }
} // namespace Prism::Recognition
