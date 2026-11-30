/**
 * @file RecordReadWindow.hpp
 * @brief Shadowsocks 2022 有界密文预读窗口。
 * @details 生产路径预读最多一个最大 record，并把同一底层读取中的后续完整 record
 *          留给后续解析；可配置窗口只供内部容量实验。终止失败只在窗口字节耗尽
 *          后交付。
 */
#pragma once

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Compatible.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Shadowsocks2022/Connection/Session.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <span>

namespace Prism::Shadowsocks2022::detail
{

    namespace Net = boost::asio;
    namespace ss = Prism::Shadowsocks2022;

    /** @brief ConnRecord 独占的接收窗；同一时刻至多一个底层读操作。 */
    template <Prism::Memory::Restrict Memory, std::size_t WindowRecordCount = 1>
    class ConnRecordReadWindow final
    {
        static_assert(WindowRecordCount != 0);

    public:
        using Session = ConnSession<Memory>;
        using CipherBuffer = typename Memory::template Buffer<std::uint8_t>;

        enum class Status : std::uint8_t
        {
            Complete,
            CleanEof,
        };

        struct ExactFailure final
        {
            Prism::Fault::Failure Cause;
            std::size_t Consumed{0};
        };

        explicit ConnRecordReadWindow(Session& SessionValue)
            : Session_(SessionValue), Encoded_(SessionValue.Mem_.template MakeBuffer<std::uint8_t>(0))
        {
        }

        auto Attach(Prism::Transport::IByteStream* Stream) noexcept -> void
        {
            RelayStream_ = Stream;
        }

        auto Detach(const Prism::Transport::IByteStream* Stream) noexcept -> void
        {
            if (RelayStream_ == Stream)
            {
                RelayStream_ = nullptr;
            }
        }

        /** @brief 先消费已预读字节，再按需补齐精确读取。 */
        [[nodiscard]] auto ReceiveExact(std::span<std::uint8_t> Buffer)
            -> Net::awaitable<std::expected<Status, ExactFailure>>
        {
            if (!HasLower())
            {
                co_return std::unexpected(ExactFailure{WireFailure(Error::NotOpen), 0});
            }
            std::size_t Done = 0;
            while (Done < Buffer.size())
            {
                const auto Staged = Available();
                const auto Count = (std::min)(Buffer.size() - Done, Staged);
                if (Count != 0U)
                {
                    std::memcpy(Buffer.data() + Done, Encoded_.data() + EncodedBegin_, Count);
                    EncodedBegin_ += Count;
                    Done += Count;
                }
                if (Done == Buffer.size())
                {
                    co_return Status::Complete;
                }
                if (PendingFailure_)
                {
                    co_return FailureAt(*PendingFailure_, Done);
                }
                co_await Fill();
            }
            co_return Status::Complete;
        }

        /** @brief 确保一个完整密文 record 连续驻留窗口，成功时返回空失败。 */
        [[nodiscard]] auto Ensure(const std::size_t Required) -> Net::awaitable<Prism::Fault::Failure>
        {
            if (!HasLower())
            {
                co_return WireFailure(Error::NotOpen);
            }
            if (Required > ReceiveWindowSize)
            {
                co_return WireFailure(Error::BadLength);
            }
            while (Available() < Required)
            {
                if (PendingFailure_)
                {
                    if (PendingFailure_->Code == Prism::Fault::Code::Eof)
                    {
                        co_return TruncatedFailure(*PendingFailure_);
                    }
                    co_return *PendingFailure_;
                }
                co_await Fill();
            }
            co_return Prism::Fault::Failure{};
        }

        /** @brief 借出并消费一段已由 Ensure 确认的密文。 */
        [[nodiscard]] auto Take(const std::size_t Count) -> std::span<const std::uint8_t>
        {
            const auto Result = std::span<const std::uint8_t>(Encoded_.data() + EncodedBegin_, Count);
            EncodedBegin_ += Count;
            return Result;
        }

    private:
        static constexpr auto ReceiveWindowSize =
            (static_cast<std::size_t>(ss::MaxChunkSize) + ss::LenBlockSize + ss::AeadTagLen) *
            WindowRecordCount;

        [[nodiscard]] static auto WireFailure(const Error Value) noexcept -> Prism::Fault::Failure
        {
            return {Prism::Fault::Detail::MapProtocolCategoryValue(static_cast<int>(Value)), {}};
        }

        [[nodiscard]] static auto TruncatedFailure(Prism::Fault::Failure Cause) noexcept
            -> Prism::Fault::Failure
        {
            return {Prism::Fault::Code::BadMessage, Cause.Native};
        }

        [[nodiscard]] static auto TerminalFailure(Prism::Fault::Failure Cause) -> Prism::Fault::Failure
        {
            if (!Cause.Failed() || (Cause.Code == Prism::Fault::Code::Eof && !Cause.Native))
            {
                return {Prism::Fault::Code::Eof};
            }
            return Cause;
        }

        [[nodiscard]] static auto FailureAt(const Prism::Fault::Failure Cause, const std::size_t Consumed)
            -> std::expected<Status, ExactFailure>
        {
            if (Cause.Code == Prism::Fault::Code::Eof && Consumed == 0U)
            {
                return Status::CleanEof;
            }
            return std::unexpected(ExactFailure{Cause, Consumed});
        }

        [[nodiscard]] auto Available() const noexcept -> std::size_t
        {
            return EncodedEnd_ - EncodedBegin_;
        }

        [[nodiscard]] auto HasLower() const noexcept -> bool
        {
            return RelayStream_ != nullptr || Session_.NextLayer_ != nullptr;
        }

        auto Compact() noexcept -> void
        {
            if (EncodedBegin_ == 0U)
            {
                return;
            }
            const auto Remaining = Available();
            if (Remaining != 0U)
            {
                std::memmove(Encoded_.data(), Encoded_.data() + EncodedBegin_, Remaining);
            }
            EncodedBegin_ = 0;
            EncodedEnd_ = Remaining;
        }

        [[nodiscard]] auto ReadLower(std::span<std::uint8_t> Buffer) -> Net::awaitable<Prism::IoResult>
        {
            if (RelayStream_)
            {
                co_return co_await RelayStream_->ReadSome(Prism::AsBytes(Buffer));
            }
            co_return co_await Session_.NextLayer_->ReadSome(Prism::AsBytes(Buffer));
        }

        [[nodiscard]] auto Fill() -> Net::awaitable<void>
        {
            if (Encoded_.size() != ReceiveWindowSize)
            {
                Encoded_.resize(ReceiveWindowSize);
            }
            Compact();
            const auto Free = ReceiveWindowSize - EncodedEnd_;
            if (Free == 0U)
            {
                PendingFailure_ = WireFailure(Error::BadLength);
                co_return;
            }
            const auto Part =
                co_await ReadLower(std::span<std::uint8_t>(Encoded_.data() + EncodedEnd_, Free));
            if (Part.Bytes > Free)
            {
                PendingFailure_ =
                    Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, Part.Failure.Native};
                co_return;
            }
            EncodedEnd_ += Part.Bytes;
            if (Part.Bytes == 0U || Part.Failure.Failed())
            {
                PendingFailure_ = TerminalFailure(Part.Failure);
            }
        }

        Session& Session_;
        Prism::Transport::IByteStream* RelayStream_{nullptr};
        CipherBuffer Encoded_;
        std::size_t EncodedBegin_{0};
        std::size_t EncodedEnd_{0};
        std::optional<Prism::Fault::Failure> PendingFailure_{};
    };

} // namespace Prism::Shadowsocks2022::detail
