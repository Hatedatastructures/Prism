/** @file ServerStream.cpp @brief sing-mux 子流 I/O 实现。 */
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Multiplex/SingMux/ServerStream.hpp>

#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Mux::SingMux
{
    namespace
    {
        /** @brief 保持子流存活并转发原始完成回调的关联属性。 */
        struct IoCompletion final
        {
            using Completion = Prism::IoTransport::Completion;
            using executor_type = Net::associated_executor_t<Completion>;
            using allocator_type = Net::associated_allocator_t<Completion>;
            using cancellation_slot_type = Net::associated_cancellation_slot_t<Completion>;

            std::shared_ptr<SrvStream> Carrier;
            Completion Handler;

            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Net::get_associated_executor(Handler);
            }

            [[nodiscard]] auto get_allocator() const noexcept
                -> allocator_type
            {
                return Net::get_associated_allocator(Handler);
            }

            [[nodiscard]] auto get_cancellation_slot() const noexcept
                -> cancellation_slot_type
            {
                return Net::get_associated_cancellation_slot(Handler);
            }

            auto operator()(std::exception_ptr Failure, Prism::IoResult Result)
                -> void
            {
                Carrier.reset();
                if (Failure)
                {
                    try
                    {
                        std::rethrow_exception(Failure);
                    }
                    catch (const boost::system::system_error& Error)
                    {
                        Result = Prism::IoResult{0,
                            Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()))};
                    }
                    catch (...)
                    {
                        Result = Prism::IoResult{0, {Prism::Fault::Code::IoError}};
                    }
                }
                if (Handler)
                {
                    std::move(Handler)(Result);
                }
            }
        };
    } // namespace

    /** @brief 将 SingMux 服务端子流接入字节流中继接口。 */
    class SrvStream::RelayStream final : public Prism::Transport::ByteStream
    {
    public:
        RelayStream(std::shared_ptr<SrvStream> Owner, IoSequence Lease,
            std::unique_ptr<Prism::Transport::ByteStream> Inner)
            : Owner_(std::move(Owner)), Lease_(std::move(Lease)), Inner_(std::move(Inner))
        {
        }

        ~RelayStream() override
        {
            Owner_->RelayBorrowed_ = false;
        }

        [[nodiscard]] auto TryReadSomeSync(const std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            if (Buffer.empty())
            {
                return Prism::IoResult{};
            }
            if (Owner_->PendingReadTerminal_ &&
                !Owner_->PendingReadTerminalConsumed_.exchange(true, std::memory_order_acq_rel))
            {
                return Prism::IoResult{0, *Owner_->PendingReadTerminal_};
            }
            return Inner_->TryReadSomeSync(Buffer);
        }

        [[nodiscard]] auto TryWriteSomeSync(const std::span<const std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult> override
        {
            if (!Owner_->ResponseWritten_)
            {
                return std::nullopt;
            }
            if (Buffer.empty())
            {
                return Prism::IoResult{};
            }
            return Inner_->TryWriteSomeSync(Buffer);
        }

        [[nodiscard]] auto ReadSome(const std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            if (Buffer.empty())
                co_return Prism::IoResult{};
            if (Owner_->PendingReadTerminal_ &&
                !Owner_->PendingReadTerminalConsumed_.exchange(true, std::memory_order_acq_rel))
            {
                co_return Prism::IoResult{0, *Owner_->PendingReadTerminal_};
            }
            co_return co_await Inner_->ReadSome(Buffer);
        }

        [[nodiscard]] auto WriteSome(const std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            const auto Response = co_await EnsureResponse();
            if (Response.Failed())
                co_return Prism::IoResult{0, Response};
            if (Buffer.empty())
                co_return Prism::IoResult{};
            co_return co_await WriteAll(Buffer);
        }

        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            co_return co_await Inner_->ShutdownWrite();
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }

    private:
        [[nodiscard]] static auto BrokenPipe()
            -> Prism::Fault::Failure
        {
            return Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe));
        }

        [[nodiscard]] auto EnsureResponse()
            -> Net::awaitable<Prism::Fault::Failure>
        {
            if (Owner_->ResponseWritten_)
                co_return Prism::Fault::Failure{};
            const std::array<std::byte, 1> Status{std::byte{0x00}};
            std::size_t Offset = 0;
            while (Offset < Status.size())
            {
                const auto Remaining = Status.size() - Offset;
                const auto Part =
                    co_await Inner_->WriteSome(std::span<const std::byte>(Status).subspan(Offset));
                if (Part.Bytes > Remaining)
                    co_return Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument};
                Offset += Part.Bytes;
                if (Part.Failure.Failed())
                    co_return Part.Failure;
                if (Part.Bytes == 0)
                    co_return BrokenPipe();
            }
            Owner_->ResponseWritten_ = true;
            co_return Prism::Fault::Failure{};
        }

        [[nodiscard]] auto WriteAll(const std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            std::size_t Offset = 0;
            while (Offset < Buffer.size())
            {
                const auto Remaining = Buffer.size() - Offset;
                const auto Part = co_await Inner_->WriteSome(Buffer.subspan(Offset));
                if (Part.Bytes > Remaining)
                {
                    const auto Failure = [&Part]() -> Prism::Fault::Failure
                    {
                        if (Part.Failure.Failed())
                        {
                            return Part.Failure;
                        }
                        return {Prism::Fault::Code::InvalidArgument};
                    }();
                    co_return Prism::IoResult{Offset, Failure};
                }
                Offset += Part.Bytes;
                if (Part.Failure.Failed())
                    co_return Prism::IoResult{Offset, Part.Failure};
                if (Part.Bytes == 0)
                    co_return Prism::IoResult{Offset, BrokenPipe()};
            }
            co_return Prism::IoResult{Offset, {}};
        }

        std::shared_ptr<SrvStream> Owner_;
        IoSequence Lease_;
        std::unique_ptr<Prism::Transport::ByteStream> Inner_;
    };

    auto SrvStream::StartWrite(const std::span<const std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        auto Owner = std::static_pointer_cast<SrvStream>(IoTransport::shared_from_this());
        const auto StreamExecutor = Executor();
        auto Awaitable = Owner->WritePartial(Buffer);
        Net::co_spawn(StreamExecutor, std::move(Awaitable),
            IoCompletion{std::move(Owner), std::move(Handler)});
    }

    auto SrvStream::StartRead(std::span<std::byte> Buffer, Completion Handler)
        -> void
    {
        if (RelayBorrowed_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}});
            return;
        }
        if (Buffer.empty())
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {}});
            return;
        }
        if (PendingReadTerminal_ && !PendingReadTerminalConsumed_.exchange(true, std::memory_order_acq_rel))
        {
            const auto Terminal = *PendingReadTerminal_;
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, Terminal});
            return;
        }
        if (!Next_)
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, Missing()});
            return;
        }
        Next_->ReadSome(Buffer, std::move(Handler));
    }

    auto SrvStream::AcquireRelayStream()
        -> std::unique_ptr<Prism::Transport::ByteStream>
    {
        if (RelayBorrowed_ || !Next_ || !IoIdle())
            return {};
        auto Lease = AcquireIoSequence();
        if (!Lease)
            return {};
        auto Inner = Next_->AcquireRelayStream();
        if (!Inner || Inner->Executor() != Executor())
            return {};
        try
        {
            auto Owner = std::static_pointer_cast<SrvStream>(IoTransport::shared_from_this());
            auto Stream =
                std::make_unique<RelayStream>(std::move(Owner), std::move(*Lease), std::move(Inner));
            RelayBorrowed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }

    [[nodiscard]] auto SrvStream::WritePartial(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Next_)
        {
            co_return Prism::IoResult{0,
                Prism::Fault::FromNative(std::make_error_code(std::errc::not_connected))};
        }
        if (!ResponseWritten_)
        {
            const std::array<std::byte, 1> Status{std::byte{0x00}};
            const auto StatusResult = co_await WriteAll(Status);
            if (StatusResult.Bytes == Status.size())
            {
                ResponseWritten_ = true;
            }
            if (StatusResult.Failure.Failed())
                co_return Prism::IoResult{0, StatusResult.Failure};
            if (StatusResult.Bytes != Status.size())
            {
                co_return Prism::IoResult{0,
                    Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe))};
            }
        }
        if (Buffer.empty())
        {
            co_return Prism::IoResult{};
        }
        co_return co_await WriteAll(Buffer);
    }

    [[nodiscard]] auto SrvStream::WriteAll(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        std::size_t Offset = 0;
        while (Offset < Buffer.size())
        {
            const auto Remaining = Buffer.size() - Offset;
            const auto Part = co_await Next_->WriteSome(Buffer.subspan(Offset));
            if (Part.Bytes > Remaining)
            {
                const auto Failure = [&Part]() -> Prism::Fault::Failure
                {
                    if (Part.Failure.Failed())
                    {
                        return Part.Failure;
                    }
                    return Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe));
                }();
                co_return Prism::IoResult{Offset, Failure};
            }
            Offset += Part.Bytes;
            if (Part.Failure.Failed())
                co_return Prism::IoResult{Offset, Part.Failure};
            if (Part.Bytes == 0)
            {
                co_return Prism::IoResult{Offset,
                    Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe))};
            }
        }
        co_return Prism::IoResult{Offset, {}};
    }

} // namespace Prism::Mux::SingMux
