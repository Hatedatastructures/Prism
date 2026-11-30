/** @file ByteStreamSocketProbe.hpp @brief 真实 TCP stream 的资源和读尺寸观察辅助类型。 */
#pragma once

#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/TcpStream.hpp>
#include <boost/asio/this_coro.hpp>

#include <array>
#include <cstddef>
#include <new>
#include <span>
#include <utility>

namespace Prism::Test::Transport
{
    namespace Net = boost::asio;

    [[nodiscard]] inline auto HasMatchingLifetime(const Prism::Transport::RelayLaneInput& Input,
        const Net::any_io_executor& Executor) noexcept -> bool
    {
        return Input.Lifetime && Input.Lifetime->Executor() == Executor;
    }

    [[nodiscard]] inline auto RunLaneWithDirections(Prism::Transport::RelayLaneInput Input)
        -> Net::awaitable<Prism::Transport::RelayLaneResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Executor = co_await Net::this_coro::executor;
        if (HasMatchingLifetime(Input, Executor))
            Input.Directions = Input.Lifetime->AcquireDirections();
        co_return co_await Prism::Transport::RelayLane::Run(std::move(Input));
    }

    struct PumpLaunchProbe final
    {
        bool ReadStarted{false};
        bool ReadReturned{false};
        bool Injected{false};
        bool ReadPendingAtFailure{false};
        Prism::Fault::Failure ReadFailure{};
        std::array<bool, 2> Destroyed{};
        std::array<std::size_t, 2> ReadSize{};
        std::size_t PoolCapacity{0};
        Prism::Transport::BufferPool* Pool{nullptr};
    };

    struct SocketDestructionReceipt final
    {
        PumpLaunchProbe& Probe;
        std::size_t Direction;
        ~SocketDestructionReceipt()
        {
            Probe.Destroyed[Direction] = true;
        }
    };

    struct ObservedSocketInput final
    {
        Net::ip::tcp::socket Socket;
        PumpLaunchProbe& Probe;
        std::size_t Direction;
        bool FailSecondExecutor{false};
    };

    class ObservedSocketStream final : public Prism::Transport::IByteStream
    {
    public:
        explicit ObservedSocketStream(ObservedSocketInput Input)
            : Receipt_{Input.Probe, Input.Direction},
              Stream_(Prism::Transport::TcpStreamInput{.Socket = std::move(Input.Socket)}),
              Probe_(Input.Probe), Direction_(Input.Direction), FailSecondExecutor_(Input.FailSecondExecutor)
        {
        }

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            Probe_.ReadSize[Direction_] = Buffer.size();
            if (Probe_.Pool)
            {
                const auto Capacity = Probe_.Pool->CapacityBytes();
                if (Capacity > Probe_.PoolCapacity)
                    Probe_.PoolCapacity = Capacity;
            }
            if (Direction_ == 0U)
                Probe_.ReadStarted = true;
            const auto Result = co_await Stream_.ReadSome(Buffer);
            if (Direction_ == 0U)
            {
                Probe_.ReadFailure = Result.Failure;
                Probe_.ReadReturned = true;
            }
            co_return Result;
        }

        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            return Stream_.WriteSome(Buffer);
        }

        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override
        {
            return Stream_.ShutdownWrite();
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            if (FailSecondExecutor_ && ++ExecutorCalls_ == 2U)
            {
                Probe_.Injected = true;
                Probe_.ReadPendingAtFailure = Probe_.ReadStarted && !Probe_.ReadReturned;
                throw std::bad_alloc();
            }
            return Stream_.Executor();
        }

    private:
        SocketDestructionReceipt Receipt_; // 在 Stream_ 及其 socket 析构后记录回执。
        Prism::Transport::TcpStream Stream_;
        PumpLaunchProbe& Probe_;
        std::size_t Direction_;
        bool FailSecondExecutor_;
        mutable std::size_t ExecutorCalls_{0};
    };
} // namespace Prism::Test::Transport
