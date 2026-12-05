/** @file SockProbe.hpp @brief 真实 TCP stream 的资源和读尺寸观察辅助类型。 */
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

    /**
     * @brief 检查中继生命周期是否使用指定执行器。
     * @param Input 中继输入。
     * @param Executor 期望的执行器。
     * @return 存在生命周期且执行器相同时为 true，否则为 false。
     */
    [[nodiscard]] inline auto HasMatchingLifetime(const Prism::Transport::RelayLaneInput& Input,
                                                  const Net::any_io_executor& Executor) noexcept
        -> bool
    {
        return Input.Lifetime && Input.Lifetime->Executor() == Executor;
    }

    /**
     * @brief 在匹配的执行域预约中继方向后运行中继。
     * @param Input 按值接收的中继输入和生命周期。
     * @return 等待中继结束并交付中继结果。
     */
    [[nodiscard]] inline auto RunLaneWithDirections(Prism::Transport::RelayLaneInput Input)
        -> Net::awaitable<Prism::Transport::RelayLaneResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Executor = co_await Net::this_coro::executor;
        if (HasMatchingLifetime(Input, Executor))
            Input.Directions = Input.Lifetime->AcquireDirections();
        co_return co_await Prism::Transport::RelayLane::Run(std::move(Input));
    }

    /** @brief 记录泵启动、读写及资源释放的探针状态。 */
    struct PumpLaunchProbe final
    {
        /** @brief 第一方向是否已开始读取。 */
        bool ReadStarted{false};
        /** @brief 第一方向的读取是否已返回。 */
        bool ReadReturned{false};
        /** @brief 是否已注入执行器获取失败。 */
        bool Injected{false};
        /** @brief 注入失败时第一方向是否仍在等待读取。 */
        bool ReadPendingAtFailure{false};
        /** @brief 第一方向读取交付的故障。 */
        Prism::Fault::Failure ReadFailure{};
        /** @brief 每个方向的流是否已经销毁。 */
        std::array<bool, 2> Destroyed{};
        /** @brief 每个方向最近一次读取的缓冲大小，单位为字节。 */
        std::array<std::size_t, 2> ReadSize{};
        /** @brief 读取时观察到的最大缓冲池容量，单位为字节。 */
        std::size_t PoolCapacity{0};
        /** @brief 可选的借用缓冲池；观察期间须保持有效。 */
        Prism::Transport::BufferPool* Pool{nullptr};
    };

    /** @brief 在套接字流析构后记录指定方向的销毁回执。 */
    struct SocketDestructionReceipt final
    {
        /** @brief 借用的观察状态，须活到本对象析构。 */
        PumpLaunchProbe& Probe;
        /** @brief 观察数组中的方向索引，须为 0 或 1。 */
        std::size_t Direction;

        /** @brief 标记指定方向已销毁。 */
        ~SocketDestructionReceipt()
        {
            Probe.Destroyed[Direction] = true;
        }
    };

    /** @brief 保存待观察的 socket、方向和探针。 */
    struct ObservedSocketInput final
    {
        /** @brief 移交给被观察 TCP 流的 socket。 */
        Net::ip::tcp::socket Socket;
        /** @brief 借用的观察状态，须活到流析构。 */
        PumpLaunchProbe& Probe;
        /** @brief 观察数组的方向索引，须为 0 或 1。 */
        std::size_t Direction;
        /** @brief 是否在第二次取得执行器时注入失败。 */
        bool FailSecondExecutor{false};
    };

    /** @brief 包装 TCP 流并记录泵启动和流销毁。 */
    class ObservedSocketStream final : public Prism::Transport::ByteStream
    {
    public:
        /**
         * @brief 接管 socket 并保存方向和观察状态。
         * @param Input 按值移交 socket；探针须活到本对象析构。
         */
        explicit ObservedSocketStream(ObservedSocketInput Input)
            : Receipt_{Input.Probe, Input.Direction},
              Stream_(Prism::Transport::TcpStreamInput{.Socket = std::move(Input.Socket)}),
              Probe_(Input.Probe), Direction_(Input.Direction), FailSecondExecutor_(Input.FailSecondExecutor)
        {
        }

        /**
         * @brief 记录读取缓冲大小并从 TCP 流读取。
         * @param Buffer 借用的输出缓冲，须保持至等待结束。
         * @return 等待读取并交付字节数和故障。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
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

        /**
         * @brief 向被包装的 TCP 流写入数据。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至等待结束。
         * @return 等待写入并交付字节数和故障。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            return Stream_.WriteSome(Buffer);
        }

        /**
         * @brief 请求关闭被包装 TCP 流的写入端。
         * @return 等待关闭操作结束并交付成功或故障。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            return Stream_.ShutdownWrite();
        }

        /**
         * @brief 获取底层流的执行器，并按场景注入失败。
         * @return 底层流的执行器；指定场景的第二次调用抛出 bad_alloc。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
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
        /** @brief 在流及 socket 析构后记录销毁回执。 */
        SocketDestructionReceipt Receipt_;
        /** @brief 持有被观察 socket 的 TCP 流。 */
        Prism::Transport::TcpStream Stream_;
        /** @brief 借用的读取与销毁观察状态。 */
        PumpLaunchProbe& Probe_;
        /** @brief 当前流在观察数组中的方向索引。 */
        std::size_t Direction_;
        /** @brief 是否在第二次取得执行器时注入失败。 */
        bool FailSecondExecutor_;
        /** @brief 已调用执行器查询的次数。 */
        mutable std::size_t ExecutorCalls_{0};
    };
} // namespace Prism::Test::Transport
