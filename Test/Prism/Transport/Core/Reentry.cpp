/** @file Reentry.cpp @brief 关联分配器重入取消回归。 */
#include "CancelSock.hpp"

namespace
{
    /** @brief 在第二次序列遍历后记录关联分配器触发的同步取消。 */
    struct ReentrantCancelGate final
    {
        Net::cancellation_signal* Signal;
        GatedSocket* Carrier;
        bool Cancel;
        std::size_t Begins{0};
        std::size_t FiredAt{0};
        bool Armed{false};
        bool Fired{false};
        bool RootHadHandler{false};
    };

    /** @brief 遍历缓冲序列时为分配器重入场景设置触发条件。 */
    struct ReentrantBuffers final
    {
        using value_type = Net::mutable_buffer;
        using const_iterator = const value_type*;
        std::array<value_type, 2> Buffers;
        ReentrantCancelGate* Gate;

        [[nodiscard]] auto begin() const noexcept
            -> const_iterator
        {
            if (++Gate->Begins == 2U)
                Gate->Armed = true;
            return Buffers.data();
        }

        [[nodiscard]] auto end() const noexcept
            -> const_iterator
        {
            return Buffers.data() + Buffers.size();
        }
    };

    /**
     * @brief 在条件满足后的首次分配中记录并可选触发取消。
     * @tparam Type 分配的元素类型。
     */
    template <class Type>
    struct ReentrantAllocator final
    {
        using value_type = Type;
        ReentrantCancelGate* Gate;

        explicit ReentrantAllocator(ReentrantCancelGate* Value) noexcept : Gate(Value)
        {
        }

        template <class Other>
        ReentrantAllocator(const ReentrantAllocator<Other>& Value) noexcept : Gate(Value.Gate)
        {
        }

        [[nodiscard]] auto allocate(const std::size_t Count)
            -> Type*
        {
            if (Gate->Armed && !Gate->Fired)
            {
                Gate->Fired = true;
                Gate->FiredAt = Gate->Begins;
                Gate->RootHadHandler = Gate->Signal->slot().has_handler();
                if (Gate->Cancel)
                {
                    Gate->Carrier->MarkCanceled();
                    Gate->Signal->emit(Net::cancellation_type::partial);
                }
            }
            return std::allocator<Type>{}.allocate(Count);
        }

        auto deallocate(Type* Pointer, const std::size_t Count) noexcept
            -> void
        {
            std::allocator<Type>{}.deallocate(Pointer, Count);
        }

        template <class Other>
        [[nodiscard]] auto operator==(const ReentrantAllocator<Other>& Value) const noexcept
            -> bool
        {
            return Gate == Value.Gate;
        }
    };

    /**
     * @brief 检查分配器重入时的 scatter 读取和未消费前缀。
     * @param State 借用的场景状态，须存活至等待结束。
     * @param Cancel 是否在分配器重入时发出部分取消。
     * @return 等待结果检查和连接清理结束。
     */
    auto RunReentrantScatterRead(ExactWriteScenario& State, const bool Cancel)
        -> Net::awaitable<void>
    {
        co_await State.Peer.async_connect(State.Acceptor.local_endpoint(), Net::use_awaitable);
        auto Socket = co_await State.Acceptor.async_accept(Net::use_awaitable);
        auto Inner = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
        auto Outer = std::make_shared<GatedSocket>(Inner);
        const std::array Sentinel{std::byte{0x5A}};
        co_await Net::async_write(State.Peer, Net::buffer(Sentinel), Net::use_awaitable);
        boost::system::error_code ShutdownError;
        State.Peer.shutdown(Net::ip::tcp::socket::shutdown_send, ShutdownError);
        EXPECT_FALSE(ShutdownError);
        std::array<std::byte, 2> Input{};
        ReentrantCancelGate Gate{&State.Cancellation, Outer.get(), Cancel};
        const ReentrantBuffers Buffers{{Net::buffer(Input.data(), 1U), Net::buffer(Input.data() + 1U, 1U)},
                                       &Gate};
        Prism::Transport::Connector Adapter(Outer);
        Adapter.async_read_some(
            Buffers,
            Net::bind_allocator(ReentrantAllocator<std::byte>{&Gate},
                                Net::bind_cancellation_slot(
                                    State.Cancellation.slot(),
                                    [&State](boost::system::error_code Error, const std::size_t Bytes)
                                    {
                                        State.AsioError = Error;
                                        State.Result.Bytes = Bytes;
                                        ++State.Calls;
                                        Net::post(
                                            State.Peer.get_executor(), [&State]
                                            { (void)State.Completed.try_send(boost::system::error_code{}); });
                                    })));
        EXPECT_EQ(State.Calls, 0U);
        bool TimedOut = false;
        Net::experimental::channel<void(boost::system::error_code)> TimerDone(State.Peer.get_executor(), 1);
        Net::steady_timer Watchdog(State.Peer.get_executor(), std::chrono::seconds(5));
        Watchdog.async_wait(
            [Outer, &TimedOut, &TimerDone](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    TimedOut = true;
                    EXPECT_TRUE(Outer->Cancel());
                }
                (void)TimerDone.try_send(boost::system::error_code{});
            });
        co_await State.Completed.async_receive(Net::use_awaitable);
        (void)Watchdog.cancel();
        co_await TimerDone.async_receive(Net::use_awaitable);
        EXPECT_FALSE(TimedOut);
        EXPECT_TRUE(Gate.Fired);
        EXPECT_EQ(Gate.FiredAt, 2U);
        EXPECT_TRUE(Gate.RootHadHandler);
        EXPECT_EQ(State.Calls, 1U);
        EXPECT_EQ(Outer->StartsAfterCancel(), 0U);
        auto ExpectedError = boost::system::error_code{};
        auto ExpectedBytes = 1U;
        auto ExpectedByte = Sentinel.front();
        if (Cancel)
        {
            ExpectedError = boost::system::error_code(Net::error::operation_aborted);
            ExpectedBytes = 0U;
            ExpectedByte = std::byte{};
        }
        EXPECT_EQ(State.AsioError, ExpectedError);
        EXPECT_EQ(State.Result.Bytes, ExpectedBytes);
        EXPECT_EQ(Input[0], ExpectedByte);
        EXPECT_EQ(Input[1], std::byte{});
        if (Cancel)
        {
            std::array<std::byte, 1> Remaining{};
            const auto Read = co_await Inner->ReadExact(Remaining);
            EXPECT_TRUE(Read.Failure.Succeeded());
            EXPECT_EQ(Read.Bytes, Sentinel.size());
            EXPECT_EQ(Remaining, Sentinel);
        }
        std::array<std::byte, 1> End{};
        const auto Eof = co_await Inner->ReadSome(End);
        EXPECT_EQ(Eof.Bytes, 0U);
        EXPECT_EQ(Eof.Failure.Code, Prism::Fault::Code::Eof);
        co_await CloseExactWrite(Outer, Inner);
        EXPECT_EQ(State.Calls, 1U);
        State.Peer.close(ShutdownError);
        State.Acceptor.close(ShutdownError);
    }

    auto VerifyReentrantScatterRead(const bool Cancel)
        -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        ExactWriteScenario State(Executor);
        std::exception_ptr Failure;
        bool Completed = false;
        Net::co_spawn(Executor, RunReentrantScatterRead(State, Cancel),
                      [&](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          Completed = true;
                      });
        Io.run();
        EXPECT_TRUE(Completed);
        if (Failure)
            std::rethrow_exception(Failure);
    }
} // namespace

TEST(Connector, ScatterReadPreservesSocketPrefixOnReentrantAllocatorCancellation)
{
    VerifyReentrantScatterRead(true);
}

TEST(Connector, ScatterReadReentrantAllocatorWithoutCancellationReadsSocket)
{
    VerifyReentrantScatterRead(false);
}
