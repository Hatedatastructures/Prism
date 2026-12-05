/** @file FastXfer.cpp @brief 双向 fast stream 转发、半关闭与取消退栈。 */
#include <Prism/Contract/Services/FirstXfer.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 按方向记录首次传输回调次数。 */
    class RecordingFirstTransfer final : public Prism::Contract::Services::FirstXfer
    {
    public:
        auto OnFirstTransfer(const std::size_t Direction) noexcept
            -> void override
        {
            if (Direction < Calls_.size())
                Calls_[Direction].fetch_add(1U, std::memory_order_acq_rel);
        }

        [[nodiscard]] auto Calls(const std::size_t Direction) const noexcept
            -> std::size_t
        {
            return Calls_[Direction].load(std::memory_order_acquire);
        }

    private:
        std::array<std::atomic<std::size_t>, 2> Calls_{};
    };

    /** @brief 累计快路径测试中上报的双向流量。 */
    class RecordingTrafficSink final : public Prism::Foundation::FlowSink
    {
    public:
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            if (Event.Kind != Prism::Foundation::TrafficEventKind::Bytes)
                return;
            Up_.fetch_add(Event.Up, std::memory_order_acq_rel);
            Down_.fetch_add(Event.Down, std::memory_order_acq_rel);
        }

        auto Retire(Prism::Foundation::TrafficRetirement)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto Up() const noexcept
            -> std::size_t
        {
            return Up_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto Down() const noexcept
            -> std::size_t
        {
            return Down_.load(std::memory_order_acquire);
        }

    private:
        std::atomic<std::size_t> Up_{0};
        std::atomic<std::size_t> Down_{0};
    };

    /** @brief 包装可靠载体并分别记录快速流获取及通用读写次数。 */
    class FastOnlyTransmission final : public Prism::IoCarrier
    {
    public:
        explicit FastOnlyTransmission(std::shared_ptr<Prism::Transport::Reliable> Inner)
            : Prism::IoCarrier(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override
        {
            FastAttempts_.fetch_add(1U, std::memory_order_acq_rel);
            auto Stream = Inner_->AcquireRelayStream();
            if (Stream)
                FastAcquired_.fetch_add(1U, std::memory_order_acq_rel);
            return Stream;
        }

        [[nodiscard]] auto FastAttempts() const noexcept
            -> std::size_t
        {
            return FastAttempts_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto FastAcquired() const noexcept
            -> std::size_t
        {
            return FastAcquired_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto GenericReads() const noexcept
            -> std::size_t
        {
            return GenericReads_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto GenericWrites() const noexcept
            -> std::size_t
        {
            return GenericWrites_.load(std::memory_order_acquire);
        }

    protected:
        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<Prism::IoCarrier::TransferReadState> override
        {
            return std::nullopt;
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            GenericReads_.fetch_add(1U, std::memory_order_acq_rel);
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            GenericWrites_.fetch_add(1U, std::memory_order_acq_rel);
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        std::shared_ptr<Prism::Transport::Reliable> Inner_;
        std::atomic<std::size_t> FastAttempts_{0};
        std::atomic<std::size_t> FastAcquired_{0};
        std::atomic<std::size_t> GenericReads_{0};
        std::atomic<std::size_t> GenericWrites_{0};
    };

    /** @brief 持有快路径测试的连接、载体和缓冲资源。 */
    struct FastPathScenario final
    {
        explicit FastPathScenario(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)), FirstClient(Executor),
              SecondClient(Executor), Bytes(std::make_shared<Prism::Memory::BytePool>(
                                          Prism::Memory::BytePoolOptions{64U * 1024U, 8U}))
        {
        }

        Tcp::acceptor Acceptor;
        Tcp::socket FirstClient;
        Tcp::socket SecondClient;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<FastOnlyTransmission> First;
        std::shared_ptr<FastOnlyTransmission> Second;
    };

    auto ConnectPair(const std::shared_ptr<FastPathScenario>& State)
        -> Net::awaitable<void>
    {
        const auto Endpoint = State->Acceptor.local_endpoint();
        co_await State->FirstClient.async_connect(Endpoint, Net::use_awaitable);
        auto First = co_await State->Acceptor.async_accept(Net::use_awaitable);
        co_await State->SecondClient.async_connect(Endpoint, Net::use_awaitable);
        auto Second = co_await State->Acceptor.async_accept(Net::use_awaitable);
        State->First = std::make_shared<FastOnlyTransmission>(
            std::make_shared<Prism::Transport::Reliable>(std::move(First)));
        State->Second = std::make_shared<FastOnlyTransmission>(
            std::make_shared<Prism::Transport::Reliable>(std::move(Second)));
    }

    /**
     * @brief 在两个测试载体间运行中继并返回其结果。
     * @param State 借用的共享指针变量，须连同场景保持有效至协程完成。
     * @param FirstTransfer 可空的首次传输观察器。
     * @param Traffic 可空的流量接收器。
     * @return 等待中继结束并交付结果。
     */
    auto RunRelay(const std::shared_ptr<FastPathScenario>& State,
                  std::shared_ptr<Prism::Contract::Services::FirstXfer> FirstTransfer = {},
                  std::shared_ptr<Prism::Foundation::FlowSink> Traffic = {})
        -> Net::awaitable<Prism::Network::Relay::Result>
    {
        co_return co_await Prism::Network::Relay::Run(Prism::Network::Relay::Request{
            .Inbound = State->First,
            .Outbound = State->Second,
            .BufferSize = 64U * 1024U,
            .Observation = Prism::Foundation::TrafficObservation{std::move(Traffic), {}},
            .Bytes = State->Bytes,
            .FirstTransfer = std::move(FirstTransfer)});
    }

    auto DriveClients(const std::shared_ptr<FastPathScenario>& State)
        -> Net::awaitable<void>
    {
        const std::array Upload{std::byte{0x41}, std::byte{0x42}, std::byte{0xff}};
        const std::array Download{std::byte{0x51}, std::byte{0x52}};
        std::array<std::byte, Upload.size()> SeenUpload{};
        std::array<std::byte, Download.size()> SeenDownload{};

        co_await Net::async_write(State->FirstClient, Net::buffer(Upload), Net::use_awaitable);
        co_await Net::async_read(State->SecondClient, Net::buffer(SeenUpload), Net::use_awaitable);
        EXPECT_EQ(SeenUpload, Upload);

        co_await Net::async_write(State->SecondClient, Net::buffer(Download), Net::use_awaitable);
        co_await Net::async_read(State->FirstClient, Net::buffer(SeenDownload), Net::use_awaitable);
        EXPECT_EQ(SeenDownload, Download);

        boost::system::error_code Error;
        State->FirstClient.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        std::array<std::byte, 1> Probe{};
        Error.clear();
        co_await State->SecondClient.async_read_some(Net::buffer(Probe),
                                                     Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);

        Error.clear();
        State->SecondClient.shutdown(Tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        Error.clear();
        co_await State->FirstClient.async_read_some(Net::buffer(Probe),
                                                    Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_EQ(Error, Net::error::eof);
    }

    auto RunFastPath(const std::shared_ptr<FastPathScenario>& State)
        -> Net::awaitable<void>
    {
        co_await ConnectPair(State);
        auto FirstTransfer = std::make_shared<RecordingFirstTransfer>();
        auto Traffic = std::make_shared<RecordingTrafficSink>();
        using Net::experimental::awaitable_operators::operator&&;
        const auto Output = co_await (RunRelay(State, FirstTransfer, Traffic) && DriveClients(State));

        EXPECT_FALSE(Output.Failure.Failed());
        EXPECT_EQ(Output.Total[0], 3U);
        EXPECT_EQ(Output.Total[1], 2U);
        EXPECT_EQ(FirstTransfer->Calls(0), 1U);
        EXPECT_EQ(FirstTransfer->Calls(1), 1U);
        EXPECT_EQ(Traffic->Up(), 3U);
        EXPECT_EQ(Traffic->Down(), 2U);
        EXPECT_EQ(State->First->FastAttempts(), 1U);
        EXPECT_EQ(State->First->FastAcquired(), 1U);
        EXPECT_EQ(State->Second->FastAttempts(), 1U);
        EXPECT_EQ(State->Second->FastAcquired(), 1U);
        EXPECT_EQ(State->First->GenericReads(), 0U);
        EXPECT_EQ(State->First->GenericWrites(), 0U);
        EXPECT_EQ(State->Second->GenericReads(), 0U);
        EXPECT_EQ(State->Second->GenericWrites(), 0U);
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);

        boost::system::error_code Error;
        State->FirstClient.close(Error);
        Error.clear();
        State->SecondClient.close(Error);
    }

    auto RunFastPathCancellation(const std::shared_ptr<FastPathScenario>& State)
        -> Net::awaitable<void>
    {
        co_await ConnectPair(State);
        const auto Executor = co_await Net::this_coro::executor;
        Signal Done(Executor, 1);
        Net::cancellation_signal Cancellation;
        Prism::Network::Relay::Result Output;
        std::exception_ptr Failure;
        Net::co_spawn(
            Executor,
            Prism::Network::Relay::Run(Prism::Network::Relay::Request{.Inbound = State->First,
                                                                      .Outbound = State->Second,
                                                                      .BufferSize = 64U * 1024U,
                                                                      .Bytes = State->Bytes}),
            Net::bind_cancellation_slot(
                Cancellation.slot(),
                [&Done, &Output, &Failure](std::exception_ptr Error, Prism::Network::Relay::Result Result)
                {
                    Failure = std::move(Error);
                    Output = std::move(Result);
                    (void)Done.try_send(boost::system::error_code{});
                }));

        const std::array Payload{std::byte{0x61}, std::byte{0x62}, std::byte{0x63}};
        std::array<std::byte, Payload.size()> Received{};
        co_await Net::async_write(State->FirstClient, Net::buffer(Payload), Net::use_awaitable);
        co_await Net::async_read(State->SecondClient, Net::buffer(Received), Net::use_awaitable);
        EXPECT_EQ(Received, Payload);
        Cancellation.emit(Net::cancellation_type::all);
        co_await Done.async_receive(Net::use_awaitable);

        EXPECT_EQ(Failure, nullptr);
        EXPECT_EQ(Output.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(State->First->FastAttempts(), 1U);
        EXPECT_EQ(State->First->FastAcquired(), 1U);
        EXPECT_EQ(State->Second->FastAttempts(), 1U);
        EXPECT_EQ(State->Second->FastAcquired(), 1U);
        EXPECT_EQ(State->First->GenericReads(), 0U);
        EXPECT_EQ(State->First->GenericWrites(), 0U);
        EXPECT_EQ(State->Second->GenericReads(), 0U);
        EXPECT_EQ(State->Second->GenericWrites(), 0U);
        EXPECT_EQ(State->Bytes->UsedBytes(), 0U);

        boost::system::error_code Error;
        State->FirstClient.close(Error);
        Error.clear();
        State->SecondClient.close(Error);
    }
} // namespace

TEST(StreamRelayFastPump, UsesFastStreamsAndPreservesBidirectionalHalfClose)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<FastPathScenario>(Strand);
    std::exception_ptr Failure;
    Net::co_spawn(Strand, RunFastPath(State),
                  [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();
    if (Failure)
        std::rethrow_exception(Failure);
}

TEST(StreamRelayFastPump, CancellationRetiresFastPump)
{
    Net::io_context Io;
    auto Strand = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<FastPathScenario>(Strand);
    std::exception_ptr Failure;
    Net::co_spawn(Strand, RunFastPathCancellation(State),
                  [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();
    if (Failure)
        std::rethrow_exception(Failure);
}
