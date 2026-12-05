/**
 * @file DgramAlloc.cpp
 * @brief TUIC connection-level UDP receive allocation discriminator.
 */

#include <Prism/Protocols/Tuic/Tuic.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <TestSupport/Benchmark/Bench.hpp>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/PerfAlloc.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Prism = ::Prism;
    namespace Tuic = Prism::Tuic;

    using Address = Tuic::Address;
    using ClientConfig = Tuic::ClientConfig;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code, bool)>;
    using Error = Prism::Error;
    using ExecutorType = Net::any_io_executor;
    using MemStream = Prism::MemStream;
    using ServerConfig = Tuic::ServerConfig;

    constexpr std::size_t PacketCount{128U};
    constexpr std::size_t PayloadBytes{1024U};

    /** @brief 保存异步基准任务的完成信号与异常。 */
    struct TaskResult final
    {
        explicit TaskResult(ExecutorType Executor) : Done(std::move(Executor), 1U)
        {
        }

        CompletionChannel Done;
        std::exception_ptr Exception;
    };

    using SharedTask = std::shared_ptr<TaskResult>;

    [[nodiscard]] auto MakePayload()
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(PayloadBytes);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::uint8_t>(0x5AU ^ (Index * 37U));
        }
        return Payload;
    }

    [[nodiscard]] auto MakeUuid()
        -> std::array<std::uint8_t, 16>
    {
        std::array<std::uint8_t, 16> Uuid{};
        Uuid.fill(0x55U);
        return Uuid;
    }

    [[nodiscard]] auto TestExporter(std::span<std::uint8_t> Output, std::span<const std::uint8_t> Label,
                                    const std::string_view Context)
        -> bool
    {
        std::uint8_t State = 0x5AU;
        for (const auto Byte : Label)
        {
            State = static_cast<std::uint8_t>((State * 33U) ^ Byte);
        }
        for (const auto Character : Context)
        {
            State = static_cast<std::uint8_t>((State * 33U) ^ static_cast<std::uint8_t>(Character));
        }
        for (std::size_t Index = 0; Index < Output.size(); ++Index)
        {
            State = static_cast<std::uint8_t>(State * 33U + static_cast<std::uint8_t>(Index));
            Output[Index] = State;
        }
        return true;
    }

    [[nodiscard]] auto MakeDestination()
        -> Address
    {
        Address Destination{};
        Destination.Type = Tuic::AddressType::Ipv4;
        Destination.Host = "93.184.216.34";
        Destination.Port = 443U;
        return Destination;
    }

    [[nodiscard]] auto MakeClientConfig(std::shared_ptr<MemStream> AuthStream)
        -> ClientConfig
    {
        ClientConfig Config{};
        Config.uuid = MakeUuid();
        Config.password = "pw";
        Config.AuthStream = std::move(AuthStream);
        Config.Exporter = TestExporter;
        return Config;
    }

    [[nodiscard]] auto MakeServerConfig(std::shared_ptr<MemStream> AuthStream)
        -> ServerConfig
    {
        ServerConfig Config{};
        Config.uuid = MakeUuid();
        Config.password = "pw";
        Config.AuthStream = std::move(AuthStream);
        Config.Exporter = TestExporter;
        return Config;
    }

    [[nodiscard]] auto SpawnTask(ExecutorType Executor, Net::awaitable<void> Coroutine)
        -> SharedTask
    {
        const auto Task = std::make_shared<TaskResult>(std::move(Executor));
        Net::co_spawn(Task->Done.get_executor(), std::move(Coroutine),
                      [Task](std::exception_ptr Exception)
                      {
                          Task->Exception = std::move(Exception);
                          (void)Task->Done.try_send(boost::system::error_code{}, Task->Exception == nullptr);
                      });
        return Task;
    }

    [[nodiscard]] auto WaitTask(const SharedTask& Task)
        -> Net::awaitable<bool>
    {
        boost::system::error_code ErrorCode;
        const auto Completed =
            co_await Task->Done.async_receive(Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            co_return false;
        }
        if (Task->Exception)
        {
            std::rethrow_exception(Task->Exception);
        }
        co_return Completed;
    }

    auto CloseStreams(const std::shared_ptr<MemStream>& Stream,
                      const std::shared_ptr<MemStream>& AuthStream)
        -> void
    {
        if (Stream)
        {
            (void)Stream->Close();
        }
        if (AuthStream)
        {
            (void)AuthStream->Close();
        }
    }

    auto RunServer(std::shared_ptr<MemStream> Stream, std::shared_ptr<MemStream> AuthStream,
                   const std::shared_ptr<const std::vector<std::uint8_t>> Expected)
        -> Net::awaitable<void>
    {
        auto [ErrorValue, Request, Connection] =
            co_await Tuic::Accept(std::move(Stream), MakeServerConfig(std::move(AuthStream)));
        if (ErrorValue != Error::None || !Connection)
        {
            throw std::runtime_error("TUIC allocation probe server handshake failed");
        }
        EXPECT_EQ(Request.dst.Port, 443U);

        for (std::size_t Index = 0; Index < PacketCount; ++Index)
        {
            Tuic::ReceivedDatagram Packet;
            const auto ReceiveError = co_await Connection->AsyncReceiveDatagram(Packet);
            EXPECT_EQ(ReceiveError, Error::None);
            EXPECT_EQ(Packet.AssocId, 0U);
            EXPECT_TRUE(
                std::equal(Packet.Payload.begin(), Packet.Payload.end(), Expected->begin(), Expected->end()));
            if (ReceiveError != Error::None || Packet.Payload.size() != Expected->size() ||
                !std::equal(Packet.Payload.begin(), Packet.Payload.end(), Expected->begin(), Expected->end()))
            {
                throw std::runtime_error("TUIC allocation probe server payload mismatch");
            }

            std::vector<std::uint8_t> Response(Expected->rbegin(), Expected->rend());
            Tuic::DatagramSendRequest Reply{Packet.AssocId, std::move(Packet.Target), std::move(Response)};
            const auto SendError = co_await Connection->AsyncSendDatagram(std::move(Reply));
            if (SendError != Error::None)
            {
                throw std::runtime_error("TUIC allocation probe server send failed");
            }
        }
        (void)Connection->Close();
    }

    auto RunScenario()
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(Executor);
        auto [ClientAuth, ServerAuth] = Prism::MakeMemoryPair(Executor);
        const auto Client = std::make_shared<MemStream>(std::move(ClientStream));
        const auto Server = std::make_shared<MemStream>(std::move(ServerStream));
        const auto ClientAuthStream = std::make_shared<MemStream>(std::move(ClientAuth));
        const auto ServerAuthStream = std::make_shared<MemStream>(std::move(ServerAuth));
        auto Expected = std::make_shared<const std::vector<std::uint8_t>>(MakePayload());

        const auto ServerTask = SpawnTask(Executor, RunServer(Server, ServerAuthStream, Expected));
        auto [HandshakeError, Connection] =
            co_await Tuic::Connect(Client, MakeClientConfig(ClientAuthStream), MakeDestination());
        EXPECT_EQ(HandshakeError, Error::None);
        EXPECT_NE(Connection, nullptr);
        if (HandshakeError != Error::None || !Connection)
        {
            CloseStreams(Server, ServerAuthStream);
            CloseStreams(Client, ClientAuthStream);
            (void)co_await WaitTask(ServerTask);
            co_return;
        }

        PrismMuxPerfAllocation::Scope AllocationScope;
        for (std::size_t Index = 0; Index < PacketCount; ++Index)
        {
            Tuic::DatagramSendRequest Request{0U, MakeDestination(), *Expected};
            const auto SendError = co_await Connection->AsyncSendDatagram(std::move(Request));
            EXPECT_EQ(SendError, Error::None);

            Tuic::ReceivedDatagram Response;
            const auto ReceiveError = co_await Connection->AsyncReceiveDatagram(Response);
            EXPECT_EQ(ReceiveError, Error::None);
            EXPECT_EQ(Response.AssocId, 0U);
            EXPECT_TRUE(std::equal(Response.Payload.begin(), Response.Payload.end(), Expected->rbegin(),
                                   Expected->rend()));
            if (SendError != Error::None || ReceiveError != Error::None ||
                Response.Payload.size() != Expected->size() ||
                !std::equal(Response.Payload.begin(), Response.Payload.end(), Expected->rbegin(),
                            Expected->rend()))
            {
                throw std::runtime_error("TUIC allocation probe client exchange failed");
            }
        }

        PrismMuxPerfAllocation::Active.store(false, std::memory_order_release);
        const auto OrdinaryCalls = PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed);
        const auto OrdinaryBytes = PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed);
        std::printf("TUIC_DATAGRAM_ALLOC packets=%zu payload_bytes=%zu "
                    "ordinary_calls=%zu ordinary_bytes=%zu\n",
                    PacketCount, PayloadBytes, OrdinaryCalls, OrdinaryBytes);
        EXPECT_GT(OrdinaryCalls, 0U);
        EXPECT_GT(OrdinaryBytes, 0U);

        (void)Connection->Close();
        EXPECT_TRUE(co_await WaitTask(ServerTask));
    }

    TEST(TuicDatagramAllocationProbe, ReceiveAfterHandshake)
    {
        Net::io_context IoContext;
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, RunScenario(),
                      [&Exception, &IoContext](std::exception_ptr Failure)
                      {
                          Exception = std::move(Failure);
                          IoContext.stop();
                      });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

} // namespace
