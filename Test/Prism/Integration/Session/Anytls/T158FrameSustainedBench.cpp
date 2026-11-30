/**
 * @file T158FrameSustainedBench.cpp
 * @brief AnyTLS 真实 TCP frame 读路径持续负载基准入口。
 */
#include <Prism/Lifecycle/Task/Registry.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/Writer.hpp>
#include <Prism/Protocols/Anytls/Frame.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <exception>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    constexpr std::size_t Connections = 2U;
    constexpr std::size_t FramesPerConnection = 16'384U;
    constexpr std::size_t PayloadBytes = 16'384U;
    constexpr std::size_t TransferBytes = Connections * FramesPerConnection * PayloadBytes;

    struct ServerState final
    {
        explicit ServerState(Net::any_io_executor Executor) : Done(std::move(Executor), 1U)
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::exception_ptr Failure;
        std::size_t PayloadBytes{0};
    };

    [[nodiscard]] auto MakePayload() -> std::vector<std::byte>
    {
        std::vector<std::byte> Payload(PayloadBytes);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Index * 31U + 7U) & 0xFFU);
        }
        return Payload;
    }

    [[nodiscard]] auto CloseAndDrain(const Prism::SharedTransmission& Transport) -> Net::awaitable<void>
    {
        if (!Transport)
        {
            co_return;
        }
        (void)Transport->Close();
        const auto Activity = Transport->Activity();
        if (Activity)
        {
            (void)co_await Activity->Drain();
        }
    }

    auto RunServer(Tcp::acceptor& Acceptor, std::shared_ptr<ServerState> State) -> Net::awaitable<void>
    {
        Prism::SharedTransmission Server;
        std::exception_ptr Failure;
        try
        {
            auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
            Server = Prism::Transport::MakeReliable(std::move(Socket));
            Prism::Anytls::FrameReader Reader(Server);
            const auto ExpectedPayload = MakePayload();
            for (std::size_t Index = 0; Index < FramesPerConnection; ++Index)
            {
                const auto Frame = co_await Reader.Read();
                if (!Frame)
                {
                    throw std::system_error(
                        Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::BadMessage}));
                }
                if (Frame->Kind != Prism::Anytls::Command::Push || Frame->StreamId != 1U ||
                    Frame->Payload != ExpectedPayload)
                {
                    throw std::runtime_error("AnyTLS benchmark frame validation failed");
                }
                State->PayloadBytes += Frame->Payload.size();
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        co_await CloseAndDrain(Server);
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    auto RunConnection(Tcp::acceptor& Acceptor, const Tcp::endpoint& Endpoint) -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto State = std::make_shared<ServerState>(Executor);
        Net::co_spawn(Executor, RunServer(Acceptor, State),
            [State](std::exception_ptr Failure)
            {
                State->Failure = std::move(Failure);
                (void)State->Done.try_send(boost::system::error_code{});
            });

        Tcp::socket Client(Executor);
        const auto Payload = MakePayload();
        const auto Wire =
            Prism::Anytls::Encode(Prism::Anytls::Frame{Prism::Anytls::Command::Push, 1U, Payload});
        std::exception_ptr Failure;
        bool ServerDoneReceived = false;
        try
        {
            co_await Client.async_connect(Endpoint, Net::use_awaitable);
            for (std::size_t Index = 0; Index < FramesPerConnection; ++Index)
            {
                const auto Written = co_await Net::async_write(Client, Net::buffer(Wire), Net::use_awaitable);
                if (Written != Wire.size())
                {
                    throw std::runtime_error("AnyTLS benchmark short write");
                }
            }
            boost::system::error_code ShutdownError;
            Client.shutdown(Tcp::socket::shutdown_send, ShutdownError);
            if (ShutdownError)
            {
                throw boost::system::system_error(ShutdownError);
            }

            boost::system::error_code DoneError;
            (void)co_await State->Done.async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
            ServerDoneReceived = true;
            if (DoneError)
            {
                throw boost::system::system_error(DoneError);
            }
            if (State->Failure)
            {
                std::rethrow_exception(State->Failure);
            }
            if (State->PayloadBytes != FramesPerConnection * PayloadBytes)
            {
                throw std::runtime_error("AnyTLS benchmark payload count mismatch");
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        if (Failure && !ServerDoneReceived)
        {
            Acceptor.cancel();
        }
        boost::system::error_code CloseError;
        Client.cancel(CloseError);
        Client.close(CloseError);
        if (Failure && !ServerDoneReceived)
        {
            boost::system::error_code DoneError;
            (void)co_await State->Done.async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
            if (DoneError)
            {
                throw boost::system::system_error(DoneError);
            }
        }
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    constexpr std::size_t WriterConnections = 2U;
    constexpr std::size_t WriterFramesPerConnection = 16'384U;
    constexpr std::size_t WriterPayloadBytes = 16'384U;
    constexpr std::size_t WriterTransferBytes =
        WriterConnections * WriterFramesPerConnection * WriterPayloadBytes;

    struct WriterServerState final
    {
        explicit WriterServerState(Net::any_io_executor Executor) : Done(std::move(Executor), 1U)
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::exception_ptr Failure;
        std::size_t PayloadBytes{0};
    };

    auto RunWriterServer(Tcp::acceptor& Acceptor, std::shared_ptr<WriterServerState> State)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        Tcp::socket Socket(co_await Net::this_coro::executor);
        try
        {
            Socket = co_await Acceptor.async_accept(Net::use_awaitable);
            std::array<std::byte, 7> Header{};
            std::vector<std::byte> Payload(WriterPayloadBytes);
            for (std::size_t Index = 0; Index < WriterFramesPerConnection; ++Index)
            {
                (void)co_await Net::async_read(Socket, Net::buffer(Header), Net::use_awaitable);
                const auto Size =
                    (std::to_integer<std::size_t>(Header[5]) << 8U) | std::to_integer<std::size_t>(Header[6]);
                if (Header[0] != std::byte{static_cast<std::uint8_t>(Prism::Anytls::Command::Push)} ||
                    Header[1] != std::byte{0} || Header[2] != std::byte{0} || Header[3] != std::byte{0} ||
                    Header[4] != std::byte{1} || Size != WriterPayloadBytes)
                {
                    throw std::runtime_error("AnyTLS writer benchmark frame header mismatch");
                }
                (void)co_await Net::async_read(Socket, Net::buffer(Payload), Net::use_awaitable);
                if (Payload.front() != static_cast<std::byte>(Index) ||
                    Payload.back() != static_cast<std::byte>(Index))
                {
                    throw std::runtime_error("AnyTLS writer benchmark payload mismatch");
                }
                State->PayloadBytes += Payload.size();
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        boost::system::error_code Error;
        Socket.close(Error);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto RunWriterConnection(Tcp::acceptor& Acceptor, const Tcp::endpoint& Endpoint) -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto State = std::make_shared<WriterServerState>(Executor);
        Net::co_spawn(Executor, RunWriterServer(Acceptor, State),
            [State](std::exception_ptr Failure)
            {
                State->Failure = std::move(Failure);
                (void)State->Done.try_send(boost::system::error_code{});
            });

        Tcp::socket Socket(Executor);
        Prism::SharedTransmission Client;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        std::shared_ptr<Prism::Anytls::Detail::FrameWriter> Writer;
        std::vector<std::byte> Payload(WriterPayloadBytes);
        std::exception_ptr Failure;
        bool ServerDoneReceived = false;
        try
        {
            boost::system::error_code ConnectError;
            (void)co_await Socket.async_connect(Endpoint,
                Net::redirect_error(Net::use_awaitable, ConnectError));
            if (ConnectError)
                throw boost::system::system_error(ConnectError);
            Client = Prism::Transport::MakeReliable(std::move(Socket));
            Tasks = std::make_shared<Prism::Lifecycle::TaskRegistry>(Executor);
            Writer = std::make_shared<Prism::Anytls::Detail::FrameWriter>(Client, Tasks);

            for (std::size_t Index = 0; Index < WriterFramesPerConnection; ++Index)
            {
                std::fill(Payload.begin(), Payload.end(), static_cast<std::byte>(Index));
                const auto Sent = co_await Writer->QueueView(
                    Prism::Anytls::FrameView{Prism::Anytls::Command::Push, 1U, Payload});
                if (Sent.Failure.Failed() || Sent.PayloadBytes != Payload.size())
                {
                    throw std::runtime_error("AnyTLS writer benchmark queue failed");
                }
            }
            const auto Flushed = co_await Writer->Flush();
            if (!Flushed)
                throw std::system_error(Prism::Fault::ToNative(Flushed.error()));

            boost::system::error_code DoneError;
            (void)co_await State->Done.async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
            ServerDoneReceived = true;
            if (DoneError)
                throw boost::system::system_error(DoneError);
            if (State->Failure)
                std::rethrow_exception(State->Failure);
            if (State->PayloadBytes != WriterFramesPerConnection * WriterPayloadBytes)
                throw std::runtime_error("AnyTLS writer benchmark payload count mismatch");
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        if (Failure && !ServerDoneReceived)
            Acceptor.cancel();
        if (Writer)
            (void)Writer->Close();
        if (Tasks)
            (void)co_await Tasks->Drain();
        if (Client)
        {
            (void)Client->Close();
            if (const auto Activity = Client->Activity())
                (void)co_await Activity->Drain();
        }
        if (Failure && !ServerDoneReceived)
        {
            boost::system::error_code DoneError;
            (void)co_await State->Done.async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
            if (DoneError)
                throw boost::system::system_error(DoneError);
        }
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto RunWriterSustainedBenchmark() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Tcp::v4(), 0));
        Acceptor.listen();
        const auto Endpoint =
            Tcp::endpoint(Net::ip::address_v4::loopback(), Acceptor.local_endpoint().port());
        const auto Start = std::chrono::steady_clock::now();
        const auto CpuStart = std::clock();
        for (std::size_t Connection = 0; Connection < WriterConnections; ++Connection)
            co_await RunWriterConnection(Acceptor, Endpoint);
        const auto Wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count();
        const auto MiBPerSecond = (static_cast<double>(WriterTransferBytes) / (1024.0 * 1024.0)) / Wall;
        const auto CpuSeconds =
            static_cast<double>(std::clock() - CpuStart) / static_cast<double>(CLOCKS_PER_SEC);
        const auto Gib = static_cast<double>(WriterTransferBytes) / (1024.0 * 1024.0 * 1024.0);
        std::printf("T167_ANYTLS_WRITER_SUSTAINED connections=%zu frames=%zu payload_bytes=%zu "
                    "transfer_bytes=%zu wall_s=%.6f mib_s=%.3f cpu_s=%.6f cpu_per_gib=%.6f "
                    "completed=%zu\n",
            WriterConnections, WriterConnections * WriterFramesPerConnection, WriterPayloadBytes,
            WriterTransferBytes, Wall, MiBPerSecond, CpuSeconds, CpuSeconds / Gib,
            WriterConnections * WriterFramesPerConnection);
        Acceptor.close();
    }

    auto RunSustainedBenchmark() -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Tcp::v4(), 0));
        Acceptor.listen();
        const auto Endpoint =
            Tcp::endpoint(Net::ip::address_v4::loopback(), Acceptor.local_endpoint().port());
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Connection = 0; Connection < Connections; ++Connection)
        {
            co_await RunConnection(Acceptor, Endpoint);
        }
        const auto Wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count();
        const auto MiBPerSecond = (static_cast<double>(TransferBytes) / (1024.0 * 1024.0)) / Wall;
        std::printf("T158_ANYTLS_SUSTAINED connections=%zu frames=%zu payload_bytes=%zu "
                    "transfer_bytes=%zu wall_s=%.6f mib_s=%.3f completed=%zu\n",
            Connections, Connections * FramesPerConnection, PayloadBytes, TransferBytes, Wall, MiBPerSecond,
            Connections * FramesPerConnection);
        Acceptor.close();
        co_return;
    }

    auto RunCoroutine(Net::awaitable<void> Operation) -> void
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure)
        {
            try
            {
                std::rethrow_exception(Failure);
            }
            catch (const std::system_error& Error)
            {
                std::fprintf(stderr, "T158_SYSTEM_ERROR value=%d message=%s\n", Error.code().value(),
                    Error.what());
                (void)std::fflush(stderr);
                throw;
            }
        }
    }

    TEST(TcpListener, DISABLED_AnyTlsFrameSustainedBench)
    {
        RunCoroutine(RunSustainedBenchmark());
    }

    TEST(TcpListener, DISABLED_AnyTlsWriterSustainedBench)
    {
        RunCoroutine(RunWriterSustainedBenchmark());
    }
} // namespace
