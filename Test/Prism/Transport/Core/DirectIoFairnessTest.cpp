/** @file DirectIoFairnessTest.cpp @brief 真实 TCP 直通泵的 MiB 级预算公平性。 */
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "ByteStreamSocketProbe.hpp"
namespace
{
    namespace Net = boost::asio;
    namespace TestSupport = Prism::Test::Transport;
    using Net::experimental::awaitable_operators::operator&&;
    class ScopedEnvironment final
    {
    public:
        ScopedEnvironment(std::string Name, const std::string& Value) : Name_(std::move(Name))
        {
            if (const auto* Previous = std::getenv(Name_.c_str()))
                Previous_ = Previous;
#ifdef _WIN32
            if (::_putenv_s(Name_.c_str(), Value.c_str()) != 0)
                throw std::runtime_error("failed to set test environment");
#else
            if (::setenv(Name_.c_str(), Value.c_str(), 1) != 0)
                throw std::runtime_error("failed to set test environment");
#endif
        }

        ~ScopedEnvironment() noexcept
        {
#ifdef _WIN32
            (void)::_putenv_s(Name_.c_str(), Previous_.has_value() ? Previous_->c_str() : "");
#else
            if (Previous_)
                (void)::setenv(Name_.c_str(), Previous_->c_str(), 1);
            else
                (void)::unsetenv(Name_.c_str());
#endif
        }

        ScopedEnvironment(const ScopedEnvironment&) = delete;
        auto operator=(const ScopedEnvironment&) -> ScopedEnvironment& = delete;
        ScopedEnvironment(ScopedEnvironment&&) = delete;
        auto operator=(ScopedEnvironment&&) -> ScopedEnvironment& = delete;

    private:
        std::string Name_;
        std::optional<std::string> Previous_;
    };
    class TemporaryFile final
    {
    public:
        explicit TemporaryFile(std::filesystem::path Path) : Path_(std::move(Path))
        {
        }

        ~TemporaryFile() noexcept
        {
            std::error_code Ignored;
            std::filesystem::remove(Path_, Ignored);
        }

        [[nodiscard]] auto Path() const noexcept -> const std::filesystem::path&
        {
            return Path_;
        }

    private:
        std::filesystem::path Path_;
    };
    [[nodiscard]] auto DiagnosticCounter(const std::string& Line, const std::string_view Key)
        -> std::optional<std::size_t>
    {
        const auto Start = Line.find(Key);
        if (Start == std::string::npos)
            return std::nullopt;
        const auto ValueStart = Start + Key.size();
        const auto ValueEnd = Line.find(' ', ValueStart);
        try
        {
            return static_cast<std::size_t>(std::stoull(Line.substr(ValueStart, ValueEnd - ValueStart)));
        }
        catch (const std::exception&)
        {
            return std::nullopt;
        }
    }
    [[nodiscard]] auto ConnectedPair(Net::any_io_executor Executor)
        -> Net::awaitable<std::array<Net::ip::tcp::socket, 2>>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        auto Server = co_await (Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable) &&
            Acceptor.async_accept(Net::use_awaitable));
        co_return std::array<Net::ip::tcp::socket, 2>{std::move(Client), std::move(Server)};
    }
    [[nodiscard]] auto MakeStream(Net::ip::tcp::socket Socket) -> std::unique_ptr<Prism::Transport::TcpStream>
    {
        return std::make_unique<Prism::Transport::TcpStream>(
            Prism::Transport::TcpStreamInput{.Socket = std::move(Socket)});
    }
    [[nodiscard]] auto MakePool(const std::size_t Blocks) -> Prism::Transport::BufferPool
    {
        return Prism::Transport::BufferPool(
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = Blocks}));
    }
    [[nodiscard]] auto ExchangeBulkAndReply(Net::ip::tcp::socket& Socket,
        const std::vector<std::byte>& Payload, const std::span<std::byte> Reply) -> Net::awaitable<void>
    {
        std::array<std::byte, 4> Received{};
        co_await (Net::async_write(Socket, Net::buffer(Payload), Net::use_awaitable) &&
            Net::async_read(Socket, Net::buffer(Received), Net::use_awaitable));
        boost::system::error_code Error;
        Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        EXPECT_TRUE(std::ranges::equal(Received, Reply));
    }
    [[nodiscard]] auto ReceiveBulkAndReply(Net::ip::tcp::socket& Socket, const std::size_t PayloadBytes,
        const std::span<const std::byte> Reply) -> Net::awaitable<void>
    {
        std::vector<std::byte> Received(PayloadBytes);
        co_await (Net::async_write(Socket, Net::buffer(Reply), Net::use_awaitable) &&
            Net::async_read(Socket, Net::buffer(Received), Net::use_awaitable));
        boost::system::error_code Error;
        Socket.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        EXPECT_FALSE(Error);
        EXPECT_EQ(Received.size(), PayloadBytes);
    }
    [[nodiscard]] auto FairnessScenario(Net::any_io_executor Executor,
        const std::filesystem::path& DiagnosticPath) -> Net::awaitable<void>
    {
        ScopedEnvironment Budget("PRISM_DIRECT_IO_BUDGET_BYTES", "1048576");
        ScopedEnvironment Diagnostics("PRISM_RELAY_DIAGNOSTICS", DiagnosticPath.string());
        ScopedEnvironment Timing("PRISM_RELAY_DIAGNOSTICS_TIMING", "1");
        auto First = co_await ConnectedPair(Executor);
        auto Second = co_await ConnectedPair(Executor);
        std::vector<std::byte> Payload(4U * 1024U * 1024U);
        std::array Reply{std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}};
        std::ranges::fill(Payload, std::byte{0x5a});
        auto Pool = MakePool(32);
        Prism::Transport::RelayLaneInput Input{.First = MakeStream(std::move(First[1])),
            .Second = MakeStream(std::move(Second[1])),
            .Buffers = &Pool,
            .Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(Executor),
            .BufferSize = Prism::Transport::RelayLaneInput::MaxBufferSize};
        const auto Result = co_await (ExchangeBulkAndReply(First[0], Payload, Reply) &&
            ReceiveBulkAndReply(Second[0], Payload.size(), Reply) &&
            TestSupport::RunLaneWithDirections(std::move(Input)));
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Total[0], Payload.size());
        EXPECT_EQ(Result.Total[1], Reply.size());
    }
    auto RunScenario(Net::io_context& Io, Net::awaitable<void> Scenario) -> void
    {
        Net::cancellation_signal Cancellation;
        Net::steady_timer Deadline(Io);
        std::exception_ptr Error;
        bool TimedOut = false;
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&Cancellation, &TimedOut](const boost::system::error_code& Value)
            {
                if (Value)
                    return;
                TimedOut = true;
                Cancellation.emit(Net::cancellation_type::all);
            });
        Net::co_spawn(Io, std::move(Scenario),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [&Deadline, &Error](std::exception_ptr Value)
                {
                    Error = std::move(Value);
                    (void)Deadline.cancel();
                }));
        Io.run();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Error);
    }
    TEST(DirectIoFairness, MiBScaleBudgetAllowsReverseCompletion)
    {
        const TemporaryFile Diagnostics(std::filesystem::temp_directory_path() /
            ("Prism-DirectIoFairness-" +
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".txt"));
        Net::io_context Io;
        RunScenario(Io, FairnessScenario(Io.get_executor(), Diagnostics.Path()));

        std::ifstream File(Diagnostics.Path());
        ASSERT_TRUE(File);
        const std::string Contents{std::istreambuf_iterator<char>(File), std::istreambuf_iterator<char>()};
        const auto Direction0 = Contents.find("direction=0 readCalls=");
        ASSERT_NE(Direction0, std::string::npos);
        const auto LineEnd = Contents.find('\n', Direction0);
        const auto Line = Contents.substr(Direction0, LineEnd - Direction0);
        const auto AsyncReads = DiagnosticCounter(Line, "asyncReads=");
        ASSERT_TRUE(AsyncReads.has_value());
        EXPECT_GT(*AsyncReads, 0U) << Contents;
    }
} // namespace
