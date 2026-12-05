/**
 * @file QuicRec.cpp
 * @brief QUIC 连接级协议绑定与 packet factory RED 测试
 */

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <boost/asio/io_context.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>

#include <exception>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Tuic/Tuic.hpp>

namespace
{
    namespace Net = boost::asio;

    template <typename Datagram>
    auto CloseAndDrainDatagram(Datagram DatagramValue)
        -> Net::awaitable<void>
    {
        const auto Underlying = DatagramValue->Stream();
        EXPECT_TRUE(DatagramValue->Close());
        const auto Activity = DatagramValue->Activity();
        if (!Activity)
        {
            ADD_FAILURE() << "datagram has no activity owner";
            co_return;
        }
        EXPECT_TRUE(co_await DatagramValue->AwaitCloseDispatch());
        EXPECT_TRUE(co_await Activity->Drain());
        if (!Underlying)
        {
            ADD_FAILURE() << "datagram has no underlying transport";
            co_return;
        }
        EXPECT_TRUE(co_await Underlying->AwaitCloseDispatch());
        EXPECT_TRUE(co_await Underlying->Activity()->Drain());
    }

    template <typename Datagram>
    auto CloseAndDrainDatagrams(
        std::shared_ptr<Datagram> ClientValue,
        std::shared_ptr<Datagram> ServerValue)
        -> Net::awaitable<void>
    {
        if (ClientValue)
        {
            co_await CloseAndDrainDatagram(std::move(ClientValue));
        }
        if (ServerValue)
        {
            co_await CloseAndDrainDatagram(std::move(ServerValue));
        }
    }

    auto RunCoro(Net::io_context &Io, Net::awaitable<void> Operation)
        -> std::exception_ptr
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation), [&](std::exception_ptr Error)
                      { Failure = std::move(Error); });
        Io.run();
        return Failure;
    }

    /** @brief 记录数据报适配器的写入、错误和关闭排空结果。 */
    struct DatagramAdapterOutcome final
    {
        std::size_t Written{0};
        std::error_code Error{};
        bool CancelAccepted{false};
        bool CloseAccepted{false};
        bool ActivityDrained{false};
    };

    auto RunDatagramAdapterScenario(
        const std::shared_ptr<Prism::Quic::DgramLink> &Adapter,
        const std::span<const std::byte> Data)
        -> Net::awaitable<DatagramAdapterOutcome>
    {
        DatagramAdapterOutcome Outcome;
        const auto Write = co_await Adapter->WriteSome(Data);
        Outcome.Error = Prism::Fault::ToNative(Write.Failure);
        Outcome.Written = Write.Bytes;
        Outcome.CancelAccepted = static_cast<bool>(Adapter->Cancel());
        Outcome.CloseAccepted = static_cast<bool>(Adapter->Close());
        Outcome.ActivityDrained = static_cast<bool>(
            co_await Adapter->Activity()->Drain());
        co_return Outcome;
    }

    /** @brief 模拟可配置收发长度的数据报提供者及其关闭状态。 */
    class FakeDatagramProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        explicit FakeDatagramProvider(boost::asio::any_io_executor Executor) : Executor_(std::move(Executor)) {}

        [[nodiscard]] auto Executor() const
            -> boost::asio::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code &Error)
            -> boost::asio::awaitable<std::size_t> override
        {
            Error.clear();
            if (Closed_)
            {
                co_return 0;
            }
            const auto Count = (std::min)(Buffer.size(), ReceiveBytes_);
            co_return Count;
        }

        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code &Error)
            -> boost::asio::awaitable<std::size_t> override
        {
            Error = SendError_;
            co_return (std::min)(Buffer.size(), SendBytes_);
        }

        void Close() override
        {
            Closed_ = true;
        }

        void Cancel() override
        {
            Cancelled_ = true;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        std::size_t ReceiveBytes_{0};
        std::size_t SendBytes_{0};
        std::error_code SendError_{};
        bool Cancelled_{false};

    private:
        boost::asio::any_io_executor Executor_;
        bool Closed_{false};
    };

    TEST(RecognitionQuicCarrier, Hysteria2DatagramRetiresQuicProviders)
    {
        Net::io_context Io;
        auto ClientProvider = std::make_shared<FakeDatagramProvider>(Io.get_executor());
        auto ServerProvider = std::make_shared<FakeDatagramProvider>(Io.get_executor());
        auto Client = std::make_shared<Prism::Hysteria2::Dgram<>>(
            std::make_shared<Prism::Quic::DgramLink>(ClientProvider));
        auto Server = std::make_shared<Prism::Hysteria2::Dgram<>>(
            std::make_shared<Prism::Quic::DgramLink>(ServerProvider));
        EXPECT_THROW((std::make_shared<Prism::Quic::DgramLink>(
            Prism::Quic::SharedDatagramProvider{})), std::invalid_argument);
        EXPECT_FALSE(RunCoro(Io, CloseAndDrainDatagrams(Client, Server)));
        EXPECT_TRUE(ClientProvider->IsClosed());
        EXPECT_TRUE(ServerProvider->IsClosed());
    }

    TEST(RecognitionQuicCarrier, TuicPacketFactoryRequiresQuicProvider)
    {
        Net::io_context Io;
        auto ClientProvider = std::make_shared<FakeDatagramProvider>(Io.get_executor());
        auto ServerProvider = std::make_shared<FakeDatagramProvider>(Io.get_executor());
        auto Client = Prism::Tuic::MakeDgram(ClientProvider);
        auto Server = Prism::Tuic::MakeDgram(ServerProvider);
        ASSERT_TRUE(Client);
        ASSERT_TRUE(Server);

        const auto Invalid = Prism::Tuic::MakeDgram({});
        ASSERT_FALSE(Invalid);
        EXPECT_EQ(Invalid.error().Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_FALSE(RunCoro(Io, CloseAndDrainDatagrams(*Client, *Server)));
        EXPECT_TRUE(ClientProvider->IsClosed());
        EXPECT_TRUE(ServerProvider->IsClosed());
    }

    TEST(RecognitionQuicCarrier, DatagramAdapterRejectsShortWriteAndPropagatesLifecycle)
    {
        boost::asio::io_context Io;
        auto Provider = std::make_shared<FakeDatagramProvider>(Io.get_executor());
        Provider->SendBytes_ = 2;
        auto Adapter = std::make_shared<Prism::Quic::DgramLink>(Provider);
        std::array<std::byte, 5> Data{};
        DatagramAdapterOutcome Outcome;
        const auto Failure = RunCoro(Io, [&]() -> Net::awaitable<void>
        {
            Outcome = co_await RunDatagramAdapterScenario(Adapter, Data);
        }());

        ASSERT_FALSE(Failure);
        EXPECT_EQ(Outcome.Written, 2U);
        EXPECT_EQ(Outcome.Error, Prism::make_error_code(Prism::Error::IoError));
        EXPECT_TRUE(Outcome.CancelAccepted);
        EXPECT_TRUE(Provider->Cancelled_);
        EXPECT_TRUE(Outcome.CloseAccepted);
        EXPECT_TRUE(Outcome.ActivityDrained);
        EXPECT_TRUE(Provider->IsClosed());
        EXPECT_FALSE(Adapter->IsOpen());
    }

} // namespace
