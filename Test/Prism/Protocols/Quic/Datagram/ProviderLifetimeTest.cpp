/** @file ProviderLifetimeTest.cpp @brief 数据报操作在首次调度前保活 provider。 */
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Quic = Prism::Quic;

    enum class OperationKind
    {
        Receive,
        Send,
    };

    auto VerifyProviderRetainedBeforeScheduling(const OperationKind Kind) -> void
    {
        Net::io_context Io;
        auto State = std::make_shared<Quic::Detail::DatagramState>(
            Io.get_executor(), Io.get_executor(),
            Quic::Detail::DatagramInbox::Limits{.MaxDatagrams = 2U, .MaxBytes = 8U});
        auto Provider = std::make_shared<Quic::Detail::NativeDatagram>(
            std::weak_ptr<Quic::Detail::NativeConnection>{}, State, Io.get_executor());
        const std::weak_ptr<Quic::Detail::NativeDatagram> WeakProvider = Provider;
        std::array<std::byte, 1> Buffer{};
        std::error_code Error;
        auto Pending =
            Kind == OperationKind::Receive ? Provider->Receive(Buffer, Error) : Provider->Send(Buffer, Error);
        Provider.reset();
        ASSERT_FALSE(WeakProvider.expired());

        std::optional<std::size_t> Bytes;
        std::exception_ptr Exception;
        Net::co_spawn(Io, std::move(Pending),
            [&](std::exception_ptr Failure, const std::size_t Count)
            {
                Exception = std::move(Failure);
                Bytes = Count;
            });
        Io.run();
        EXPECT_FALSE(Exception);
        ASSERT_TRUE(Bytes.has_value());
        EXPECT_EQ(*Bytes, 0U);
        EXPECT_EQ(Error, static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe)));
        EXPECT_TRUE(WeakProvider.expired());
    }

    TEST(NativeDatagramLifetime, ReceiveRetainsProviderBeforeScheduling)
    {
        VerifyProviderRetainedBeforeScheduling(OperationKind::Receive);
    }

    TEST(NativeDatagramLifetime, SendRetainsProviderBeforeScheduling)
    {
        VerifyProviderRetainedBeforeScheduling(OperationKind::Send);
    }
} // namespace
