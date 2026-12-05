/** @file LifeTest.cpp @brief 数据报操作在首次调度前保活 provider。 */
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
#include <span>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Quic = Prism::Quic;

    /** @brief 指定本次保活测试使用的数据报操作。 */
    enum class OperationKind
    {
        /** @brief 验证接收操作。 */
        Receive,
        /** @brief 验证发送操作。 */
        Send,
    };

    struct DatagramOperationInput final
    {
        std::span<std::byte> Buffer;
        std::error_code& Error;
    };

    [[nodiscard]] auto StartDatagramOperation(const OperationKind Kind,
                                              const std::shared_ptr<Quic::Detail::NativeDatagram>& Provider,
                                              DatagramOperationInput Input)
        -> Net::awaitable<std::size_t>
    {
        if (Kind == OperationKind::Receive)
        {
            return Provider->Receive(Input.Buffer, Input.Error);
        }
        return Provider->Send(Input.Buffer, Input.Error);
    }

    /**
     * @brief 验证待调度操作在外部引用释放后仍持有提供者。
     * @param Kind 选择接收或发送操作。
     */
    auto VerifyProviderRetainedBeforeScheduling(const OperationKind Kind)
        -> void
    {
        Net::io_context Io;
        auto State = std::make_shared<Quic::Detail::DatagramState>(
            Io.get_executor(), Io.get_executor(),
            Quic::Detail::DgramInbox::Limits{.MaxDatagrams = 2U, .MaxBytes = 8U});
        auto Provider = std::make_shared<Quic::Detail::NativeDatagram>(
            std::weak_ptr<Quic::Detail::NativeConn>{}, State, Io.get_executor());
        const std::weak_ptr<Quic::Detail::NativeDatagram> WeakProvider = Provider;
        std::array<std::byte, 1> Buffer{};
        std::error_code Error;
        auto Pending = StartDatagramOperation(Kind, Provider, DatagramOperationInput{Buffer, Error});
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
