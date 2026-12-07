/** @file RootDrain.cpp @brief 验证 provider 根传输的真实排空。 */
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/SessionResult.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <memory>
#include <optional>
#include <utility>

namespace Prism::Testing
{
    namespace Net = boost::asio;

    /** @brief 协调根载体排空事件、释放信号和结果。 */
    struct RootTransportDrainGate final
    {
        explicit RootTransportDrainGate(Net::any_io_executor Executor)
            : Events(Executor, 2U), Release(std::move(Executor), 1U)
        {
        }

        Net::experimental::channel<void(boost::system::error_code, int)> Events;
        Net::experimental::channel<void(boost::system::error_code)> Release;
        bool Retired{false};
        std::optional<Prism::Protocols::Detail::ProviderSessionDrainResult> Result;
        std::exception_ptr Exception;
    };

    /** @brief 通过测试同步门控制根载体的排空完成。 */
    class RootTransportDrainActivity final : public Prism::Contract::TransportAction
    {
    public:
        explicit RootTransportDrainActivity(std::shared_ptr<RootTransportDrainGate> Gate)
            : Gate_(std::move(Gate))
        {
        }

        auto Seal() noexcept
            -> void override
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Gate_->Events.get_executor();
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Gate_->Retired;
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            (void)Gate_->Events.try_send(boost::system::error_code{}, 1);
            const auto [Error] = co_await Gate_->Release.async_receive(Net::as_tuple(Net::use_awaitable));
            if (Error)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            Gate_->Retired = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        std::shared_ptr<RootTransportDrainGate> Gate_;
    };

    /** @brief 提供使用受控活动回执的根载体。 */
    class RootTransportDrainCarrier final : public Prism::IoTransport
    {
    public:
        explicit RootTransportDrainCarrier(std::shared_ptr<RootTransportDrainGate> Gate)
            : Prism::IoTransport(Gate->Events.get_executor()),
              Activity_(std::make_shared<RootTransportDrainActivity>(std::move(Gate)))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Activity_->Executor();
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0U, {Prism::Fault::Code::Eof}});
        }

        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0U, {Prism::Fault::Code::Eof}});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        std::shared_ptr<RootTransportDrainActivity> Activity_;
        bool Closed_{false};
    };

    /** @brief 为根载体排空测试暴露根 owner 的访问入口。 */
    class RootTransportDrainAccess : public Prism::Protocols::ProviderRoot
    {
    public:
        using ProviderRoot::RootOwner;
    };

    [[nodiscard]] auto ObserveRootTransportDrain(std::shared_ptr<RootTransportDrainGate> Gate)
        -> Net::awaitable<void>
    {
        const auto [Error, Event] = co_await Gate->Events.async_receive(Net::as_tuple(Net::use_awaitable));
        EXPECT_FALSE(Error);
        EXPECT_EQ(Event, 1);
        if (Error || Event != 1)
            co_return;
        EXPECT_FALSE(Gate->Result.has_value());
        EXPECT_FALSE(Gate->Retired);
        (void)Gate->Release.try_send(boost::system::error_code{});
        const auto [CompletionError, Completion] =
            co_await Gate->Events.async_receive(Net::as_tuple(Net::use_awaitable));
        EXPECT_FALSE(CompletionError);
        EXPECT_EQ(Completion, 2);
    }

    TEST(ProviderSessionRetirement, RootTransportDrainWaitsForPhysicalRetirement)
    {
        Net::io_context Context;
        const Net::any_io_executor Executor = Context.get_executor();
        auto Gate = std::make_shared<RootTransportDrainGate>(Executor);
        auto Transport = std::make_shared<RootTransportDrainCarrier>(Gate);
        auto Root = std::make_shared<RootTransportDrainAccess::RootOwner>();
        Root->Transport = Transport;
        Prism::Protocols::SessionResult Resources(Transport);
        EXPECT_FALSE(Resources.Close(Root).Failed());
        Net::co_spawn(Context, Resources.Drain(Root, Executor),
            [Gate](std::exception_ptr Exception, auto Result)
            {
                Gate->Exception = std::move(Exception);
                Gate->Result = std::move(Result);
                (void)Gate->Events.try_send(boost::system::error_code{}, 2);
            });
        Net::co_spawn(Context, ObserveRootTransportDrain(Gate),
            [Gate](std::exception_ptr Exception)
            {
                if (Exception)
                    Gate->Exception = std::move(Exception);
            });
        Context.run();
        ASSERT_FALSE(Gate->Exception);
        ASSERT_TRUE(Gate->Result.has_value());
        EXPECT_TRUE(Gate->Result->Complete);
        EXPECT_FALSE(Gate->Result->Error.Failed());
        EXPECT_TRUE(Gate->Retired);
        EXPECT_TRUE(Resources.IsRetired(Root));
    }
} // namespace Prism::Testing
