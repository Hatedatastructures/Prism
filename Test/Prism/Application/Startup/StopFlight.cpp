/** @file StopFlight.cpp @brief 同一 owner 的在途关闭与重试不能并发接管。 */
#include <Prism/Application/Shutdown/Detail/DrainStage.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>
#include <Prism/Contract/Ingress/CarrCatOwn.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Runtime = Prism::Application::App::AppState;
    using Outcome = Prism::Application::Shutdown::ShutdownOutcome;

    /** @brief 在接收释放信号前阻塞排空的测试载体 owner。 */
    class BlockingCarrier final : public Prism::Contract::CarrCatOwn
    {
    public:
        explicit BlockingCarrier(Net::any_io_executor Executor)
            : Entered(Executor, 1U), Released(std::move(Executor), 1U)
        {
        }

        auto Close() noexcept
            -> void override
        {
        }

        /**
         * @brief 通知排空已进入，等待释放信号后标记退休。
         * @return 收到释放信号后返回成功；等待异常向调用方传播。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            ++Calls;
            (void)Entered.try_send(boost::system::error_code{});
            co_await Released.async_receive(Net::use_awaitable);
            Retired = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired;
        }

        Signal Entered;
        Signal Released;
        std::size_t Calls{0};
        bool Retired{false};
    };

    /** @brief 保存首次排空、并发尝试与重试的观察结果。 */
    struct Probe final
    {
        Probe(std::shared_ptr<Runtime> Value, std::shared_ptr<BlockingCarrier> Carrier)
            : Owner(std::move(Value)), CarrierOwner(std::move(Carrier)),
              Completed(Owner->Io.get_executor(), 1U)
        {
        }

        std::shared_ptr<Runtime> Owner;
        std::shared_ptr<BlockingCarrier> CarrierOwner;
        Signal Completed;
        std::optional<Outcome> First;
        std::optional<Outcome> Concurrent;
        std::optional<Outcome> Retry;
        std::exception_ptr FirstException;
        bool OwnerStayedInSlot{false};
    };

    /**
     * @brief 在首次排空受阻时发起并发尝试，释放后再重试。
     * @param Value 共享持有的测试状态与结果。
     * @return 等待首次排空通知和重试结束。
     */
    auto RunProbe(std::shared_ptr<Probe> Value)
        -> Net::awaitable<void>
    {
        Net::co_spawn(Value->Owner->Io, Prism::Application::Shutdown::DrainProviderBindings(Value->Owner),
                      [Value](std::exception_ptr Error, Outcome Result)
                      {
                          Value->FirstException = std::move(Error);
                          Value->First.emplace(std::move(Result));
                          (void)Value->Completed.try_send(boost::system::error_code{});
                      });
        co_await Value->CarrierOwner->Entered.async_receive(Net::use_awaitable);
        Value->Concurrent.emplace(co_await Prism::Application::Shutdown::DrainProviderBindings(Value->Owner));
        Value->OwnerStayedInSlot = static_cast<bool>(Value->Owner->ProviderBindings);
        (void)Value->CarrierOwner->Released.try_send(boost::system::error_code{});
        co_await Value->Completed.async_receive(Net::use_awaitable);
        Value->Retry.emplace(co_await Prism::Application::Shutdown::DrainProviderBindings(Value->Owner));
    }
}

TEST(PrismApplicationShutdown, RetainsInFlightProviderAndSerializesRetry)
{
    auto State =
        std::make_shared<Runtime>(Runtime::Options{1, Prism::GenerationId{1}, Prism::Network::Dns::Config{}});
    State->Process.reset();
    auto Catalog = std::make_shared<Prism::Composition::Provider::BoundCat>();
    auto Carrier = std::make_shared<BlockingCarrier>(State->Io.get_executor());
    ASSERT_TRUE(Catalog->AdoptCarrierOwner("held-carrier", Carrier));
    State->ProviderBindings = Catalog;
    auto Value = std::make_shared<Probe>(State, Carrier);
    std::exception_ptr Error;
    Net::co_spawn(State->Io, RunProbe(Value),
                  [&Error](std::exception_ptr Failure) { Error = std::move(Failure); });
    State->Io.run();

    ASSERT_FALSE(Error);
    ASSERT_FALSE(Value->FirstException);
    ASSERT_TRUE(Value->Concurrent);
    ASSERT_FALSE(*Value->Concurrent);
    EXPECT_EQ(Value->Concurrent->error().Code, Prism::Fault::Code::WouldBlock);
    EXPECT_TRUE(Value->OwnerStayedInSlot);
    ASSERT_TRUE(Value->First);
    EXPECT_TRUE(*Value->First);
    ASSERT_TRUE(Value->Retry);
    EXPECT_TRUE(*Value->Retry);
    EXPECT_TRUE(Carrier->IsRetired());
    EXPECT_EQ(Carrier->Calls, 1U);
}
