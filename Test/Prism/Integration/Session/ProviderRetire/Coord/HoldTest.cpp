/** @file HoldTest.cpp @brief 验证未退栈接入阻止材料释放。 */
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/Owner.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <stdexcept>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <utility>

namespace Prism::Testing
{
    namespace Net = boost::asio;

    /** @brief 为准入排空测试提供固定代次标识。 */
    class AdmissionDrainGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return {};
        }
    };

    /** @brief 持有准入排空测试使用的代次、预约状态和执行器。 */
    struct AdmissionDrainMaterial final
    {
        Prism::Foundation::GenerationPin Generation;
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        Net::any_io_executor Executor;
    };

    using AdmissionDrainBinding = Prism::Protocols::ProviderLife<AdmissionDrainMaterial>;
    using AdmissionDrainResult = Prism::Protocols::ProviderRetirementResult;

    /**
     * @brief 驱动一次接入排空尝试并返回结果。
     * @param Context 驱动排空协程的事件循环。
     * @param Operation 按值移交的排空协程。
     * @return 排空尝试结果；协程异常或未完成时抛出异常。
     */
    [[nodiscard]] auto RunAdmissionDrain(Net::io_context& Context,
        Net::awaitable<AdmissionDrainResult> Operation)
        -> AdmissionDrainResult
    {
        std::optional<AdmissionDrainResult> Result;
        std::exception_ptr Exception;
        Net::co_spawn(Context, std::move(Operation),
            [&Result, &Exception](std::exception_ptr Error, AdmissionDrainResult Value)
            {
                Exception = std::move(Error);
                Result.emplace(std::move(Value));
            });
        Context.run();
        if (Exception)
            std::rethrow_exception(Exception);
        if (!Result)
            throw std::runtime_error("provider drain did not complete");
        return std::move(*Result);
    }

    TEST(ProviderSessionRetirement, BlockedAdmissionDrainRetainsMaterialUntilAttemptCompletes)
    {
        auto Storage = std::make_shared<Prism::Executor::CloseStore>();
        const auto Context = Prism::Executor::IoContextOwner::Create(Storage);
        const auto Executor = Context->Io.get_executor();
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Material = std::make_shared<const AdmissionDrainMaterial>(
            AdmissionDrainMaterial{std::make_shared<AdmissionDrainGeneration>(), UseState, Executor});
        AdmissionDrainBinding Binding(Material);
        auto Transport = std::make_shared<Prism::MockTrans>(Executor);
        auto Attempt = Binding.Begin(Transport);
        ASSERT_TRUE(Attempt);
        const auto Ticket = Attempt->Owner();
        Attempt->FinishProtocol();
        Binding.Close();

        const auto TicketDrain = RunAdmissionDrain(Context->Io, Ticket->Drain());
        ASSERT_TRUE(TicketDrain);
        ASSERT_TRUE(Ticket->IsRetired());
        ASSERT_TRUE(Context->Io.stopped());
        EXPECT_FALSE(Binding.IsRetired());

        Net::io_context DrainContext;
        const auto BlockedDrain = RunAdmissionDrain(DrainContext, Binding.Drain());
        ASSERT_FALSE(BlockedDrain);
        EXPECT_EQ(BlockedDrain.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(Binding.DrainFailure().Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(Binding.Material(), Material);
        EXPECT_EQ(Binding.UseState(), UseState);
        EXPECT_FALSE(Binding.IsRetired());

        Context->Io.restart();
        Attempt->Complete();
        const auto RetryDrain = RunAdmissionDrain(Context->Io, Binding.Drain());
        ASSERT_FALSE(RetryDrain);
        EXPECT_EQ(RetryDrain.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_TRUE(Binding.IsRetired());
        EXPECT_FALSE(Binding.Material());
        EXPECT_FALSE(Binding.UseState());
    }
} // namespace Prism::Testing
