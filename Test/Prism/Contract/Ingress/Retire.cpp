/**
 * @file Retire.cpp
 * @brief 入站传输关闭提交错误、首因与 drain 重试状态测试。
 */
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Contract/Ingress/Admission/Transport/Retirement.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using RetirementResult = Prism::Contract::AdmissionRetirementResult;
    using DrainResult = std::expected<void, Prism::Fault::Failure>;

    /** @brief 为每次 drain 指定返回失败、抛异常与物理退休事实。 */
    struct DrainStep final
    {
        /** @brief 本次排空要返回的失败。 */
        Prism::Fault::Failure Failure{};
        /** @brief 非空时用于构造抛出异常的原生错误。 */
        std::error_code Exception{};
        /** @brief 本次排空后报告的退休状态。 */
        bool Retired{false};
    };

    /** @brief 一次 admission retirement 调用的可复用输入与提交状态。 */
    struct RetirementRequest final
    {
        /** @brief 驱动退休协程的事件循环。 */
        Net::io_context& Io;
        /** @brief 测试持有的待退休传输。 */
        const Prism::SharedIoCarrier& Transport;
        /** @brief 是否已经尝试提交取消。 */
        bool CancelAttempted{false};
        /** @brief 是否已经尝试提交关闭。 */
        bool CloseAttempted{false};
    };

    /** @brief 退休结果及本次调用观察到的控制提交状态。 */
    struct RetirementObservation final
    {
        /** @brief 本次退休操作的结果。 */
        RetirementResult Result;
        /** @brief 返回时是否已尝试提交取消。 */
        bool CancelAttempted{false};
        /** @brief 返回时是否已尝试提交关闭。 */
        bool CloseAttempted{false};
    };

    /** @brief 只模拟 Activity 的等待和真实退休回执，不替代 IoCarrier 控制前门。 */
    class ScriptedActivity final : public Prism::Contract::CarrAct
    {
    public:
        /**
         * @brief 创建按步骤返回结果的活动对象。
         * @param Executor 供调用方取得的执行器。
         * @param Steps 按次序消费的排空步骤。
         */
        ScriptedActivity(Net::any_io_executor Executor, std::vector<DrainStep> Steps)
            : Executor_(std::move(Executor)), Steps_(std::move(Steps))
        {
        }

        /** @brief 记录一次封止调用。 */
        auto Seal() noexcept
            -> void override
        {
            ++SealCalls;
        }

        /**
         * @brief 取得构造时指定的执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 查询最近一步记录的退休状态。
         * @return 已退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired_;
        }

        /**
         * @brief 消费下一条排空步骤并记录调用顺序。
         * @return 等待步骤结束；按步骤交付成功、失败或异常，步骤耗尽时返回 Blocked。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<DrainResult> override
        {
            if (SealCalls != DrainCalls + 1U)
                SealPrecedesEachDrain = false;
            ++DrainCalls;
            if (NextStep_ >= Steps_.size())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            const auto Step = Steps_[NextStep_++];
            if (Step.Exception)
            {
                throw std::system_error(Step.Exception);
            }
            Retired_ = Step.Retired;
            if (Step.Failure.Failed())
                co_return std::unexpected(Step.Failure);
            co_return DrainResult{};
        }

        /** @brief 封止调用次数。 */
        std::size_t SealCalls{0};
        /** @brief 排空调用次数。 */
        std::size_t DrainCalls{0};
        /** @brief 每次排空前是否恰好多一次封止调用。 */
        bool SealPrecedesEachDrain{true};

    private:
        /** @brief 构造时指定的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 等待按次序消费的排空步骤。 */
        std::vector<DrainStep> Steps_;
        /** @brief 下一个排空步骤的位置。 */
        std::size_t NextStep_{0};
        /** @brief 最近一次未抛异常的步骤报告的退休状态。 */
        bool Retired_{false};
    };

    /** @brief 将控制命令提交到真实 IoCarrier 前门，并注入可脚本化 Activity。 */
    class ScriptedTransmission final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建带脚本化活动对象的测试传输。
         * @param Executor 传输使用的执行器。
         * @param Activity 供退休操作查询和排空的活动对象。
         */
        ScriptedTransmission(Net::any_io_executor Executor, std::shared_ptr<ScriptedActivity> Activity)
            : IoCarrier(std::move(Executor)), Activity_(std::move(Activity))
        {
        }

        /**
         * @brief 取得脚本化活动对象。
         * @return 活动对象的共享所有权。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        /** @brief 取消控制钩子的调用次数。 */
        std::size_t CancelCalls{0};
        /** @brief 关闭控制钩子的调用次数。 */
        std::size_t CloseCalls{0};

    private:
        /**
         * @brief 通过回调报告不支持读取。
         * @param 1 未使用的读取缓冲区。
         * @param Handler 接收不支持结果的回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        /**
         * @brief 通过回调报告不支持写入。
         * @param 1 未使用的写入缓冲区。
         * @param Handler 接收不支持结果的回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        /**
         * @brief 通过回调报告不支持写入端关闭。
         * @param Handler 接收不支持结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Prism::Fault::Code::NotSupported}});
        }

        /**
         * @brief 记录关闭控制调用。
         * @return 成功的控制结果。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++CloseCalls;
            return {};
        }

        /**
         * @brief 记录取消控制调用。
         * @return 成功的控制结果。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            ++CancelCalls;
            return {};
        }

        /** @brief 由测试传输共享持有的活动对象。 */
        std::shared_ptr<ScriptedActivity> Activity_;
    };

    /**
     * @brief 驱动一次退休协程并记录结果。
     * @param[in,out] Request 借用事件循环、传输和控制提交标志。
     * @return 退休结果及本次调用后的控制提交标志；缺少结果时报告 Blocked。
     */
    auto RunRetirement(RetirementRequest& Request)
        -> RetirementObservation
    {
        std::optional<RetirementResult> Outcome;
        std::exception_ptr Exception;
        Request.Io.restart();
        Net::co_spawn(Request.Io,
                      Prism::Contract::RetireAdmissionTransport(Request.Transport, Request.CancelAttempted,
                                                                Request.CloseAttempted),
                      [&](std::exception_ptr Error, RetirementResult Value)
                      {
                          Exception = std::move(Error);
                          Outcome.emplace(std::move(Value));
                      });
        Request.Io.run();
        EXPECT_FALSE(Exception);
        EXPECT_TRUE(Outcome.has_value());
        if (!Outcome)
        {
            return {{false, Prism::Fault::Failure{Prism::Fault::Code::Blocked}},
                    Request.CancelAttempted,
                    Request.CloseAttempted};
        }
        return {std::move(*Outcome), Request.CancelAttempted, Request.CloseAttempted};
    }
}

/**
 * @brief 验证无 owner 的别名在退休重试时不重复提交控制命令。
 * @note 首因来自同步提交拒绝，不模拟真实 socket 关闭失败。
 */
TEST(AdmissionTransportRetirement, UnownedAliasKeepsFirstFailureAndSkipsSubmissionOnRetry)
{
    Net::io_context Io;
    const auto DrainFailure = Prism::Fault::FromNative(std::make_error_code(std::errc::connection_reset));
    auto Activity = std::make_shared<ScriptedActivity>(
        Io.get_executor(), std::vector<DrainStep>{{DrainFailure, {}, false}, {{}, {}, true}});
    ScriptedTransmission Owner(Io.get_executor(), Activity);
    auto Lifetime = std::make_shared<int>(0);
    Prism::SharedIoCarrier Transport(Lifetime, &Owner);
    ASSERT_TRUE(Owner.weak_from_this().expired());
    RetirementRequest Request{Io, Transport};

    const auto First = RunRetirement(Request);
    EXPECT_FALSE(First.Result.Complete);
    EXPECT_EQ(First.Result.Error.Code, Prism::Fault::Code::InvalidArgument);
    EXPECT_FALSE(First.Result.Error.Native);
    EXPECT_TRUE(First.CancelAttempted);
    EXPECT_TRUE(First.CloseAttempted);
    EXPECT_EQ(Activity->DrainCalls, 1U);
    EXPECT_EQ(Activity->SealCalls, 1U);
    EXPECT_TRUE(Activity->SealPrecedesEachDrain);

    const auto Retry = RunRetirement(Request);
    EXPECT_TRUE(Retry.Result.Complete);
    EXPECT_FALSE(Retry.Result.Error.Failed());
    EXPECT_TRUE(Retry.CancelAttempted);
    EXPECT_TRUE(Retry.CloseAttempted);
    EXPECT_EQ(Activity->DrainCalls, 2U);
    EXPECT_EQ(Activity->SealCalls, 2U);
    EXPECT_TRUE(Activity->SealPrecedesEachDrain);
}

/** @brief drain 抛出原生异常时保留 Native，并允许后续 drain 真实退休。 */
TEST(AdmissionTransportRetirement, MapsDrainExceptionAndAllowsRetirementRetry)
{
    Net::io_context Io;
    const auto Native = std::make_error_code(std::errc::connection_aborted);
    auto Activity = std::make_shared<ScriptedActivity>(
        Io.get_executor(), std::vector<DrainStep>{{{}, Native, false}, {{}, {}, true}});
    ScriptedTransmission Owner(Io.get_executor(), Activity);
    auto Lifetime = std::make_shared<int>(0);
    Prism::SharedIoCarrier Transport(Lifetime, &Owner);
    RetirementRequest Request{Io, Transport, true, true};

    const auto First = RunRetirement(Request);
    EXPECT_FALSE(First.Result.Complete);
    EXPECT_EQ(First.Result.Error.Code, Prism::Fault::Code::ConnectionAborted);
    EXPECT_EQ(First.Result.Error.Native, Native);
    EXPECT_TRUE(First.CancelAttempted);
    EXPECT_TRUE(First.CloseAttempted);
    EXPECT_EQ(Activity->DrainCalls, 1U);
    EXPECT_EQ(Activity->SealCalls, 1U);
    EXPECT_TRUE(Activity->SealPrecedesEachDrain);

    const auto Retry = RunRetirement(Request);
    EXPECT_TRUE(Retry.Result.Complete);
    EXPECT_FALSE(Retry.Result.Error.Failed());
    EXPECT_TRUE(Retry.CancelAttempted);
    EXPECT_TRUE(Retry.CloseAttempted);
    EXPECT_EQ(Activity->DrainCalls, 2U);
    EXPECT_EQ(Activity->SealCalls, 2U);
    EXPECT_TRUE(Activity->SealPrecedesEachDrain);
}

/** @brief 控制命令成功受理后，Drain 返回的 typed/native 首因可在显式重试前交付。 */
TEST(AdmissionTransportRetirement, PreservesReturnedDrainFailureAfterAcceptedClose)
{
    Net::io_context Io;
    const auto Native = std::make_error_code(std::errc::connection_reset);
    const Prism::Fault::Failure DrainFailure{Prism::Fault::Code::IoError, Native};
    auto Activity = std::make_shared<ScriptedActivity>(
        Io.get_executor(), std::vector<DrainStep>{{DrainFailure, {}, false}, {{}, {}, true}});
    auto Owner = std::make_shared<ScriptedTransmission>(Io.get_executor(), Activity);
    Prism::SharedIoCarrier Transport = Owner;
    RetirementRequest Request{Io, Transport};

    const auto First = RunRetirement(Request);
    EXPECT_FALSE(First.Result.Complete);
    EXPECT_EQ(First.Result.Error.Code, Prism::Fault::Code::IoError);
    EXPECT_EQ(First.Result.Error.Native, Native);
    EXPECT_TRUE(First.CancelAttempted);
    EXPECT_TRUE(First.CloseAttempted);
    EXPECT_EQ(Owner->CancelCalls, 1U);
    EXPECT_EQ(Owner->CloseCalls, 1U);
    EXPECT_EQ(Activity->DrainCalls, 1U);
    EXPECT_EQ(Activity->SealCalls, 1U);
    EXPECT_TRUE(Activity->SealPrecedesEachDrain);

    const auto Retry = RunRetirement(Request);
    EXPECT_TRUE(Retry.Result.Complete);
    EXPECT_FALSE(Retry.Result.Error.Failed());
    EXPECT_TRUE(Retry.CancelAttempted);
    EXPECT_TRUE(Retry.CloseAttempted);
    EXPECT_EQ(Owner->CancelCalls, 1U);
    EXPECT_EQ(Owner->CloseCalls, 1U);
    EXPECT_EQ(Activity->DrainCalls, 2U);
    EXPECT_EQ(Activity->SealCalls, 2U);
    EXPECT_TRUE(Activity->SealPrecedesEachDrain);
}
