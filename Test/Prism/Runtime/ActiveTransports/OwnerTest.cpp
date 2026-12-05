#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <Prism/Contract/Ingress/Datagram/DgramSess.hpp>
#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Protocols/Common/ProtoAct.hpp>
#include <Prism/Runtime/ActTrans.hpp>
#include <Prism/Runtime/CarrDomain.hpp>
#include <Prism/Runtime/ConnDrain.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <TestSupport/Prism/MockTrans.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{

    namespace Net = boost::asio;
    using Failure = Prism::Fault::Failure;

    /** @brief 模拟活动执行器与报告执行器不一致的载体。 */
    class MismatchedExecutorTransport final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 分别设置活动执行器和对外报告的执行器。
         * @param ActivityExecutor 按值交给基类活动状态的执行器。
         * @param ReportedExecutor 按值保存并由 Executor 返回的执行器。
         */
        MismatchedExecutorTransport(Net::any_io_executor ActivityExecutor,
                                    Net::any_io_executor ReportedExecutor)
            : Prism::IoCarrier(std::move(ActivityExecutor)), ReportedExecutor_(std::move(ReportedExecutor))
        {
        }

        /**
         * @brief 返回测试中指定的报告执行器。
         * @return 构造时保存的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return ReportedExecutor_;
        }

        /**
         * @brief 查询测试载体的打开状态。
         * @return 始终返回 true。
         */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return true;
        }

        /**
         * @brief 查询测试载体的传输类型。
         * @return 始终返回 Tcp。
         */
        [[nodiscard]] auto TransportType() const noexcept
            -> Type override
        {
            return Type::Tcp;
        }

    protected:
        /**
         * @brief 忽略读取请求，不模拟 I/O 完成。
         * @param 1 未使用的读取缓冲。
         * @param Handler 被忽略的完成回调。
         */
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            (void)Handler;
        }

        /**
         * @brief 忽略写入请求，不模拟 I/O 完成。
         * @param 1 未使用的写入缓冲。
         * @param Handler 被忽略的完成回调。
         */
        auto StartWrite(std::span<const std::byte>, Completion Handler)
            -> void override
        {
            (void)Handler;
        }

        /**
         * @brief 忽略写半关闭请求，不模拟完成。
         * @param Handler 被忽略的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            (void)Handler;
        }

        /**
         * @brief 模拟成功的关闭控制动作。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 模拟成功的取消控制动作。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 构造时指定的对外报告执行器。 */
        Net::any_io_executor ReportedExecutor_;
    };

    /** @brief 可重复尝试的测试原生端点；首个 Close 留下可观察 native 失败。 */

    /** @brief 保存并发操作活动载体的测试输入及失败记录。 */
    struct ActiveTransportWorker final
    {
        /** @brief 借用的活动载体集合，须覆盖工作线程运行。 */
        Prism::Runtime::ActTrans& Active;
        /** @brief 交替存取的第一个共享测试载体。 */
        std::shared_ptr<Prism::MockTrans> First;
        /** @brief 交替存取的第二个共享测试载体。 */
        std::shared_ptr<Prism::MockTrans> Second;
        /** @brief 借用的并发失败标志。 */
        std::atomic_bool& Failed;
        /** @brief 借用的首个失败码存储，初值为 -1。 */
        std::atomic<int>& FirstFailureCode;
        /** @brief 决定载体交替顺序的工作线程编号。 */
        int Index{0};

        /**
         * @brief 保留并发 fixture 首次失败的 typed code 供原断言输出。
         * @param Error 按值接收的失败信息。
         */
        auto RecordFailure(Failure Error)
            -> void
        {
            Failed.store(true, std::memory_order_release);
            auto Expected = -1;
            (void)FirstFailureCode.compare_exchange_strong(Expected, static_cast<int>(Error.Code),
                                                           std::memory_order_acq_rel);
        }
    };

    /**
     * @brief 反复存取双端载体并记录域校验或快照错误。
     * @param Worker 按值接收的工作项；其中引用须覆盖工作线程运行。
     */
    auto RunActiveTransportWorker(ActiveTransportWorker Worker)
        -> void
    {
        for (int Iteration = 0; Iteration < 10000; ++Iteration)
        {
            std::shared_ptr<Prism::MockTrans> Value;
            if ((Iteration + Worker.Index) % 2 == 0)
            {
                Value = Worker.First;
            }
            else
            {
                Value = Worker.Second;
            }
            const auto Domain = Prism::Runtime::CarrDomain::Create(Value->Executor(), Value->Activity());
            if (!Domain)
            {
                Worker.RecordFailure(Domain.error());
                continue;
            }
            auto Inbound = Worker.Active.StoreInbound(Value, *Domain);
            if (!Inbound)
            {
                Worker.RecordFailure(Inbound.error());
                continue;
            }
            auto Outbound = Worker.Active.StoreOutbound(Value, *Domain);
            if (!Outbound)
            {
                Worker.RecordFailure(Outbound.error());
                continue;
            }
            Inbound->reset();
            Outbound->reset();
            const auto Snapshot = Worker.Active.Load();
            if ((Snapshot.Inbound && Snapshot.Inbound != Worker.First && Snapshot.Inbound != Worker.Second) ||
                (Snapshot.Outbound && Snapshot.Outbound != Worker.First &&
                 Snapshot.Outbound != Worker.Second))
            {
                Worker.RecordFailure(Failure{Prism::Fault::Code::InvalidArgument});
            }
        }
    }

    TEST(ActiveTransports, ConcurrentStoreAndLoadKeepsTransmissionOwnership)
    {
        boost::asio::io_context IoContext;
        auto First = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        auto Second = std::make_shared<Prism::MockTrans>(IoContext.get_executor());
        std::weak_ptr<Prism::MockTrans> FirstOwner = First;
        std::weak_ptr<Prism::MockTrans> SecondOwner = Second;
        Prism::Runtime::ActTrans Active;
        std::atomic_bool Failed{false};
        std::atomic<int> FirstFailureCode{-1};
        std::vector<std::thread> Threads;
        auto Work = Net::make_work_guard(IoContext);
        std::thread IoRunner([&IoContext] { IoContext.run(); });

        for (int Index = 0; Index < 4; ++Index)
        {
            Threads.emplace_back(
                RunActiveTransportWorker,
                ActiveTransportWorker{Active, First, Second, Failed, FirstFailureCode, Index});
        }

        for (auto& Thread : Threads)
        {
            Thread.join();
        }
        Work.reset();
        IoRunner.join();

        EXPECT_FALSE(Failed.load(std::memory_order_acquire))
            << "first_failure_code=" << FirstFailureCode.load(std::memory_order_acquire);
        auto Final = Active.Load();
        EXPECT_TRUE(Final.Inbound);
        EXPECT_TRUE(Final.Outbound);
        Final = Prism::Runtime::ActiveTransportSnapshot{};
        EXPECT_FALSE(First->IsClosed());
        EXPECT_FALSE(Second->IsClosed());
        First.reset();
        Second.reset();

        std::expected<void, Failure> Finalized;
        std::exception_ptr Fatal;
        IoContext.restart();
        boost::asio::co_spawn(
            IoContext, Active.Finalize(),
            [&Fatal, &Finalized](std::exception_ptr Error, std::expected<void, Failure> Result)
            {
                Fatal = std::move(Error);
                Finalized = std::move(Result);
            });
        IoContext.run();

        EXPECT_FALSE(Fatal);
        std::string FinalizeDiagnostic;
        if (!Finalized)
        {
            FinalizeDiagnostic = std::string("code=") +
                std::to_string(static_cast<int>(Finalized.error().Code)) +
                " native=" + Finalized.error().Native.category().name() + "/" +
                std::to_string(Finalized.error().Native.value());
        }
        EXPECT_TRUE(Finalized) << FinalizeDiagnostic;
        EXPECT_TRUE(FirstOwner.expired());
        EXPECT_TRUE(SecondOwner.expired());
    }

    TEST(ActiveTransports, RejectsTransmissionExecutorThatDisagreesWithActivity)
    {
        Net::io_context ActivityContext;
        Net::io_context ReportedContext;
        auto Value = std::make_shared<MismatchedExecutorTransport>(ActivityContext.get_executor(),
                                                                   ReportedContext.get_executor());
        const auto Domain =
            Prism::Runtime::CarrDomain::Create(Value->Activity()->Executor(), Value->Activity());
        ASSERT_TRUE(Domain);

        Prism::Runtime::ActTrans Active;
        const auto Stored = Active.StoreInbound(Value, *Domain);

        ASSERT_FALSE(Stored);
        EXPECT_EQ(Stored.error().Code, Prism::Fault::Code::InvalidArgument);
        EXPECT_TRUE(Value->IsOpen());
    }

} // namespace
