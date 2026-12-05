/**
 * @file Identity.cpp
 * @brief 验证中继流量按传入的账户标识聚合。
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/io_context.hpp>

#include <algorithm>
#include <array>
#include <exception>
#include <memory>
#include <string>
#include <unordered_map>

#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace
{
    namespace Net = boost::asio;

    /** @brief 为中继测试提供固定长度的零字节输入并吸收写入。 */
    class MemTx final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建固定输入量的内存测试载体。
         * @param Executor 按值交给载体及操作的执行器。
         * @param Remaining 可读取的零字节数量。
         */
        explicit MemTx(Net::any_io_executor Executor, const std::size_t Remaining)
            : Prism::IoCarrier(Executor), Ex_(std::move(Executor)), Remaining_(Remaining)
        {
        }

        /**
         * @brief 获取测试载体的执行器。
         * @return 构造时保存的执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Ex_;
        }

        /**
         * @brief 启动内存测试读取。
         * @param[out] Buffer 借用的接收缓冲，须保持至完成处理返回。
         * @param Handler 接收读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Ex_), Handler,
                ReadInput{std::static_pointer_cast<MemTx>(Prism::IoCarrier::shared_from_this()), Buffer});
        }

        /**
         * @brief 启动吸收输入的测试写入。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Ex_), Handler,
                WriteInput{std::static_pointer_cast<MemTx>(Prism::IoCarrier::shared_from_this()), Buffer});
        }

        /**
         * @brief 将写半关闭转交下层；无下层时投递成功。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoCarrier::PostResult(Executor(), std::move(Handler), {});
        }

        /**
         * @brief 模拟成功的关闭动作。
         * @return 始终返回成功，不执行额外关闭。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return {};
        }

        /**
         * @brief 模拟成功的取消动作。
         * @return 始终返回成功，不执行额外取消。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        /** @brief 持有内存载体并借用可写缓冲，缓冲须保持有效直至读取完成。 */
        struct ReadInput final
        {
        /** @brief 读取期间保活的内存测试载体。 */
            std::shared_ptr<MemTx> Owner;
        /** @brief 借用的读取缓冲，须保持至完成处理返回。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 持有内存载体并借用只读缓冲，缓冲须保持有效直至写入完成。 */
        struct WriteInput final
        {
        /** @brief 写入期间保活的内存测试载体。 */
            std::shared_ptr<MemTx> Owner;
        /** @brief 借用的写入缓冲，须保持有效且不变至完成处理返回。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 将异步读取转交给持有的内存传输。 */
        struct ReadWork final
        {
            /**
             * @brief 配置取消并在载体执行器上读取。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 按值接收的操作状态。
             * @param Input 按值接收的载体及借用缓冲。
             */
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                co_return std::tuple{co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->ReadSome(Input.Buffer), Net::deferred)};
            }
        };

        /** @brief 在内存载体执行器上启动测试写入操作。 */
        struct WriteWork final
        {
            /**
             * @brief 配置取消并在载体执行器上写入。
             * @tparam State Asio 组合操作状态类型。
             * @param Operation 按值接收的操作状态。
             * @param Input 按值接收的载体及借用缓冲。
             */
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                co_return std::tuple{co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->WriteSome(Input.Buffer), Net::deferred)};
            }
        };

        /**
         * @brief 将剩余输入中的零字节填入缓冲。
         * @param[out] Buffer 借用的读取缓冲，须保持至协程结束。
         * @return 有剩余输入时返回填充字节数；输入耗尽时返回 EOF。
         * @note 调用期间对象须保持有效。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            if (Remaining_ == 0U)
            {
                co_return Prism::IoResult{0, Prism::Fault::Failure{Prism::Fault::Code::Eof}};
            }
            const auto Count = (std::min)(Buffer.size(), Remaining_);
            std::fill_n(Buffer.begin(), Count, std::byte{});
            Remaining_ -= Count;
            co_return Prism::IoResult{Count, {}};
        }

        /**
         * @brief 吸收整个写入缓冲而不保存内容。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至协程结束。
         * @return 报告缓冲长度及成功结果；调用期间对象须保持有效。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            // 黑洞对端：吸收全部写入（返回 0 会被组合 AsyncWrite 判定为
            // broken_pipe 而中断 relay，与"可写对端"的桩意图不符）
            co_return Prism::IoResult{Buffer.size(), {}};
        }

        /** @brief 载体与测试操作使用的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 尚可读取的零字节数量。 */
        std::size_t Remaining_;
    };

    /** @brief 按账户标识累计流量事件的测试接收器。 */
    class AggregatingSink final : public Prism::Foundation::FlowSink
    {
    public:
        /**
         * @brief 按账户累计事件的上行和下行字节。
         * @param Event 按值接收的流量事件。
         * @note 聚合异常被计入 ObservationFailures。
         */
        void Report(const Prism::Foundation::TrafficEvent Event) noexcept override
        {
            try
            {
                auto& Accumulator = ByAccount_[Event.Account.Value()];
                Accumulator.first += Event.Up;
                Accumulator.second += Event.Down;
            }
            catch (...)
            {
                ++ObservationFailures;
            }
        }

        /**
         * @brief 模拟流量 owner 退休。
         * @param Owner 按值接收但不使用的退休输入。
         * @return 立即返回成功。
         */
        auto Retire(Prism::Foundation::TrafficRetirement Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            (void)Owner;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /** @brief 按账户标识保存的上行、下行累计字节。 */
        std::unordered_map<std::uint64_t, std::pair<std::size_t, std::size_t>> ByAccount_;
        /** @brief 聚合过程中捕获的异常数。 */
        std::size_t ObservationFailures{0};
    };

    /**
     * @brief 保存单个 account identity relay 场景的真实输入和聚合合同。
     */
    struct TrafficIdentityRequest final
    {
        /** @brief 借用的事件循环，须保持至场景协程结束。 */
        Net::io_context& IoContext;
        /** @brief 注入流量观察的账户标识。 */
        Prism::AccountId Account;
        /** @brief 入站测试载体可提供的字节数。 */
        std::size_t Remaining;
        /** @brief 可选检查中不应出现的账户标识。 */
        std::uint64_t AbsentAccount;
        /** @brief 是否同时断言另一账户没有记录。 */
        bool CheckAbsent;
    };

    /**
     * @brief 执行中继并核对账户流量聚合结果。
     * @param Request 场景参数；事件循环借用至协程结束。
     * @return 等待中继结束并完成断言。
     */
    auto RunTrafficIdentityScenario(TrafficIdentityRequest Request)
        -> Net::awaitable<void>
    {
        auto Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{.BlockSize = 4096U, .BlockCount = 2U});
        auto Inbound = std::make_shared<MemTx>(Request.IoContext.get_executor(), Request.Remaining);
        auto Outbound = std::make_shared<MemTx>(Request.IoContext.get_executor(), 0);
        auto Sink = std::make_shared<AggregatingSink>();
        Prism::Foundation::TrafficObservation Observation{Sink, {.Account = Request.Account}};
        const auto Result = co_await Prism::Network::Relay::Run({.Inbound = std::move(Inbound),
                                                                 .Outbound = std::move(Outbound),
                                                                 .BufferSize = 4096U,
                                                                 .Observation = Observation,
                                                                 .Bytes = std::move(Bytes)});
        Observation.Complete(Result.Failure);
        if (Request.CheckAbsent)
        {
            EXPECT_TRUE(Result.Failure.Succeeded());
            EXPECT_EQ(Sink->ByAccount_.count(Request.Account.Value()), 1U);
            EXPECT_EQ(Sink->ByAccount_.count(Request.AbsentAccount), 0U);
            EXPECT_EQ(Sink->ByAccount_[Request.Account.Value()].first, Request.Remaining);
        }
        else
        {
            EXPECT_TRUE(Result.Failure.Succeeded());
            const auto Iterator = Sink->ByAccount_.find(Request.Account.Value());
            EXPECT_NE(Iterator, Sink->ByAccount_.end());
            if (Iterator != Sink->ByAccount_.end())
            {
                EXPECT_EQ(Iterator->second.first, Request.Remaining);
            }
        }
    }

    /**
     * @brief 驱动事件循环并在协程失败时重新抛出异常。
     * @param IoContext 驱动场景的事件循环。
     * @param Operation 待执行的协程。
     */
    auto RunTrafficIdentityCoro(Net::io_context& IoContext, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, std::move(Operation),
                      [&Failure](std::exception_ptr ErrorValue) { Failure = std::move(ErrorValue); });
        IoContext.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    TEST(TrafficIdentity, RelayReportsWithIdentity)
    {
        Net::io_context IoContext;
        RunTrafficIdentityCoro(IoContext,
                               RunTrafficIdentityScenario(
                                   TrafficIdentityRequest{IoContext, Prism::AccountId{7}, 16384, 0, false}));
    }

    TEST(TrafficIdentity, DistinctIdentities)
    {
        Net::io_context IoContext;
        RunTrafficIdentityCoro(IoContext,
                               RunTrafficIdentityScenario(
                                   TrafficIdentityRequest{IoContext, Prism::AccountId{8}, 8192, 7, true}));
    }

} // namespace
