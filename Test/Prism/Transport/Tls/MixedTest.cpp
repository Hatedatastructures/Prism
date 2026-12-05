/** @file MixedTest.cpp @brief 验证 raw 与 Prism TLS 端点的四种组合。 */
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Transport/Activity/IoActivity.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>

#include <TestSupport/Fixtures/Transport.hpp>
#include "Transfer.hpp"
#include "TlsFixture.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Cost = Prism::Test::TlsFixture;
    namespace Harness = Prism::Test::TlsTransferFixture;
    namespace Transport = Prism::Transport;
    using Tcp = Net::ip::tcp;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 测试传输的总字节数。 */
    constexpr std::size_t PayloadBytes = 64U * 1024U;

    /** @brief 观察失败注入后租约释放与载体退休次序。 */
    struct CleanupProbe final
    {
        /** @brief 测试持有的人工直接操作租约。 */
        std::shared_ptr<void> Lease;

        /** @brief 观察租约释放时载体是否仍存活。 */
        std::weak_ptr<Transport::Reliable> Owner;

        /** @brief 获取租约后是否观察到活动操作。 */
        bool LeaseAcquired{false};

        /** @brief 首次清理是否已注入异常。 */
        bool FailureInjected{false};

        /** @brief 开始排空前是否仍有活动操作。 */
        bool ActiveBeforeDrain{false};

        /** @brief 安排释放租约前载体是否已退休。 */
        bool RetiredBeforeRelease{true};

        /** @brief 释放租约时载体是否仍存活。 */
        bool OwnerAliveAtRelease{false};

        /** @brief 发布的回调是否已释放租约。 */
        bool Released{false};

        /** @brief 载体关闭和排空返回时租约是否已释放。 */
        bool DrainReturnedAfterRelease{false};
    };

    /** @brief 保存端点清理的首个异常、恢复异常和中止结果。 */
    struct CleanupOutcome final
    {
        /** @brief 首次清理产生的异常。 */
        std::exception_ptr First;

        /** @brief 中止后再次清理产生的异常。 */
        std::exception_ptr Recovery;

        /** @brief 首次清理失败后中止是否成功。 */
        bool AbortSucceeded{true};
    };

    /**
     * @brief 检查对端验证与协商参数。
     * @param Metadata 握手后读取的 TLS 元数据。
     * @return 对端已验证且版本和密码套件均符合预期时为 true，否则为 false。
     */
    [[nodiscard]] auto IsExpectedTls(const Cost::TlsMetadata& Metadata) noexcept
        -> bool
    {
        return Metadata.PeerVerified && Metadata.Version == Cost::ExpectedVersion &&
            Metadata.Cipher == Cost::ExpectedCipher;
    }

    /**
     * @brief 检查测试传输计数是否完整。
     * @param Counters 传输结束后记录的字节、分块和读写次数。
     * @return 字节和分块数符合预期且读写次数足够时为 true，否则为 false。
     */
    [[nodiscard]] auto HasCompleteTransfer(const Harness::TransferCounters& Counters) noexcept
        -> bool
    {
        return Counters.Bytes == PayloadBytes && Counters.LogicalChunks == PayloadBytes / Cost::WriteBytes &&
            Counters.WriteAttempts >= Counters.LogicalChunks &&
            Counters.ReadAttempts >= Counters.LogicalChunks;
    }

    /**
     * @brief 提取异常的诊断文本。
     * @param Error 待检查的异常指针，可以为空。
     * @return 空指针返回空字符串，标准异常返回其说明，其他异常返回固定文本。
     */
    [[nodiscard]] auto ExceptionText(const std::exception_ptr& Error)
        -> std::string
    {
        if (!Error)
            return {};
        try
        {
            std::rethrow_exception(Error);
        }
        catch (const std::exception& Value)
        {
            return Value.what();
        }
        catch (...)
        {
            return "non-standard exception";
        }
    }

    /** @brief 封装原生 Asio TLS 测试端点及其清理操作。 */
    class RawEndpoint final
    {
    public:
        /**
         * @brief 用已连接的套接字创建原生 TLS 流。
         * @param Socket 移入流的已连接套接字。
         * @param Context 创建流所用的 TLS 上下文，流使用期间保持有效。
         */
        RawEndpoint(Tcp::socket Socket, Net::ssl::context& Context)
            : Stream_(std::make_shared<Net::ssl::stream<Tcp::socket>>(std::move(Socket), Context))
        {
        }

        /**
         * @brief 借用原生 TLS 流。
         * @return 内部流的引用；Finish 重置流或端点销毁后失效。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> Net::ssl::stream<Tcp::socket>&
        {
            return *Stream_;
        }

        /**
         * @brief 关闭底层套接字以中止操作。
         * @return 流不存在或套接字关闭成功时为 true，否则为 false。
         */
        [[nodiscard]] auto Abort() noexcept
            -> bool
        {
            if (!Stream_)
                return true;
            boost::system::error_code Error;
            Stream_->next_layer().close(Error);
            return !Error;
        }

        /**
         * @brief 关闭套接字并释放原生 TLS 流。
         * @return 等待结束表示流已释放；关闭失败或套接字仍打开时抛出异常。
         */
        [[nodiscard]] auto Finish()
            -> Net::awaitable<void>
        {
            if (!Stream_)
                co_return;
            boost::system::error_code Error;
            Stream_->next_layer().close(Error);
            if (Error)
                throw boost::system::system_error(Error);
            if (Stream_->next_layer().is_open())
                throw std::runtime_error("raw TLS socket remained open");
            Stream_.reset();
        }

    private:
        /** @brief 持有待清理的原生 TLS 流。 */
        std::shared_ptr<Net::ssl::stream<Tcp::socket>> Stream_;
    };

    /** @brief 封装 Prism TLS 测试端点及失败清理探针。 */
    class PrismEndpoint final
    {
    public:
        /**
         * @brief 用已连接的套接字创建 Prism 载体和 TLS 流。
         * @param Socket 移入载体的已连接套接字。
         * @param Context 创建流所用的 TLS 上下文，流使用期间保持有效。
         */
        PrismEndpoint(Tcp::socket Socket, Net::ssl::context& Context)
            : Carrier_(std::make_shared<Transport::Reliable>(std::move(Socket))),
              Stream_(std::make_shared<Transport::TlsStream>(Transport::Connector(Carrier_), Context))
        {
        }

        /**
         * @brief 借用 Prism TLS 流。
         * @return 内部流的引用；Finish 重置流或端点销毁后失效。
         */
        [[nodiscard]] auto Stream() const noexcept
            -> Transport::TlsStream&
        {
            return *Stream_;
        }

        /**
         * @brief 获取人工直接操作租约，准备注入清理失败。
         * @param Probe 记录租约和载体状态的非空探针。
         */
        auto PrepareFailureProbe(std::shared_ptr<CleanupProbe> Probe)
            -> void
        {
            Probe->Lease = Carrier_->AcquireDirectOperation();
            if (!Probe->Lease)
                throw std::runtime_error("could not acquire artificial direct lease");
            Probe->Owner = Carrier_;
            Probe->LeaseAcquired = Carrier_->HasActiveDirectOperation();
            Probe_ = std::move(Probe);
        }

        /**
         * @brief 请求关闭载体以中止操作。
         * @return 载体不存在或关闭请求成功时为 true；失败或抛异常时为 false。
         */
        [[nodiscard]] auto Abort() noexcept
            -> bool
        {
            if (!Carrier_)
                return true;
            try
            {
                return Carrier_->Close().has_value();
            }
            catch (...)
            {
                return false;
            }
        }

        /**
         * @brief 依次排空 TLS 活动并关闭、排空载体。
         * @return 等待结束表示两者已释放；注入失败或清理失败时抛出异常。
         */
        [[nodiscard]] auto Finish()
            -> Net::awaitable<void>
        {
            if (ShouldInjectFailure())
            {
                Probe_->FailureInjected = true;
                throw std::runtime_error("T82 injected cleanup failure");
            }
            if (Stream_)
            {
                const auto Activity = Stream_->Activity();
                auto* Io = dynamic_cast<Transport::Detail::IoActivity*>(Activity.get());
                if (!Io)
                    throw std::runtime_error("TLS activity is not IoActivity");
                co_await Net::post(Io->Executor(), Net::use_awaitable);
                if (!(co_await Io->WaitReturned()))
                    throw std::runtime_error("TLS callback did not return");
                const auto Drained = co_await Activity->Drain();
                if (!Drained)
                    throw std::runtime_error("TLS activity drain failed");
                if (!Activity->IsRetired())
                    throw std::runtime_error("TLS activity did not retire");
                Stream_.reset();
            }
            if (Carrier_)
            {
                ScheduleProbeRelease();
                const auto Closed = co_await Prism::Testing::CloseFixture(Carrier_);
                if (Probe_)
                    Probe_->DrainReturnedAfterRelease = Probe_->Released;
                if (!Closed.Succeeded())
                    throw std::runtime_error("TLS carrier close or drain failed");
                if (!Carrier_->Activity()->IsRetired())
                    throw std::runtime_error("TLS carrier did not close and drain");
                Carrier_.reset();
            }
        }

    private:
        /**
         * @brief 判断测试注入是否仍待执行。
         * @return 已设置探针且尚未注入失败时为 true，否则为 false。
         */
        [[nodiscard]] auto ShouldInjectFailure() const noexcept
            -> bool
        {
            return Probe_ && !Probe_->FailureInjected;
        }

        /**
         * @brief 判断人工直接操作租约是否仍由测试持有。
         * @return 探针中仍持有租约时为 true，否则为 false。
         */
        [[nodiscard]] auto HasProbeLease() const noexcept
            -> bool
        {
            return Probe_ && Probe_->Lease;
        }

        /** @brief 在载体执行器上安排释放人工租约并记录释放时状态。 */
        auto ScheduleProbeRelease()
            -> void
        {
            if (!HasProbeLease())
                return;
            Probe_->ActiveBeforeDrain = Carrier_->HasActiveDirectOperation();
            Probe_->RetiredBeforeRelease = Carrier_->Activity()->IsRetired();
            auto Lease = std::move(Probe_->Lease);
            Net::post(Carrier_->Executor(),
                      [Probe = Probe_, Lease = std::move(Lease)]() mutable
                      {
                          Probe->OwnerAliveAtRelease = !Probe->Owner.expired();
                          Lease.reset();
                          Probe->Released = true;
                      });
        }

        /** @brief 持有 TLS 流使用的可靠载体。 */
        std::shared_ptr<Transport::Reliable> Carrier_;

        /** @brief 持有待排空的 Prism TLS 流。 */
        std::shared_ptr<Transport::TlsStream> Stream_;

        /** @brief 可选的失败注入和租约释放探针。 */
        std::shared_ptr<CleanupProbe> Probe_;
    };

    /**
     * @brief 持有 TLS 收发端并协调传输和清理。
     * @tparam SenderEndpoint 发送端的类型。
     * @tparam ReceiverEndpoint 接收端的类型。
     */
    template <class SenderEndpoint, class ReceiverEndpoint>
    class MixedPair final
    {
    public:
        /**
         * @brief 创建收发端并配置接收端的对端主机名。
         * @param Sockets 移入两端的已连接套接字。
         * @param Contexts 两端借用的 TLS 上下文，端点使用期间保持有效。
         */
        MixedPair(Cost::SocketPair Sockets, Cost::TlsContexts& Contexts)
            : Sender_(std::move(Sockets.Server), Contexts.Server),
              Receiver_(std::move(Sockets.Peer), Contexts.Client)
        {
            if (SSL_set1_host(Receiver_.Stream().native_handle(), "localhost") != 1)
                throw std::runtime_error("could not set TLS peer hostname");
        }

        /**
         * @brief 中止发送端和接收端。
         * @return 两端均中止成功时为 true，否则为 false。
         */
        [[nodiscard]] auto Abort() noexcept
            -> bool
        {
            const auto SenderClosed = Sender_.Abort();
            const auto ReceiverClosed = Receiver_.Abort();
            return SenderClosed && ReceiverClosed;
        }

        /**
         * @brief 设置传输后用于清理失败注入的探针。
         * @param Probe 探针；空指针表示不注入失败。
         */
        auto SetCleanupProbe(std::shared_ptr<CleanupProbe> Probe) noexcept
            -> void
        {
            Probe_ = std::move(Probe);
        }

        /**
         * @brief 握手、传输数据并完成两端 TLS 关闭。
         * @return 等待结束表示传输、关闭及探针准备完成；失败时抛出异常。
         */
        [[nodiscard]] auto Transfer()
            -> Net::awaitable<void>
        {
            co_await (Sender_.Stream().async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                      Receiver_.Stream().async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
            const auto Metadata = Cost::InspectTls(Receiver_.Stream().native_handle());
            if (!IsExpectedTls(Metadata))
                throw std::runtime_error("TLS peer or negotiated parameters differ");
            Harness::TransferCounters Counters;
            const Harness::TransferPlan Plan{{PayloadBytes, true, false}, "mixed endpoint"};
            co_await Harness::TransferSome(Harness::TransferStreams{Sender_.Stream(), Receiver_.Stream()},
                                           Plan, Counters);
            if (!HasCompleteTransfer(Counters))
                throw std::runtime_error("mixed endpoint transfer counters are incomplete");
            co_await (Sender_.Stream().async_shutdown(Net::use_awaitable) &&
                      Receiver_.Stream().async_shutdown(Net::use_awaitable));
            if (Probe_)
            {
                if constexpr (std::is_same_v<SenderEndpoint, PrismEndpoint>)
                    Sender_.PrepareFailureProbe(Probe_);
                else
                    throw std::runtime_error("cleanup probe requires Prism sender");
            }
        }

        /**
         * @brief 依次清理发送端和接收端，记录首次清理与恢复失败。
         * @param Outcomes 借用的两个结果槽，依次对应发送端和接收端，须保持有效直至任务完成。
         * @return 等待结束表示两端均已尝试清理，异常及中止结果已写入结果槽。
         * @details 端点对须保持有效直至任务完成。
         */
        [[nodiscard]] auto Finish(std::array<CleanupOutcome, 2>& Outcomes)
            -> Net::awaitable<void>
        {
            co_await FinishEndpoint(Sender_, Outcomes[0]);
            co_await FinishEndpoint(Receiver_, Outcomes[1]);
        }

    private:
        /**
         * @brief 清理一个端点；首次失败后中止并重试。
         * @tparam Endpoint 待清理端点的类型。
         * @param Value 借用的端点，须保持有效直至任务完成。
         * @param Outcome 写入清理异常和中止结果的槽，须保持有效直至任务完成。
         * @return 等待结束表示清理及必要的恢复尝试已结束。
         */
        template <class Endpoint>
        static auto FinishEndpoint(Endpoint& Value, CleanupOutcome& Outcome)
            -> Net::awaitable<void>
        {
            try
            {
                co_await Value.Finish();
            }
            catch (...)
            {
                Outcome.First = std::current_exception();
            }
            if (!Outcome.First)
                co_return;
            Outcome.AbortSucceeded = Value.Abort();
            try
            {
                co_await Value.Finish();
            }
            catch (...)
            {
                Outcome.Recovery = std::current_exception();
            }
        }

        /** @brief 负责发送数据的 TLS 端点。 */
        SenderEndpoint Sender_;

        /** @brief 负责接收数据的 TLS 端点。 */
        ReceiverEndpoint Receiver_;

        /** @brief 可选的发送端清理失败探针。 */
        std::shared_ptr<CleanupProbe> Probe_;
    };

    /** @brief 保存混合 TLS 场景的期限、异常和清理结果。 */
    struct Outcome final
    {
        /**
         * @brief 创建绑定到指定执行器的场景状态。
         * @param Executor 驱动期限计时器的执行器。
         */
        explicit Outcome(const Net::any_io_executor Executor) : Deadline(Executor)
        {
        }

        /** @brief 到期后中止端点对的计时器。 */
        Net::steady_timer Deadline;

        /** @brief 场景协程交付的异常。 */
        std::exception_ptr Failure;

        /** @brief 发送端和接收端各自的清理结果。 */
        std::array<CleanupOutcome, 2> Cleanup;

        /** @brief 场景协程的完成回调是否已执行。 */
        bool Finished{false};

        /** @brief 期限计时器是否已到期。 */
        bool TimedOut{false};

        /** @brief 已执行的中止操作是否全部成功。 */
        bool AbortSucceeded{true};
    };

    /**
     * @brief 执行端点对传输，并在成功或失败后清理两端。
     * @tparam Pair 端点对的类型。
     * @param Value 持有至协程结束的端点对。
     * @param State 持有至协程结束的中止和清理结果。
     * @return 等待结束表示两端清理尝试已结束；传输失败在清理后重新抛出。
     */
    template <class Pair>
    [[nodiscard]] auto RunPair(std::shared_ptr<Pair> Value, std::shared_ptr<Outcome> State)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        try
        {
            co_await Value->Transfer();
        }
        catch (...)
        {
            Failure = std::current_exception();
            const auto Aborted = Value->Abort();
            State->AbortSucceeded = State->AbortSucceeded && Aborted;
        }
        co_await Value->Finish(State->Cleanup);
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 运行指定端点组合并检查传输、清理与期限结果。
     * @tparam SenderEndpoint 发送端的类型。
     * @tparam ReceiverEndpoint 接收端的类型。
     * @param Probe 可选的清理失败和租约释放探针。
     */
    template <class SenderEndpoint, class ReceiverEndpoint>
    auto RunCase(std::shared_ptr<CleanupProbe> Probe)
        -> void
    {
        Cost::TlsContexts Contexts;
        Net::io_context Context;
        const Net::strand<Net::any_io_executor> Strand(Context.get_executor());
        auto Sockets = Cost::ConnectLoopback(Strand);
        const auto SenderOptions = Cost::ConfigureProductionTlsSocketOptions(Sockets.Server);
        const auto ReceiverOptions = Cost::ConfigureProductionTlsSocketOptions(Sockets.Peer);
        ASSERT_TRUE(SenderOptions.NoDelay);
        ASSERT_TRUE(ReceiverOptions.NoDelay);
        const auto Storage = Prism::Executor::CloseStore::ProcessStorage();
        const auto Before = Storage->Pending();
        auto Pair =
            std::make_shared<MixedPair<SenderEndpoint, ReceiverEndpoint>>(std::move(Sockets), Contexts);
        Pair->SetCleanupProbe(Probe);
        auto State = std::make_shared<Outcome>(Strand);
        State->Deadline.expires_after(std::chrono::seconds(15));
        State->Deadline.async_wait(
            [State, Pair](const boost::system::error_code Error)
            {
                if (Error)
                    return;
                State->TimedOut = true;
                const auto Aborted = Pair->Abort();
                State->AbortSucceeded = State->AbortSucceeded && Aborted;
            });
        Net::co_spawn(Strand, RunPair(Pair, State),
                      [State](std::exception_ptr Error)
                      {
                          State->Failure = std::move(Error);
                          State->Finished = true;
                          (void)State->Deadline.cancel();
                      });
        Context.run();
        ASSERT_TRUE(State->Finished);
        ASSERT_FALSE(State->TimedOut);
        EXPECT_TRUE(State->AbortSucceeded);
        EXPECT_EQ(Storage->Pending(), Before);
        for (const auto& Cleanup : State->Cleanup)
        {
            EXPECT_TRUE(Cleanup.AbortSucceeded);
            EXPECT_TRUE(ExceptionText(Cleanup.Recovery).empty()) << ExceptionText(Cleanup.Recovery);
        }
        if (Probe)
        {
            EXPECT_EQ(ExceptionText(State->Cleanup[0].First), "T82 injected cleanup failure");
            EXPECT_TRUE(Probe->LeaseAcquired);
            EXPECT_TRUE(Probe->ActiveBeforeDrain);
            EXPECT_FALSE(Probe->RetiredBeforeRelease);
            EXPECT_TRUE(Probe->OwnerAliveAtRelease);
            EXPECT_TRUE(Probe->Released);
            EXPECT_TRUE(Probe->DrainReturnedAfterRelease);
        }
        else
            EXPECT_TRUE(ExceptionText(State->Cleanup[0].First).empty())
                << "sender cleanup: " << ExceptionText(State->Cleanup[0].First);
        EXPECT_TRUE(ExceptionText(State->Cleanup[1].First).empty())
            << "receiver cleanup: " << ExceptionText(State->Cleanup[1].First);
        if (State->Failure)
            std::rethrow_exception(State->Failure);
    }

    /** @brief 验证原生发送端与原生接收端的组合。 */
    TEST(MixedTlsEndpoints, RawSenderRawReceiver)
    {
        RunCase<RawEndpoint, RawEndpoint>({});
    }

    /** @brief 验证 Prism 发送端与原生接收端的组合。 */
    TEST(MixedTlsEndpoints, PrismSenderRawReceiver)
    {
        RunCase<PrismEndpoint, RawEndpoint>({});
    }

    /** @brief 验证原生发送端与 Prism 接收端的组合。 */
    TEST(MixedTlsEndpoints, RawSenderPrismReceiver)
    {
        RunCase<RawEndpoint, PrismEndpoint>({});
    }

    /** @brief 验证 Prism 发送端与 Prism 接收端的组合。 */
    TEST(MixedTlsEndpoints, PrismSenderPrismReceiver)
    {
        RunCase<PrismEndpoint, PrismEndpoint>({});
    }

    /** @brief 验证清理失败后载体持续存活，直至人工租约释放。 */
    TEST(MixedTlsEndpoints, CleanupFailureRetainsOwnerUntilArtificialLeaseRelease)
    {
        RunCase<PrismEndpoint, RawEndpoint>(std::make_shared<CleanupProbe>());
    }
} // namespace
