/** @file AllocCase.hpp @brief TLS 关联分配器生命周期测试夹具。 */
#pragma once
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include "TlsFixture.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Cost = Prism::Test::TlsFixture;
    namespace Transport = Prism::Transport;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 统计分配、释放和分配器状态销毁情况。 */
    struct AllocationTrace final
    {
        /** @brief 成功分配的次数。 */
        std::atomic<std::size_t> Allocations{0};
        /** @brief 已归还的分配次数。 */
        std::atomic<std::size_t> Deallocations{0};
        /** @brief 尚未归还的分配次数。 */
        std::atomic<std::size_t> Outstanding{0};
        /** @brief 分配器共享状态析构的次数。 */
        std::atomic<std::size_t> StateDestructions{0};
        /** @brief 状态析构时是否仍有未归还分配。 */
        std::atomic<bool> DestroyedWithOutstanding{false};
    };

    /** @brief 共享持有分配器测试的观察状态。 */
    struct AllocatorState final
    {
        /**
         * @brief 创建持有分配观察结果的共享状态。
         * @param Value 非空的分配观察结果。
         */
        explicit AllocatorState(std::shared_ptr<AllocationTrace> Value) : Trace(std::move(Value))
        {
        }

        /** @brief 记录析构及是否仍有未归还分配。 */
        ~AllocatorState()
        {
            if (Trace->Outstanding.load() != 0)
                Trace->DestroyedWithOutstanding.store(true);
            Trace->StateDestructions.fetch_add(1);
        }

        /** @brief 状态析构后仍可由测试读取的观察结果。 */
        std::shared_ptr<AllocationTrace> Trace;
    };

    /** @brief 每个重绑定副本均拥有状态；观察者只持有 Trace 和状态的 weak_ptr。
     * @tparam Type 分配器的元素类型。 */
    template <class Type>
    struct TrackingAllocator final
    {
        /** @brief 标准分配器要求的元素类型。 */
        using value_type = Type;

        /**
         * @brief 创建持有共享观察状态的分配器。
         * @param Value 非空的分配器状态。
         */
        explicit TrackingAllocator(std::shared_ptr<AllocatorState> Value) noexcept : State(std::move(Value))
        {
        }

        /**
         * @brief 从另一元素类型的分配器共享观察状态。
         * @tparam Other 源分配器的元素类型。
         * @param Value 持有同一观察状态的源分配器。
         */
        template <class Other>
        TrackingAllocator(const TrackingAllocator<Other>& Value) noexcept : State(Value.State)
        {
        }

        /**
         * @brief 分配元素并记录一次成功分配。
         * @param Count 请求的元素数量。
         * @return 新分配的元素存储；分配失败时抛出异常。
         */
        [[nodiscard]] auto allocate(const std::size_t Count)
            -> Type*
        {
            auto* Pointer = std::allocator<Type>{}.allocate(Count);
            State->Trace->Allocations.fetch_add(1);
            State->Trace->Outstanding.fetch_add(1);
            return Pointer;
        }

        /**
         * @brief 归还元素存储并更新观察计数。
         * @param Pointer 由兼容分配器取得的存储。
         * @param Count 分配时的元素数量。
         */
        auto deallocate(Type* Pointer, const std::size_t Count) noexcept
            -> void
        {
            const auto Owner = State;
            std::allocator<Type>{}.deallocate(Pointer, Count);
            Owner->Trace->Deallocations.fetch_add(1);
            Owner->Trace->Outstanding.fetch_sub(1);
        }

        /**
         * @brief 检查两个分配器是否共享观察状态。
         * @tparam Other 对比分配器的元素类型。
         * @param Value 待比较的分配器。
         * @return 共享同一状态时为 true，否则为 false。
         */
        template <class Other>
        [[nodiscard]] auto operator==(const TrackingAllocator<Other>& Value) const noexcept
            -> bool
        {
            return State == Value.State;
        }

        /** @brief 此分配器副本持有的观察状态。 */
        std::shared_ptr<AllocatorState> State;
    };

    /** @brief 测试使用的串行执行域。 */
    using Strand = Net::strand<Net::any_io_executor>;
    /** @brief 驱动测试事件循环保持存活的工作守卫。 */
    using WorkGuard = Net::executor_work_guard<Net::io_context::executor_type>;

    /** @brief 保存 TLS 端点及关闭、排空和退休结果。 */
    struct Endpoint final
    {
        /** @brief 端点底层 TCP 载体。 */
        std::shared_ptr<Transport::Reliable> Carrier;
        /** @brief 端点 TLS 流。 */
        std::shared_ptr<Transport::TlsStream> Stream;
        /** @brief 载体关闭请求的结果。 */
        std::optional<Prism::IoCarrier::ControlResult> Close;
        /** @brief TLS 活动排空的结果。 */
        std::optional<Prism::IoCarrier::ControlResult> TlsDrain;
        /** @brief 载体活动排空的结果。 */
        std::optional<Prism::IoCarrier::ControlResult> CarrierDrain;
        /** @brief 关闭请求抛出的异常。 */
        std::exception_ptr CloseException;
        /** @brief TLS 排空抛出的异常。 */
        std::exception_ptr TlsDrainException;
        /** @brief 载体排空抛出的异常。 */
        std::exception_ptr CarrierDrainException;
        /** @brief 是否已经尝试关闭载体。 */
        bool CloseAttempted{false};
        /** @brief 排空后 TLS 活动是否已退休。 */
        bool TlsRetired{false};
        /** @brief 排空后载体活动是否已退休。 */
        bool CarrierRetired{false};
        /** @brief 排空后底层 socket 是否关闭。 */
        bool SocketClosed{false};
    };

    /** @brief 分配器生命周期测试使用的读取场景。 */
    enum class ScenarioKind
    {
        /** @brief 在事件循环运行前取消已排队读取。 */
        QueuedCancellation,
        /** @brief 完成 TLS 握手并成功读取。 */
        SuccessfulRead,
    };

    /** @brief 协调分配器生命周期场景的读操作和资源清理。 */
    struct Scenario final : std::enable_shared_from_this<Scenario>
    {
        /** @brief 构造执行域、回环端点和 TLS 上下文。 */
        Scenario();

        /** @brief 提交绑定分配器、取消槽和用户执行域的读取。 */
        auto StartRead()
            -> void;

        /**
         * @brief 记录读取结果、回调执行域并通知等待者。
         * @param Error 读取完成的错误码。
         * @param Bytes 读取的字节数。
         */
        auto ReadCompleted(boost::system::error_code Error, std::size_t Bytes)
            -> void;

        /** @brief 启动 15 秒场景期限。 */
        auto StartDeadline()
            -> void;

        /**
         * @brief 处理期限结果；非取消结果触发关闭并唤醒等待者。
         * @param Error 计时器完成的错误码。
         */
        auto DeadlineCompleted(boost::system::error_code Error)
            -> void;

        /** @brief 分别请求关闭两个端点并保存异常。 */
        auto CloseBoth() noexcept
            -> void;

        /**
         * @brief 查询两端是否均已排空、退休并关闭 socket。
         * @return 两端均满足条件时为 true，否则为 false。
         */
        [[nodiscard]] auto SafelyDrained() const noexcept
            -> bool;

        /** @brief 保存尚待退休资源的存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage;
        /** @brief 持有场景事件循环及其关联存储。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context;
        /** @brief 驱动 TLS 和期限操作的串行域。 */
        Strand Worker;
        /** @brief 读取完成回调绑定的串行域。 */
        Strand User;
        /** @brief 两端使用的测试 TLS 上下文。 */
        Cost::TlsContexts Contexts;
        /** @brief 通知读取完成或失败的通道。 */
        Net::experimental::concurrent_channel<void(boost::system::error_code)> ReadDone;
        /** @brief 限制场景等待时间的计时器。 */
        Net::steady_timer Deadline;
        /** @brief 注入排队读取取消的信号。 */
        Net::cancellation_signal Cancellation;
        /** @brief 接收读取的服务端。 */
        Endpoint Server;
        /** @brief 发送载荷的对端。 */
        Endpoint Peer;
        /** @brief 贯穿测试的分配和释放观察结果。 */
        std::shared_ptr<AllocationTrace> Trace{std::make_shared<AllocationTrace>()};
        /** @brief 不延长分配器状态寿命的观察句柄。 */
        std::weak_ptr<AllocatorState> Allocator;
        /** @brief 一字节读取缓冲。 */
        std::array<std::byte, 1> Buffer{};
        /** @brief 对端发送的一字节载荷。 */
        std::array<std::byte, 1> Payload{std::byte{0x5A}};
        /** @brief 场景主体捕获的异常。 */
        std::exception_ptr Failure;
        /** @brief 读取完成回调捕获的异常。 */
        std::exception_ptr CallbackFailure;
        /** @brief 场景完成处理器收到的意外异常。 */
        std::exception_ptr UnexpectedFailure;
        /** @brief 取消期限计时器时捕获的异常。 */
        std::exception_ptr DeadlineCancelException;
        /** @brief 期限或唤醒通道操作捕获的异常。 */
        std::exception_ptr DeadlineWakeException;
        /** @brief 读取回调报告的错误码。 */
        boost::system::error_code ReadError;
        /** @brief 读取回调报告的字节数。 */
        std::size_t ReadBytes{0};
        /** @brief 对端写入报告的字节数。 */
        std::size_t WrittenBytes{0};
        /** @brief 读取完成回调次数。 */
        std::size_t CompletionCount{0};
        /** @brief 事件循环运行前的完成回调次数。 */
        std::size_t CompletionsBeforeRun{0};
        /** @brief 提交读取后尚未归还的分配次数。 */
        std::size_t OutstandingAfterSubmit{0};
        /** @brief 场景运行前存储中的待退休资源数。 */
        std::size_t StorageBefore{0};
        /** @brief 是否已成功提交读取。 */
        bool Submitted{false};
        /** @brief 提交后分配器状态是否仍存活。 */
        bool AllocatorAliveAfterSubmit{false};
        /** @brief 事件循环运行前读取是否仍活动。 */
        bool QueuedActiveBeforeRun{false};
        /** @brief 提交后取消槽是否已有处理器。 */
        bool CancellationSlotInstalled{false};
        /** @brief 所有读取完成回调是否都在用户串行域执行。 */
        bool OnUserExecutor{true};
        /** @brief 是否成功发送读取完成通知。 */
        bool WakeSent{false};
        /** @brief 两端 TLS 握手是否完成。 */
        bool HandshakeComplete{false};
        /** @brief 客户端是否验证通过对端证书。 */
        bool PeerVerified{false};
        /** @brief 场景期限是否触发。 */
        bool TimedOut{false};
        /** @brief 场景是否安全排空并执行完成处理。 */
        bool Finished{false};
    };

    Scenario::Scenario()
        : Storage(std::make_shared<Prism::Executor::CloseStore>()),
          Context(Prism::Executor::IoCtxOwner::Create(Storage)), Worker(Context->Io.get_executor()),
          User(Context->Io.get_executor()), ReadDone(Worker, 1), Deadline(Worker)
    {
        auto Sockets = Cost::ConnectLoopback(Worker);
        Server.Carrier = std::make_shared<Transport::Reliable>(std::move(Sockets.Server));
        Peer.Carrier = std::make_shared<Transport::Reliable>(std::move(Sockets.Peer));
        Server.Stream =
            std::make_shared<Transport::TlsStream>(Transport::Connector(Server.Carrier), Contexts.Server);
        Peer.Stream =
            std::make_shared<Transport::TlsStream>(Transport::Connector(Peer.Carrier), Contexts.Client);
        if (SSL_set1_host(Peer.Stream->native_handle(), "localhost") != 1)
            throw std::runtime_error("could not set TLS peer hostname");
        StorageBefore = Storage->Pending();
    }

    auto Scenario::StartRead()
        -> void
    {
        auto Owner = std::make_shared<AllocatorState>(Trace);
        Allocator = Owner;
        Server.Stream->async_read_some(
            Net::buffer(Buffer),
            Net::bind_allocator(
                TrackingAllocator<std::byte>(Owner),
                Net::bind_cancellation_slot(
                    Cancellation.slot(),
                    Net::bind_executor(
                        User, [Self = shared_from_this()](boost::system::error_code Error, std::size_t Bytes)
                        { Self->ReadCompleted(Error, Bytes); }))));
        Submitted = true;
        Owner.reset();
        OutstandingAfterSubmit = Trace->Outstanding.load();
        AllocatorAliveAfterSubmit = !Allocator.expired();
    }

    auto Scenario::ReadCompleted(boost::system::error_code Error, const std::size_t Bytes)
        -> void
    {
        ++CompletionCount;
        OnUserExecutor = OnUserExecutor && User.running_in_this_thread();
        ReadError = Error;
        ReadBytes = Bytes;
        try
        {
            WakeSent = ReadDone.try_send(boost::system::error_code{});
            if (!WakeSent)
                ReadDone.close();
        }
        catch (...)
        {
            CallbackFailure = std::current_exception();
            try
            {
                ReadDone.close();
            }
            catch (...)
            {
                DeadlineWakeException = std::current_exception();
            }
        }
    }

    /**
     * @brief 至多一次请求关闭端点载体并保存结果或异常。
     * @param[in,out] Value 接收关闭结果的端点。
     */
    auto CloseEndpoint(Endpoint& Value) noexcept
        -> void
    {
        if (Value.CloseAttempted)
            return;
        Value.CloseAttempted = true;
        try
        {
            Value.Close = Value.Carrier->Close();
        }
        catch (...)
        {
            Value.CloseException = std::current_exception();
        }
    }

    auto Scenario::CloseBoth() noexcept
        -> void
    {
        CloseEndpoint(Server);
        CloseEndpoint(Peer);
    }

    auto Scenario::StartDeadline()
        -> void
    {
        Deadline.expires_after(std::chrono::seconds(15));
        Deadline.async_wait([Self = shared_from_this()](const boost::system::error_code Error)
                            { Self->DeadlineCompleted(Error); });
    }

    auto Scenario::DeadlineCompleted(const boost::system::error_code Error)
        -> void
    {
        if (Error == Net::error::operation_aborted)
            return;
        if (Error)
        {
            try
            {
                throw boost::system::system_error(Error);
            }
            catch (...)
            {
                DeadlineWakeException = std::current_exception();
            }
        }
        TimedOut = true;
        CloseBoth();
        try
        {
            ReadDone.close();
        }
        catch (...)
        {
            if (!DeadlineWakeException)
                DeadlineWakeException = std::current_exception();
        }
    }

    /**
     * @brief 检查端点的 TLS、载体及 socket 退休状态。
     * @param Value 待检查的端点结果。
     * @return 两项排空成功、两项活动退休且 socket 已关闭时为 true，否则为 false。
     */
    [[nodiscard]] auto IsDrained(const Endpoint& Value) noexcept
        -> bool
    {
        return Value.TlsDrain && Value.TlsDrain->has_value() && Value.TlsRetired && Value.CarrierDrain &&
            Value.CarrierDrain->has_value() && Value.CarrierRetired && Value.SocketClosed;
    }

    auto Scenario::SafelyDrained() const noexcept
        -> bool
    {
        return IsDrained(Server) && IsDrained(Peer);
    }

    /**
     * @brief 等待一端 TLS 活动排空，并记录结果、退休状态和异常。
     * @param Value 借用的端点状态，须保持有效直至任务完成。
     * @return 等待排空尝试完成；异常保存到端点状态。
     */
    auto DrainTls(Endpoint& Value)
        -> Net::awaitable<void>
    {
        try
        {
            const auto Activity = Value.Stream->Activity();
            Value.TlsDrain = co_await Activity->Drain();
            Value.TlsRetired = Activity->IsRetired();
        }
        catch (...)
        {
            Value.TlsDrainException = std::current_exception();
        }
    }

    /**
     * @brief 等待一端 carrier 活动排空，并记录结果、退休状态和异常。
     * @param Value 借用的端点状态，须保持有效直至任务完成。
     * @return 等待排空尝试完成并检查 socket；异常保存到端点状态。
     */
    auto DrainCarrier(Endpoint& Value)
        -> Net::awaitable<void>
    {
        try
        {
            const auto Activity = Value.Carrier->Activity();
            Value.CarrierDrain = co_await Activity->Drain();
            Value.CarrierRetired = Activity->IsRetired();
            Value.SocketClosed = !Value.Carrier->IsOpen();
        }
        catch (...)
        {
            Value.CarrierDrainException = std::current_exception();
        }
    }

    /**
     * @brief 完成双端 TLS 握手并验证一次成功读取。
     * @param State 异步过程持有的非空场景状态。
     * @return 等待握手、写入和读取通知；失败通过协程抛出异常。
     */
    auto RunSuccessfulRead(std::shared_ptr<Scenario> State)
        -> Net::awaitable<void>
    {
        co_await (State->Server.Stream->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                  State->Peer.Stream->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
        auto* Server = State->Server.Stream->native_handle();
        auto* Client = State->Peer.Stream->native_handle();
        State->HandshakeComplete = SSL_is_init_finished(Server) == 1 && SSL_is_init_finished(Client) == 1;
        State->PeerVerified = SSL_get_verify_result(Client) == X509_V_OK;
        if (!State->HandshakeComplete || !State->PeerVerified)
            throw std::runtime_error("TLS handshake or peer verification failed");
        State->StartRead();
        State->WrittenBytes =
            co_await State->Peer.Stream->async_write_some(Net::buffer(State->Payload), Net::use_awaitable);
        co_await State->ReadDone.async_receive(Net::use_awaitable);
    }

    /**
     * @brief 执行读取场景并按结果关闭和排空两端。
     * @param State 异步过程持有的非空场景状态。
     * @param Kind 选择排队取消或成功读取。
     * @return 等待主体及两端排空尝试结束，主体异常保存到场景状态。
     */
    auto RunScenario(std::shared_ptr<Scenario> State, const ScenarioKind Kind)
        -> Net::awaitable<void>
    {
        try
        {
            if (State->Failure)
                std::rethrow_exception(State->Failure);
            if (Kind == ScenarioKind::QueuedCancellation)
                co_await State->ReadDone.async_receive(Net::use_awaitable);
            else
                co_await RunSuccessfulRead(State);
        }
        catch (...)
        {
            State->Failure = std::current_exception();
        }
        if (!State->Failure && !State->TimedOut)
        {
            co_await (DrainTls(State->Server) && DrainTls(State->Peer));
            State->CloseBoth();
            co_await (DrainCarrier(State->Server) && DrainCarrier(State->Peer));
            co_return;
        }
        State->CloseBoth();
        co_await (DrainTls(State->Server) && DrainTls(State->Peer) && DrainCarrier(State->Server) &&
                  DrainCarrier(State->Peer));
    }

    /**
     * @brief 断言控制结果存在且成功。
     * @param Name 用于断言输出的操作名称。
     * @param Result 待检查的可选控制结果。
     */
    auto ExpectControlResult(const char* Name, const std::optional<Prism::IoCarrier::ControlResult>& Result)
        -> void
    {
        if (!Result)
        {
            ADD_FAILURE() << Name << " was not returned";
            return;
        }
        if (!Result->has_value())
        {
            const auto& Failure = Result->error();
            ADD_FAILURE() << Name << " failed: code=" << static_cast<unsigned>(Failure.Code)
                          << ", native=" << Failure.Native.category().name() << ":" << Failure.Native.value();
        }
    }

    /**
     * @brief 将异常指针转换为诊断文本。
     * @param Error 待检查的异常，可为空。
     * @return 空指针返回空串；标准异常返回其说明，其他异常返回固定文本。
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

    /**
     * @brief 断言端点关闭、排空、退休和 socket 状态。
     * @param Name 用于断言上下文的端点名称。
     * @param Value 待检查的端点状态。
     */
    auto ExpectEndpoint(const char* Name, const Endpoint& Value)
        -> void
    {
        SCOPED_TRACE(Name);
        EXPECT_TRUE(Value.CloseAttempted);
        EXPECT_FALSE(Value.CloseException) << ExceptionText(Value.CloseException);
        EXPECT_FALSE(Value.TlsDrainException) << ExceptionText(Value.TlsDrainException);
        EXPECT_FALSE(Value.CarrierDrainException) << ExceptionText(Value.CarrierDrainException);
        ExpectControlResult("Close", Value.Close);
        ExpectControlResult("TLS Drain", Value.TlsDrain);
        ExpectControlResult("carrier Drain", Value.CarrierDrain);
        EXPECT_TRUE(Value.TlsRetired);
        EXPECT_TRUE(Value.CarrierRetired);
        EXPECT_TRUE(Value.SocketClosed);
    }

    /**
     * @brief 根据排空结果完成场景；无法证实退休时保留工作守卫。
     * @param State 完成处理器持有的场景状态。
     * @param Error 场景协程交付的异常。
     * @param[in,out] Guard 安全排空后释放的借用工作守卫。
     */
    auto ScenarioFinished(std::shared_ptr<Scenario> State, std::exception_ptr Error, WorkGuard& Guard)
        -> void
    {
        State->UnexpectedFailure = std::move(Error);
        if (State->UnexpectedFailure || !State->SafelyDrained())
        {
            State->CloseBoth();
            ADD_FAILURE() << "scenario failed before both endpoints were safely drained: "
                          << ExceptionText(State->UnexpectedFailure);
            ExpectEndpoint("server", State->Server);
            ExpectEndpoint("peer", State->Peer);
            return;
        }
        State->Finished = true;
        try
        {
            (void)State->Deadline.cancel();
        }
        catch (...)
        {
            State->DeadlineCancelException = std::current_exception();
        }
        Guard.reset();
    }

    /**
     * @brief 在事件循环运行前提交读取并发出取消。
     * @param State 接收提交状态或异常的共享场景。
     */
    auto StartQueuedCancellation(const std::shared_ptr<Scenario>& State)
        -> void
    {
        try
        {
            State->StartRead();
            State->QueuedActiveBeforeRun = !State->Server.Stream->IsIdle();
            State->CancellationSlotInstalled = State->Cancellation.slot().has_handler();
            State->CompletionsBeforeRun = State->CompletionCount;
            State->Cancellation.emit(Net::cancellation_type::all);
        }
        catch (...)
        {
            State->Failure = std::current_exception();
        }
    }

    /**
     * @brief 断言分配器回收、回调执行域和读取完成状态。
     * @param State 包含待检查观察值的场景。
     */
    auto ExpectTrace(const Scenario& State)
        -> void
    {
        EXPECT_TRUE(State.Submitted);
        EXPECT_GT(State.OutstandingAfterSubmit, 0U);
        EXPECT_TRUE(State.AllocatorAliveAfterSubmit);
        EXPECT_TRUE(State.Allocator.expired());
        EXPECT_GT(State.Trace->Allocations.load(), 0U);
        EXPECT_EQ(State.Trace->Allocations.load(), State.Trace->Deallocations.load());
        EXPECT_EQ(State.Trace->Outstanding.load(), 0U);
        EXPECT_EQ(State.Trace->StateDestructions.load(), 1U);
        EXPECT_FALSE(State.Trace->DestroyedWithOutstanding.load());
        EXPECT_EQ(State.CompletionCount, 1U);
        EXPECT_TRUE(State.OnUserExecutor);
        EXPECT_TRUE(State.WakeSent);
        EXPECT_FALSE(State.CallbackFailure) << ExceptionText(State.CallbackFailure);
    }

    /**
     * @brief 驱动指定读取场景并检查资源退休与分配器寿命。
     * @param Kind 选择排队取消或成功读取。
     */
    auto RunCase(const ScenarioKind Kind)
        -> void
    {
        const auto State = std::make_shared<Scenario>();
        WorkGuard Guard(State->Context->Io.get_executor());
        try
        {
            State->StartDeadline();
            Net::co_spawn(State->Worker, RunScenario(State, Kind), [State, &Guard](std::exception_ptr Error)
                          { ScenarioFinished(State, std::move(Error), Guard); });
            if (Kind == ScenarioKind::QueuedCancellation)
                StartQueuedCancellation(State);
            State->Context->Io.run();
        }
        catch (...)
        {
            ADD_FAILURE() << "executor escaped before cleanup: " << ExceptionText(std::current_exception());
            std::terminate();
        }

        EXPECT_TRUE(State->Finished);
        EXPECT_FALSE(State->TimedOut);
        EXPECT_FALSE(State->Failure) << ExceptionText(State->Failure);
        EXPECT_FALSE(State->UnexpectedFailure) << ExceptionText(State->UnexpectedFailure);
        EXPECT_FALSE(State->DeadlineCancelException) << ExceptionText(State->DeadlineCancelException);
        EXPECT_FALSE(State->DeadlineWakeException) << ExceptionText(State->DeadlineWakeException);
        EXPECT_NE(State->Worker, State->User);
        ExpectEndpoint("server", State->Server);
        ExpectEndpoint("peer", State->Peer);
        ExpectTrace(*State);
        State->Storage->Collect();
        EXPECT_EQ(State->Storage->Pending(), State->StorageBefore);
        if (Kind == ScenarioKind::QueuedCancellation)
        {
            EXPECT_TRUE(State->QueuedActiveBeforeRun);
            EXPECT_TRUE(State->CancellationSlotInstalled);
            EXPECT_EQ(State->CompletionsBeforeRun, 0U);
            EXPECT_EQ(State->ReadError, boost::system::error_code(Net::error::operation_aborted));
            EXPECT_EQ(State->ReadBytes, 0U);
        }
        else
        {
            EXPECT_TRUE(State->HandshakeComplete);
            EXPECT_TRUE(State->PeerVerified);
            EXPECT_EQ(State->WrittenBytes, State->Payload.size());
            EXPECT_FALSE(State->ReadError);
            EXPECT_EQ(State->ReadBytes, State->Payload.size());
            EXPECT_EQ(State->Buffer, State->Payload);
        }
    }
} // namespace
