/**
 * @file ListenHelp.hpp
 * @brief TcpListen 测试共用的 worker、身份和 admission 辅助。
 * @details 包含身份捕获与异步关闭辅助。
 */
#pragma once

#include <Prism/Net/Services/DialEgress.hpp>
#include <gtest/gtest.h>
#include <TestSupport/Fixtures/StreamFact.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>
#include <Prism/Runtime/Process.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/WorkGroup.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

#include <utility>

namespace
{

    namespace Net = boost::asio;
    /** @brief 监听器测试使用的 TCP 协议类型。 */
    using Tcp = Net::ip::tcp;
    /** @brief 通知 listener 测试操作的并发通道类型。 */
    using ListenerTestEvents = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /** @brief 独立操作的结果槽及完成通知。 */
    struct ListenerOperationCompletion final
    {
        /**
         * @brief 创建一次独立操作的完成槽。
         * @param Executor 完成通知通道使用的执行器。
         */
        explicit ListenerOperationCompletion(Net::any_io_executor Executor)
            : Completed(std::move(Executor), 1)
        {
        }

        /** @brief 通知等待方操作已完成的通道。 */
        ListenerTestEvents Completed;
        /** @brief 操作完成后保存的结果，未完成时为空。 */
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
    };

    /** @brief 有界等待观察到的操作结果。 */
    struct ListenerOperationOutcome final
    {
        /** @brief 是否因期限到达或通知接收失败而提前返回。 */
        bool TimedOut{false};
        /** @brief 操作结果；提前返回时为 Timeout。 */
        std::expected<void, Prism::Fault::Failure> Result;
    };

    /**
     * @brief 保存操作结果并尝试通知等待方。
     * @param[in,out] Completion 接收结果和通知的共享状态。
     * @param Exception 操作抛出的异常；非空时保存 GenericError。
     * @param Result 操作未抛异常时保存的结果。
     */
    auto CompleteListenerOperation(const std::shared_ptr<ListenerOperationCompletion>& Completion,
                                   std::exception_ptr Exception,
                                   std::expected<void, Prism::Fault::Failure> Result)
        -> void
    {
        if (Exception)
        {
            Completion->Result.emplace(
                std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::GenericError}));
        }
        else
        {
            Completion->Result.emplace(std::move(Result));
        }
        (void)Completion->Completed.try_send(boost::system::error_code{});
    }

    /** @brief 保存关闭请求结果和载体排空操作。 */
    struct ListenerTransmissionCloseAttempt final
    {
        /** @brief 关闭请求的即时结果。 */
        Prism::IoCarrier::ControlResult Request;
        /** @brief 排空操作的共享状态；未启动时为空。 */
        std::shared_ptr<ListenerOperationCompletion> Completion;
    };

    /**
     * @brief 等待 listener 测试事件。
     * @param Events 借用的通知通道，须存活至等待结束。
     * @return 接收成功时返回 true，接收出错时返回 false。
     */
    auto ReceiveListenerTestEvent(ListenerTestEvents& Events)
        -> Net::awaitable<bool>
    {
        boost::system::error_code Error;
        co_await Events.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        co_return !Error;
    }

    /**
     * @brief 等待 listener 测试看门狗到期。
     * @param Watchdog 借用的定时器，须存活至等待结束。
     * @return 定时器正常完成时返回 true；等待失败时抛出异常。
     */
    auto ExpireListenerTestWatchdog(Net::steady_timer& Watchdog)
        -> Net::awaitable<bool>
    {
        co_await Watchdog.async_wait(Net::use_awaitable);
        co_return true;
    }

    /**
     * @brief 启动独立操作并保存其完成结果。
     * @param IoContext 驱动操作和通知的事件循环，须保持至完成回调退出。
     * @param Operation 移交的关闭或排空操作；其借用资源须保持至操作实际结束。
     * @return 操作结果和通知的共享状态；异常映射为 GenericError。
     */
    [[nodiscard]] auto
    StartListenerOperation(Net::io_context& IoContext,
                           Net::awaitable<std::expected<void, Prism::Fault::Failure>> Operation)
        -> std::shared_ptr<ListenerOperationCompletion>
    {
        const auto Completion = std::make_shared<ListenerOperationCompletion>(IoContext.get_executor());
        Net::co_spawn(
            IoContext.get_executor(), std::move(Operation),
            [Completion](std::exception_ptr Exception, std::expected<void, Prism::Fault::Failure> Result)
            { CompleteListenerOperation(Completion, std::move(Exception), std::move(Result)); });
        return Completion;
    }

    /**
     * @brief 有界等待独立操作的完成结果。
     * @param IoContext 驱动看门狗的事件循环，须存活至等待结束。
     * @param Completion 借用的非空共享状态引用，须存活至等待结束。
     * @param Timeout 最长等待时长。
     * @return 等待结束时交付操作结果；期限到达或接收失败时交付超时结果。
     * @note 提前返回不取消正在运行的操作。
     */
    auto WaitForListenerOperationGuarded(Net::io_context& IoContext,
                                         const std::shared_ptr<ListenerOperationCompletion>& Completion,
                                         std::chrono::steady_clock::duration Timeout)
        -> Net::awaitable<ListenerOperationOutcome>
    {
        if (Completion->Result)
        {
            co_return ListenerOperationOutcome{false, *Completion->Result};
        }
        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Watchdog(IoContext);
        Watchdog.expires_after(Timeout);
        const auto Wait = co_await (ReceiveListenerTestEvent(Completion->Completed) ||
                                    ExpireListenerTestWatchdog(Watchdog));
        if (Wait.index() != 0U || !std::get<0>(Wait))
        {
            co_return ListenerOperationOutcome{
                true, std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout})};
        }
        co_return ListenerOperationOutcome{false, *Completion->Result};
    }

    /**
     * @brief 请求关闭传输并启动载体排空操作。
     * @param IoContext 驱动排空操作的事件循环。
     * @param Client 待关闭的传输；为空时不启动操作，非空时 Activity 须非空。
     * @return 关闭请求结果及排空状态；空传输返回 InvalidArgument 和空状态。
     * @note 调用方须另行保活所用 Activity 直至实际排空结束；有界等待超时不表示结束。
     */
    [[nodiscard]] auto StartListenerTransmissionClose(Net::io_context& IoContext,
                                                      const Prism::SharedIoCarrier& Client)
        -> ListenerTransmissionCloseAttempt
    {
        if (!Client)
        {
            return {std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument}), {}};
        }
        auto Request = Client->Close();
        auto Activity = Client->Activity();
        return {std::move(Request), StartListenerOperation(IoContext, Activity->Drain())};
    }

    /**
     * @brief 有界等待传输的载体排空结果。
     * @param IoContext 驱动看门狗的事件循环，须存活至等待结束。
     * @param Attempt 借用的关闭尝试，须存活至等待结束。
     * @param Timeout 最长等待时长。
     * @return 关闭请求成功且排空在期限内成功时返回 true，否则返回 false。
     */
    auto WaitForListenerTransmissionCloseGuarded(Net::io_context& IoContext,
                                                 const ListenerTransmissionCloseAttempt& Attempt,
                                                 std::chrono::steady_clock::duration Timeout)
        -> Net::awaitable<bool>
    {
        if (!Attempt.Completion)
        {
            co_return false;
        }
        const auto Outcome = co_await WaitForListenerOperationGuarded(IoContext, Attempt.Completion, Timeout);
        co_return static_cast<bool>(Attempt.Request) && !Outcome.TimedOut &&
            static_cast<bool>(Outcome.Result);
    }

    // 公共样板（RunCoro/echo 上游见 <TestSupport/Fixtures/RunHelp.hpp>）
    using Prism::Testing::TcpEchoServer;
    using Prism::Testing::RunCoro;

    /**
     * @brief 获取指定 worker 的真实字节池。
     * @param Workers 借用的 worker 组；为空时抛出逻辑错误。
     * @param WorkerIndex 从零开始的 worker 下标。
     * @return 指定 worker 的共享字节池；worker 或字节池缺失时抛出逻辑错误。
     */
    [[nodiscard]] auto RequireWorkerBytePool(Prism::Runtime::WorkGroup* Workers,
                                             const std::size_t WorkerIndex)
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        if (!Workers)
        {
            throw std::logic_error("listener test has no worker group for its Session");
        }
        const auto Id = Prism::WorkerId{static_cast<std::uint64_t>(WorkerIndex) + 1U};
        auto* Worker = Workers->Find(Id);
        if (!Worker || !Worker->Resources().Bytes)
        {
            throw std::logic_error("listener Session requires the selected worker's real byte pool");
        }
        return Worker->Resources().Bytes;
    }

    /**
     * @brief 创建使用指定 worker 字节池的会话选项。
     * @param Workers 借用的 worker 组。
     * @param WorkerIndex 从零开始的 worker 下标。
     * @return 会话选项；worker 组、worker 或字节池缺失时抛出逻辑错误。
     */
    [[nodiscard]] auto MakeListenerWorkerSessionOptions(Prism::Runtime::WorkGroup* Workers,
                                                        const std::size_t WorkerIndex)
        -> Prism::Runtime::SessionOptions
    {
        Prism::Runtime::SessionOptions Options;
        Options.Services->Bytes = RequireWorkerBytePool(Workers, WorkerIndex);
        return Options;
    }

    /** @brief 在独立线程运行借用的 worker 组，并在析构时停止和等待线程。 */
    class WorkerGroupRunner final
    {
    public:
        /**
         * @brief 为组中存在的 worker 启动线程。
         * @param GroupValue 借用的 worker 组，须存活至本对象析构完成。
         */
        explicit WorkerGroupRunner(Prism::Runtime::WorkGroup& GroupValue) : Group_(&GroupValue)
        {
            Threads_.reserve(Group_->Size());
            for (std::size_t Index = 0; Index < Group_->Size(); ++Index)
            {
                auto* WorkerValue = Group_->Find(Prism::WorkerId{static_cast<std::uint64_t>(Index + 1)});
                if (WorkerValue)
                {
                    Threads_.emplace_back([WorkerValue] { WorkerValue->Run(); });
                }
            }
        }

        /**
         * @brief 停止 worker 组并连接可连接的线程。
         */
        ~WorkerGroupRunner() noexcept
        {
            Group_->Stop();
            for (auto& Thread : Threads_)
            {
                if (Thread.joinable())
                {
                    Thread.join();
                }
            }
        }

        /**
         * @brief 禁止复制线程运行器。
         * @param 1 被禁止复制的运行器。
         */
        WorkerGroupRunner(const WorkerGroupRunner&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的运行器。
         * @return 此操作已禁用。
         */
        auto operator=(const WorkerGroupRunner&)
            -> WorkerGroupRunner& = delete;

    private:
        /** @brief 借用的工作线程组。 */
        Prism::Runtime::WorkGroup* Group_;
        /** @brief 负责运行各 worker 的线程。 */
        std::vector<std::thread> Threads_;
    };

    /**
     * @brief 构造 SOCKS5 无认证 greeting。
     * @return 包含三个字节的 greeting。
     */
    auto Socks5Greeting()
        -> std::string
    {
        return std::string("\x05\x01\x00", 3);
    }

    /** @brief 接收会话身份测试事件的并发通道类型。 */
    using SessionIdentityEvents = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /** @brief 记录两个监听器捕获的会话标识与对端地址。 */
    struct SessionIdentityCapture final
    {
        /** @brief 两个监听器捕获的会话编号。 */
        std::array<std::atomic<std::uint64_t>, 2> Values{};
        /** @brief 各监听器是否已发布对端地址。 */
        std::array<std::atomic<bool>, 2> PeerIpCaptured{};
        /** @brief 各监听器捕获的对端地址文本。 */
        std::array<std::string, 2> PeerIps{};
    };

    /** @brief 记录双监听器会话身份探测的连接和事件结果。 */
    struct SessionIdentityProbeResult final
    {
        /** @brief 第一个监听器的启动结果。 */
        Prism::Fault::Code FirstStart{Prism::Fault::Code::GenericError};
        /** @brief 第二个监听器的启动结果。 */
        Prism::Fault::Code SecondStart{Prism::Fault::Code::GenericError};
        /** @brief 首个客户端是否连接成功。 */
        bool FirstConnected{false};
        /** @brief 第二个客户端是否连接成功。 */
        bool SecondConnected{false};
        /** @brief 两个客户端是否完整写入 greeting。 */
        bool GreetingsWritten{false};
        /** @brief 已收到的身份捕获通知数。 */
        std::size_t EventsReceived{0};
    };

    /** @brief 持有双监听器会话身份探测所需的资源。 */
    struct SessionIdentityProbeRequest final
    {
        /** @brief 拨号使用的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 首个待启动的监听器。 */
        std::shared_ptr<Prism::Runtime::TcpListen> First;
        /** @brief 第二个待启动的监听器。 */
        std::shared_ptr<Prism::Runtime::TcpListen> Second;
        /** @brief 接收身份捕获通知的通道。 */
        std::shared_ptr<SessionIdentityEvents> Events;
        /** @brief 接收探测结果的共享状态。 */
        std::shared_ptr<SessionIdentityProbeResult> Result;
    };

    /** @brief 持有一次会话身份捕获所需的入站载体和元数据。 */
    struct SessionIdentityAcceptRequest final
    {
        /** @brief 发送捕获通知的通道。 */
        std::shared_ptr<SessionIdentityEvents> Events;
        /** @brief 接收身份和地址的共享状态。 */
        std::shared_ptr<SessionIdentityCapture> Captured;
        /** @brief 监听器在捕获数组中的下标。 */
        std::size_t ListenerIndex{0};
        /** @brief 本次接入移交的入站载体。 */
        Prism::SharedIoCarrier Inbound;
        /** @brief 包含对端地址与任务身份的元数据。 */
        Prism::Contract::ReqMeta Metadata;
    };

    /**
     * @brief 记录入站会话身份和对端地址并发送通知。
     * @param Request 按值接收的资源；监听器下标须在捕获数组内。
     * @return 记录完成后返回 ProtocolError。
     */
    auto AcceptSessionIdentity(SessionIdentityAcceptRequest Request)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::StreamDataPlane{std::move(Request.Inbound)};
        Request.Captured->PeerIps[Request.ListenerIndex] = Request.Metadata.SourceIp;
        Request.Captured->PeerIpCaptured[Request.ListenerIndex].store(true, std::memory_order_release);
        Request.Captured->Values[Request.ListenerIndex].store(Request.Metadata.TaskIdentity.SessionId.Value(),
                                                              std::memory_order_release);
        (void)Request.Events->try_send(boost::system::error_code{});
        co_return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::ProtocolError));
    }

    /** @brief 为会话身份捕获测试创建入站会话。 */
    struct SessionIdentityFactory final
    {
        /** @brief 接收捕获完成通知的通道。 */
        std::shared_ptr<SessionIdentityEvents> Events;
        /** @brief 接收身份和地址的共享状态。 */
        std::shared_ptr<SessionIdentityCapture> Captured;
        /** @brief 本监听器在捕获数组中的下标。 */
        std::size_t ListenerIndex{0};
        /** @brief 借用的 worker 组，须覆盖会话选项创建。 */
        Prism::Runtime::WorkGroup* Workers{nullptr};

        /**
         * @brief 按准入信息创建身份捕获会话。
         * @param Admission 按值接收的 worker、代次和来源地址。
         * @return 成功返回共享会话；缺少 worker 或代次时返回 Blocked。
         * @note worker 或字节池缺失时可能抛出逻辑错误。
         */
        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> Prism::Runtime::SessionAdmissionResult
        {
            if (!Admission.Worker || !Admission.Generation)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            Prism::Runtime::SessionOptions Options;
            Options.SourceIp = std::move(Admission.SourceIp);
            Options.Services->Generation = Admission.Generation;
            Options.Services->Bytes =
                RequireWorkerBytePool(Workers, static_cast<std::size_t>(Admission.Worker.Value() - 1U));
            Options.Services->AcceptProtocol = std::make_shared<Prism::Testing::StreamFact>(
                [Events = Events, Captured = Captured,
                 ListenerIndex = ListenerIndex](Prism::Contract::StreamAcceptInput Input)
                {
                    return AcceptSessionIdentity(SessionIdentityAcceptRequest{Events, Captured, ListenerIndex,
                                                                              std::move(Input.Inbound),
                                                                              std::move(Input.Metadata)});
                });
            return std::make_shared<Prism::Runtime::Session>(std::move(Options));
        }
    };

    /**
     * @brief 启动两个监听器并探测各自捕获的会话身份。
     * @param Request 按值接收的监听器、通知和结果状态。
     * @return 等待探测及已启动监听器的正常关闭流程结束；异步异常可传播。
     * @note 未成功启动或连接时按对应分支提前结束。
     */
    auto RunSessionIdentityProbe(SessionIdentityProbeRequest Request)
        -> Net::awaitable<void>
    {
        auto& Result = *Request.Result;
        Result.FirstStart = co_await Request.First->Start(Tcp::endpoint(Tcp::v4(), 0));
        if (Result.FirstStart != Prism::Fault::Code::Success)
        {
            co_return;
        }
        Result.SecondStart = co_await Request.Second->Start(Tcp::endpoint(Tcp::v4(), 0));
        if (Result.SecondStart != Prism::Fault::Code::Success)
        {
            co_await Request.First->Shutdown();
            co_return;
        }

        Prism::Network::DialEgress Dialer({Request.Executor, {}, std::chrono::seconds(10)});
        std::error_code FirstError;
        auto FirstDialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Request.First->LocalEndpoint().port()});
        Prism::SharedIoCarrier FirstClient;
        if (FirstDialed)
        {
            FirstClient = std::move(*FirstDialed);
            FirstError.clear();
        }
        else
        {
            FirstError = Prism::Fault::ToNative(FirstDialed.error());
        }
        Result.FirstConnected = !FirstError && static_cast<bool>(FirstClient);
        if (!Result.FirstConnected)
        {
            co_await Request.First->Shutdown();
            co_await Request.Second->Shutdown();
            co_return;
        }

        std::error_code SecondError;
        auto SecondDialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Request.Second->LocalEndpoint().port()});
        Prism::SharedIoCarrier SecondClient;
        if (SecondDialed)
        {
            SecondClient = std::move(*SecondDialed);
            SecondError.clear();
        }
        else
        {
            SecondError = Prism::Fault::ToNative(SecondDialed.error());
        }
        Result.SecondConnected = !SecondError && static_cast<bool>(SecondClient);
        if (!Result.SecondConnected)
        {
            (void)FirstClient->Close();
            co_await Request.First->Shutdown();
            co_await Request.Second->Shutdown();
            co_return;
        }

        const auto Greeting = Socks5Greeting();
        const auto Bytes =
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Greeting.data()), Greeting.size());
        std::error_code FirstWriteError;
        const auto FirstWrite = co_await FirstClient->WriteSome(Bytes);
        FirstWriteError = Prism::Fault::ToNative(FirstWrite.Failure);
        const auto FirstWritten = FirstWrite.Bytes;
        std::error_code SecondWriteError;
        const auto SecondWrite = co_await SecondClient->WriteSome(Bytes);
        SecondWriteError = Prism::Fault::ToNative(SecondWrite.Failure);
        const auto SecondWritten = SecondWrite.Bytes;
        Result.GreetingsWritten = !FirstWriteError && !SecondWriteError && FirstWritten == Greeting.size() &&
            SecondWritten == Greeting.size();
        if (!Result.GreetingsWritten)
        {
            (void)FirstClient->Close();
            (void)SecondClient->Close();
            co_await Request.First->Shutdown();
            co_await Request.Second->Shutdown();
            co_return;
        }

        co_await Request.Events->async_receive(Net::use_awaitable);
        ++Result.EventsReceived;
        co_await Request.Events->async_receive(Net::use_awaitable);
        ++Result.EventsReceived;
        (void)FirstClient->Close();
        (void)SecondClient->Close();
        co_await Request.First->Shutdown();
        co_await Request.Second->Shutdown();
    }

    /**
     * @brief 通知 admission 已进入，再等待入站读取并请求关闭。
     * @param Inbound 共享持有的非空入站传输。
     * @param Entered 接收入站通知的非空共享通道。
     * @return 读取结束并请求关闭后交付 Canceled 错误。
     */
    auto AwaitHeldAdmission(
        Prism::SharedIoCarrier Inbound,
        std::shared_ptr<Net::experimental::concurrent_channel<void(boost::system::error_code)>> Entered)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        (void)Entered->try_send(boost::system::error_code{});
        std::array<std::byte, 1> Byte{};
        std::error_code Error;
        const auto Read = co_await Inbound->ReadExact(Byte);
        Error = Prism::Fault::ToNative(Read.Failure);
        (void)Inbound->Close();
        co_return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::Canceled));
    }

} // namespace
