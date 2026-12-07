/** @file AdmitFix.hpp @brief AnyTLS 接入测试的 fixture、流量观察和出站载体。 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Account/Binding.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Host.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Admission.hpp>
#include <Prism/Protocols/Proxy/AnyTls/Frame.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>

#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <utility>
#include <vector>

namespace
{
    /** @brief Boost.Asio 网络类型别名。 */
    namespace Net = boost::asio;
    /** @brief 测试拨号器使用的 TCP 协议类型。 */
    using Tcp = Net::ip::tcp;

    /** @brief 记录 AnyTLS 接入、流量和根会话退休结果。 */
    struct Result
    {
        /** @brief 场景使用的账户绑定。 */
        std::shared_ptr<const Prism::Account::AccountBinding> Record;
        /** @brief 为根会话及测试数据报提供代次使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState{
            std::make_shared<Prism::Foundation::GenerationUseState>()};
        /** @brief 是否完成 AnyTLS 认证。 */
        bool Authenticated{false};
        /** @brief 首个请求是否到达预期处理点。 */
        bool First{false};
        /** @brief 第二个请求是否到达预期处理点。 */
        bool Second{false};
        /** @brief 是否观察到请求被拒绝。 */
        bool Rejected{false};
        /** @brief 是否观察到 FIN 后的处理结果。 */
        bool AfterFin{false};
        /** @brief 根会话运行是否已结束。 */
        bool RootDone{false};
        /** @brief 根会话返回时资源是否已经物理退休。 */
        bool RetiredAtRootReturn{false};
        /** @brief 根会话运行交付的结果。 */
        std::expected<void, Prism::Fault::Failure> RootStatus;
        /** @brief 测试拨号是否已进入等待阶段。 */
        bool DialStarted{false};
        /** @brief 等待阶段是否已退出。 */
        bool DialCompleted{false};
        /** @brief 等待阶段是否观察到取消。 */
        bool DialCanceled{false};
        /** @brief 等待拨号完成信号是否超时。 */
        bool DialCompletionTimedOut{false};
        /** @brief 总体看门狗是否超时。 */
        bool WatchdogTimedOut{false};
        /** @brief 已发起的拨号次数。 */
        std::size_t Dials{0};
        /** @brief 首个请求阶段的活动流数。 */
        std::size_t ActiveFirst{0};
        /** @brief 拒绝请求后观察到的活动流数。 */
        std::size_t ActiveAfterRejected{0};
        /** @brief 已记录的完成类流量事件数。 */
        std::size_t Reports{0};
        /** @brief 字节流量观察回调次数。 */
        std::size_t ByteReports{0};
        /** @brief 完成类流量观察回调次数。 */
        std::size_t CompletedReports{0};
        /** @brief 被观察回调捕获的异常次数。 */
        std::size_t ObservationFailures{0};
        /** @brief 出站载体关闭尝试次数。 */
        std::size_t CloseAttempts{0};
        /** @brief 注入的出站载体关闭失败次数。 */
        std::size_t CloseFailures{0};
        /** @brief 已观察的上行字节数。 */
        std::size_t Up{0};
        /** @brief 已观察的下行字节数。 */
        std::size_t Down{0};
        /** @brief 退休重试前关闭存储中的待处理项数。 */
        std::size_t StoragePendingBeforeRetry{0};
        /** @brief 退休重试后关闭存储中的待处理项数。 */
        std::size_t StoragePendingAfterRetry{0};
        /** @brief 已完成的退休重试轮数。 */
        std::size_t RetryPasses{0};
        /** @brief 退休重试前仍活动的子流数。 */
        std::size_t ActiveStreamsBeforeRetry{0};
        /** @brief 嵌套根会话存活时持有的代次使用数。 */
        std::size_t UsesWithNestedRoot{0};
        /** @brief 根会话返回时仍持有的代次使用数。 */
        std::size_t UsesAtRootReturn{0};
        /** @brief 是否观察到出站载体关闭失败。 */
        bool OutboundCloseFailureObserved{false};
        /** @brief 是否观察到出站活动排空失败。 */
        bool OutboundActivityFailureObserved{false};
        /** @brief 是否在重试前观察到出站活动已退休。 */
        bool OutboundActivityRetiredBeforeRetry{false};
        /** @brief 是否在重试前仍保留出站载体。 */
        bool OutboundRetainedBeforeRetry{false};
        /** @brief 测试驱动协程捕获的异常。 */
        std::exception_ptr Failure;
        /** @brief 弱引用根会话，用于检查其生命周期。 */
        std::weak_ptr<Prism::Contract::MuxSession> WeakRoot;
        /** @brief 弱引用出站载体，用于检查其保留和释放。 */
        std::weak_ptr<Prism::IoTransport> WeakOutbound;
    };

    /** @brief 选择 AnyTLS 接入测试的故障与嵌套场景。 */
    struct ScenarioOptions final
    {
        /** @brief 是否创建同级子流场景。 */
        bool Siblings{false};
        /** @brief 是否创建嵌套根会话场景。 */
        bool Nested{false};
        /** @brief 流量观察器是否注入异常。 */
        bool ThrowTraffic{false};
        /** @brief 是否重复请求关闭。 */
        bool CloseTwice{false};
        /** @brief 是否注入一次出站关闭失败。 */
        bool CloseFailure{false};
    };

    /** @brief 持有 AnyTLS 场景的传输、监听器和完成信号。 */
    struct Fixture final : Result
    {
        /**
         * @brief 创建本地监听器、内存流和拨号同步通道。
         * @param Ex 供夹具网络对象使用的执行器。
         */
        explicit Fixture(Net::any_io_executor Ex)
            : Acceptor(Ex, Tcp::endpoint(Tcp::v4(), 0)), Deadline(Ex), Finished(Ex, 8)
        {
            auto [C, S] = Prism::MakeMemoryPair(Ex);
            Client = std::make_shared<Prism::MemStream>(std::move(C));
            ClientFrames = std::make_unique<Prism::Anytls::FrameReader>(Client);
            Server = std::make_shared<Prism::MemStream>(std::move(S));
            DialStartedSignal =
                std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Ex, 1);
            DialRelease =
                std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Ex, 1);
            DialCompletedSignal =
                std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(Ex, 1);
        }

        /**
         * @brief 请求关闭会话与传输，并关闭监听器、目标 socket 和通知通道。
         */
        auto Stop()
            -> void
        {
            if (Owner)
            {
                Owner->Cancel();
                Owner->Close();
            }
            (void)Client->Close();
            if (Server)
                (void)Server->Close();
            boost::system::error_code Error;
            Acceptor.close(Error);
            Deadline.cancel();
            for (const auto& Socket : Targets)
                Socket->close(Error);
            DialStartedSignal->close();
            DialRelease->close();
            DialCompletedSignal->close();
        }

        /** @brief AnyTLS 服务端的临时 TCP 接收器。 */
        Tcp::acceptor Acceptor;
        /** @brief 控制测试拨号等待的期限计时器。 */
        Net::steady_timer Deadline;
        /** @brief 通知流量观察完成的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Finished;
        /** @brief 内存客户端流与服务端流的共享载体。 */
        /** @brief 客户端使用的内存流共享载体。 */
        Prism::SharedIoTransport Client;
        /** @brief 服务端使用的内存流共享载体。 */
        Prism::SharedIoTransport Server;
        /** @brief 从客户端流读取 AnyTLS 帧的 reader。 */
        std::unique_ptr<Prism::Anytls::FrameReader> ClientFrames;
        /** @brief 被测试的 AnyTLS 多路复用根会话。 */
        std::shared_ptr<Prism::Contract::MuxSession> Owner;
        /** @brief 测试拨号连接后创建并由夹具关闭的目标 socket。 */
        std::vector<std::shared_ptr<Tcp::socket>> Targets;
        /** @brief 是否创建同级子流。 */
        bool Siblings{false};
        /** @brief 是否创建嵌套根会话。 */
        bool Nested{false};
        /** @brief 是否让拨号等待释放信号。 */
        bool HoldDial{false};
        /** @brief 是否让流量观察器抛出异常。 */
        bool ThrowTraffic{false};
        /** @brief 是否重复请求关闭。 */
        bool CloseTwice{false};
        /** @brief 是否让出站载体首次关闭报告失败。 */
        bool CloseFailure{false};
        /** @brief 通知拨号已开始等待的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> DialStartedSignal;
        /** @brief 释放受控拨号等待的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> DialRelease;
        /** @brief 通知拨号等待已完成的通道。 */
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> DialCompletedSignal;
    };

    /**
     * @brief 关闭底层载体后按场景注入一次关闭失败。
     * @note 仅在底层关闭成功且场景状态仍存活时记录关闭次数。
     */
    class FailingTransmission final : public Prism::IoTransport
    {
    public:
        /**
         * @brief 接管底层载体并关联可选的关闭故障状态。
         * @param Inner 非空的底层共享载体。
         * @param State 按弱引用观察关闭次数和故障配置的夹具。
         */
        FailingTransmission(Prism::SharedIoTransport Inner, std::weak_ptr<Fixture> State)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)), State_(std::move(State))
        {
        }

        /**
         * @brief 获取底层载体的执行器。
         * @return 底层载体的执行器副本。
         */
        auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        /**
         * @brief 借用底层载体。
         * @return 底层载体指针；包装器销毁后指针失效。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 借用只读底层载体。
         * @return 底层载体常量指针；包装器销毁后指针失效。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

        /**
         * @brief 向底层载体启动一次读取。
         * @param[out] Buffer 借用的接收区，须保持有效至完成回调开始执行。
         * @param Handler 接收底层读取结果的回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层载体启动一次写入。
         * @param Buffer 借用的发送区，须保持有效且不变至完成回调开始执行。
         * @param Handler 接收底层写入结果的回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写端半关闭操作转交给底层载体。
         * @param Handler 接收底层半关闭结果的回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 关闭底层载体并按配置注入首次关闭失败。
         * @return 底层关闭失败时返回其错误；注入失败时返回 IoError，否则成功。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            const auto InnerClose = Inner_->Close();
            if (!InnerClose)
                return std::unexpected(InnerClose.error());
            if (const auto State = State_.lock())
            {
                ++State->CloseAttempts;
                ++CloseCalls_;
                if (State->CloseFailure && CloseCalls_ == 1U)
                {
                    ++State->CloseFailures;
                    State->OutboundCloseFailureObserved = true;
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                }
            }
            return {};
        }

        /**
         * @brief 请求取消底层载体并忽略其结果码。
         * @return 底层取消调用未抛异常时返回成功。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            (void)Inner_->Cancel();
            return {};
        }

        /**
         * @brief 查询底层载体是否打开。
         * @return 底层载体打开时为 true，否则为 false。
         */
        auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

    private:
        /** @brief 被包装并持有的底层共享载体。 */
        Prism::SharedIoTransport Inner_;
        /** @brief 弱引用的故障注入与关闭计数状态。 */
        std::weak_ptr<Fixture> State_;
        /** @brief 本包装器成功关闭底层载体后的调用次数。 */
        std::size_t CloseCalls_{0};
    };

    /** @brief 记录 AnyTLS 流量和观察回调结果。 */
    class Traffic final : public Prism::Foundation::FlowSink
    {
    public:
        /**
         * @brief 关联流量观察结果与测试夹具。
         * @param State 按弱引用接收的观察状态。
         */
        explicit Traffic(std::weak_ptr<Fixture> State) : State_(std::move(State))
        {
        }

        /**
         * @brief 累计流量并记录完成通知或观察异常。
         * @param Event 已交付的流量事件。
         */
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            if (const auto State = State_.lock())
            {
                State->Up += Event.Up;
                State->Down += Event.Down;
                if (Event.Kind == Prism::Foundation::TrafficEventKind::Completed)
                {
                    ++State->Reports;
                    ++State->CompletedReports;
                    (void)State->Finished.try_send(boost::system::error_code{});
                }
                else
                {
                    ++State->ByteReports;
                }
                try
                {
                    if (State->ThrowTraffic)
                        throw std::runtime_error("AnyTLS observer failure");
                }
                catch (...)
                {
                    ++State->ObservationFailures;
                }
            }
        }

        /**
         * @brief 立即完成测试流量观察者的退休。
         * @param Owner 按值接收但不使用的退休 owner。
         * @return 协程完成时返回成功；此测试观察者不执行额外退休工作。
         */
        auto Retire(Prism::Foundation::TrafficRetirement Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            (void)Owner;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

    private:
        /** @brief 弱引用的流量计数及完成信号状态。 */
        std::weak_ptr<Fixture> State_;
    };

    /** @brief 测试拨号器，可等待释放信号以观察取消。 */
    class Egress final : public Prism::Contract::StreamEgress
    {
    public:
        /**
         * @brief 创建由夹具控制等待状态的测试拨号器。
         * @param State 按弱引用接收的场景状态。
         */
        explicit Egress(std::weak_ptr<Fixture> State) : State_(std::move(State))
        {
        }

        /**
         * @brief 连接目标，或按场景等待释放并报告取消。
         * @param Target 需要连接的网络目标。
         * @return 等待拨号完成；成功返回载体，失败返回 Unreachable 或 Canceled。
         */
        auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> override
        {
            const auto State = State_.lock();
            if (State)
            {
                ++State->Dials;
                if (State->HoldDial)
                {
                    State->DialStarted = true;
                    (void)State->DialStartedSignal->try_send(boost::system::error_code{});
                    boost::system::error_code GateError;
                    co_await State->DialRelease->async_receive(
                        Net::redirect_error(Net::use_awaitable, GateError));
                    State->DialCompleted = true;
                    State->DialCanceled = bool(GateError);
                    (void)State->DialCompletedSignal->try_send(boost::system::error_code{});
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                }
            }
            Tcp::socket Socket(co_await Net::this_coro::executor);
            boost::system::error_code Error;
            co_await Socket.async_connect(Tcp::endpoint(*Prism::Network::IpAddress(Target.Host), Target.Port),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Unreachable,
                    static_cast<std::error_code>(Error)});
            }
            auto Reliable = std::make_shared<Prism::Transport::Reliable>(std::move(Socket));
            if (State && State->CloseFailure)
            {
                auto Outbound = std::make_shared<FailingTransmission>(Reliable, State);
                State->WeakOutbound = Outbound;
                co_return Prism::SharedIoTransport{std::move(Outbound)};
            }
            co_return Prism::SharedIoTransport{std::move(Reliable)};
        }

    private:
        /** @brief 弱引用的拨号门控与故障注入状态。 */
        std::weak_ptr<Fixture> State_;
    };

    [[nodiscard]] inline auto ResolveMaxStreams(const std::shared_ptr<Fixture>& State)
        -> std::uint32_t
    {
        if (State->Siblings || State->Nested)
        {
            return 2U;
        }
        return 1U;
    }

    [[nodiscard]] inline auto MakeCloseStorage(const bool CloseFailure)
        -> std::shared_ptr<Prism::Executor::CloseStore>
    {
        if (CloseFailure)
        {
            return std::make_shared<Prism::Executor::CloseStore>();
        }
        return nullptr;
    }

    [[nodiscard]] inline auto MakeCloseContext(const bool CloseFailure,
        const std::shared_ptr<Prism::Executor::CloseStore>& Storage)
        -> std::shared_ptr<Prism::Executor::IoContextOwner>
    {
        if (CloseFailure)
        {
            return Prism::Executor::IoContextOwner::Create(Storage);
        }
        return nullptr;
    }

    template <typename ContextType>
    [[nodiscard]] inline auto SelectDrivenIo(ContextType& Context, Net::io_context& Fallback)
        -> Net::io_context&
    {
        if (Context)
        {
            return Context->Io;
        }
        return Fallback;
    }

    /**
     * @brief 用真实有界字节池构造 AnyTLS admission 接入输入。
     * @param Inbound 按值接收的入站载体共享句柄。
     * @param Metadata 按值接收的请求元数据快照。
     * @return 包含载体、元数据和字节池的接入输入。
     */
    [[nodiscard]] inline auto MakeStreamAcceptInput(Prism::SharedIoTransport Inbound,
        Prism::Contract::RequestMetadata Metadata)
        -> Prism::Contract::StreamAcceptInput
    {
        return {std::move(Inbound), std::move(Metadata),
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8})};
    }
} // namespace
