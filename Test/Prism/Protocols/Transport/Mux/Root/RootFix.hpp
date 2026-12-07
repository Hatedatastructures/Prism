#pragma once

/**
 * @file RootFix.hpp
 * @brief 真实 Mux Root 64MiB 请求、认证、后端和生命周期共享 fixture。
 * @details 矩阵和失败收口测试共用。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <malloc.h>
// clang-format off
#include <psapi.h>
#include <windows.h>
// clang-format on
#endif

#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>
#include <Prism/Protocols/Transport/Mux/Yamux/Yamux.hpp>

#include <gtest/gtest.h>

#include <TestSupport/Benchmark/Bench.hpp>
#include <TestSupport/Benchmark/PerfAlloc.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Fixtures/Stream/MuxRoot.hpp>

#include "../Boot/AcceptKit.hpp"
#include "../State/RootState.hpp"
#include "../State/RootStats.hpp"
#include "../State/RootTrace.hpp"
#include "../State/RootWork.hpp"
#include "RootDiag.hpp"

namespace Prism::Testing::MuxRealRoot
{
    namespace Smux = Prism::Mux::Smux;
    namespace Yamux = Prism::Mux::Yamux;
    using Tcp = Net::ip::tcp;
    using Code = Prism::Fault::Code;
    /** @brief 真实根会话测试使用的流出站。 */
    class RealRootEgress;

    /** @brief 保存真实根会话测试的 HTTP/2 会话和接收状态。 */
    struct RealH2Context final
    {
        /** @brief 当前场景的共享根状态。 */
        std::shared_ptr<RootState> State;
        /** @brief 客户端使用的 HTTP/2 会话。 */
        std::shared_ptr<Prism::Http2::Session> Session;
        /** @brief 当前测试流的标识。 */
        std::int32_t StreamId{0};
        /** @brief 已收到且尚未消费的流数据。 */
        std::vector<std::byte> Received;
        /** @brief 是否已收到流关闭通知。 */
        bool StreamClosed{false};
        /** @brief 收到的流关闭类型。 */
        Prism::Http2::StreamReceiveClosureKind StreamClosureKind{
            Prism::Http2::StreamReceiveClosureKind::EndStream};
        /** @brief 收到的流关闭错误码。 */
        std::uint32_t StreamError{0};
    };

    /** @brief 为真实根会话测试提供流出站。 */
    class RealRootEgress final : public Prism::Contract::StreamEgress
    {
    public:
        /**
         * @brief 创建引用测试根状态的流出站。
         * @param State 用于记录拨号次数的弱引用。
         */
        explicit RealRootEgress(std::weak_ptr<RootState> State) : State_(std::move(State))
        {
        }

        /**
         * @brief 连接数值 IP 指定的测试后端。
         * @param Target 要连接的目标地址及端口，主机须为有效 IP。
         * @return 等待连接结束；成功返回传输，状态失效或连接失败返回错误。
         */
        inline auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> override
        {
            const auto State = State_.lock();
            if (!State)
            {
                co_return std::unexpected(Prism::Fault::Failure{Code::Canceled});
            }
            ++State->Dials;
            Tcp::socket Socket(co_await Net::this_coro::executor);
            boost::system::error_code Error;
            co_await Socket.async_connect(Tcp::endpoint(*Prism::Network::IpAddress(Target.Host), Target.Port),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Code::Unreachable, static_cast<std::error_code>(Error)});
            }
            co_return Prism::SharedIoTransport{
                std::make_shared<Prism::Transport::Reliable>(std::move(Socket))};
        }

    private:
        /** @brief 不延长根测试状态生命周期的引用。 */
        std::weak_ptr<RootState> State_;
    };

    /**
     * @brief 按协议模式装配真实根会话的测试状态。
     * @param Mode 测试使用的多路复用协议。
     * @param Executor 测试资源使用的执行器。
     * @return 装配成功返回共享状态；模式无效或绑定失败返回空指针。
     */
    [[nodiscard]] inline auto MakeRealRootState(const RealRootMode Mode, const Net::any_io_executor Executor)
        -> std::shared_ptr<RootState>
    {
        auto State = std::make_shared<RootState>(Mode, Executor);
        auto Wire = Prism::Mux::Mode::Auto;
        switch (Mode)
        {
        case RealRootMode::Smux:
            Wire = Prism::Mux::Mode::Smux;
            break;
        case RealRootMode::Yamux:
            Wire = Prism::Mux::Mode::Yamux;
            break;
        case RealRootMode::H2Mux:
            Wire = Prism::Mux::Mode::H2Mux;
            break;
        default:
            return {};
        }
        const auto WeakState = std::weak_ptr<RootState>(State);
        State->Harness->Binding = std::make_shared<Prism::Mux::RootBind>(Prism::Mux::RootOpts{.Wire = Wire,
            .Services = {.Egress = std::make_shared<RealRootEgress>(State), .Bytes = State->Harness->Bytes},
            .GenerationUseState = State->Harness->UseState,
            .Observe = [WeakState](Prism::Mux::ChildReport Report)
            {
                if (const auto Owner = WeakState.lock())
                {
                    Owner->Harness->Reports.push_back(std::move(Report));
                }
            }});
        auto Prepared = Prism::Trojan::PrepareProviderBinding(
            Prism::Trojan::ProviderRequest{.Instance = "real-root-topology",
                .Authentication = {State->Harness->Accounts->Generation,
                    State->Harness->Accounts->Credentials, State->Harness->Accounts->Authenticator},
                .GenerationUseState = State->Harness->UseState,
                .Executor = State->Harness->Executor,
                .EnableTcp = true,
                .EnableUdp = true,
                .EnableMux = true});
        if (!Prepared)
        {
            return {};
        }
        State->Harness->Provider = Prism::Trojan::BindProvider(std::move(*Prepared));
        State->Harness->Factory = State->Harness->Provider->WithIngress({.Mux = State->Harness->Binding});
        if (!State->Harness->Factory)
        {
            return {};
        }
        return State;
    }

    /**
     * @brief 记录测试失败，并按需取消门控和停止测试资源。
     * @param State 接收失败并持有测试资源的状态。
     * @param Message 要复制到状态中的失败说明。
     * @param CancelOperations 是否取消门控、停止资源并登记测量失败。
     */
    inline auto InjectRealFailure(const std::shared_ptr<RootState>& State, const std::string_view Message,
        const bool CancelOperations)
        -> void;

    /**
     * @brief 记录失败，取消门控并停止根测试资源。
     * @param State 接收失败并持有测试资源的状态。
     * @param Message 要复制到状态中的失败说明。
     */
    inline auto CancelRealState(const std::shared_ptr<RootState>& State, const std::string_view Message)
        -> void;

    /**
     * @brief 将字节依次合入测试流量的哈希值。
     * @param[in,out] Hash 当前哈希值，更新为合入字节后的值。
     * @param Bytes 本次要合入的字节。
     */
    inline auto UpdateRealHash(std::uint64_t& Hash, std::span<const std::byte> Bytes)
        -> void
    {
        for (const auto Byte : Bytes)
        {
            Hash ^= std::to_integer<std::uint8_t>(Byte);
            Hash *= 1099511628211ULL;
        }
    }

    /**
     * @brief 生成指向本地 IPv4 后端的目标请求。
     * @param Port 后端监听端口。
     * @return 包含地址和网络字节序端口的请求字节。
     */
    [[nodiscard]] inline auto RealTargetRequest(const std::uint16_t Port)
        -> std::vector<std::byte>
    {
        return {std::byte{0}, std::byte{0}, std::byte{1}, std::byte{127}, std::byte{0}, std::byte{0},
            std::byte{1}, std::byte{static_cast<std::uint8_t>(Port >> 8U)},
            std::byte{static_cast<std::uint8_t>(Port)}};
    }

    /**
     * @brief 接入并运行真实多路复用根会话。
     * @param State 按值持有至协程结束的测试状态。
     * @return 等待根会话退出及完成信号提交；失败记录在状态中。
     */
    inline auto RunRealRoot(std::shared_ptr<RootState> State)
        -> Net::awaitable<void>
    {
        /** @brief 在根会话测试作用域结束时处理收尾。 */
        struct Completion final
        {
            /** @brief 保持完成通知所需的根状态存活。 */
            std::shared_ptr<RootState> State;

            /** @brief 必要时通知认证就绪，并通知根协程结束。 */
            ~Completion()
            {
                if (!State->Authenticated)
                    (void)State->Peer->Ready.try_send(boost::system::error_code{});
                (void)State->RootDone.try_send(boost::system::error_code{});
            }
        } Done{State};

        try
        {
            auto Plane = co_await State->Harness->Factory->Accept(
                Prism::Testing::MuxAcceptSupport::MakeRealRootAcceptInput(std::move(State->Peer->Server),
                    std::move(State->Peer->Metadata), State->Harness->Bytes));
            if (!Plane || !Plane->Mux() || !Plane->Mux()->Session)
            {
                State->FailureMessage = "real root did not publish mux plane";
                if (!Plane)
                {
                    const auto& AcceptFailure = Plane.error();
                    State->FailureMessage +=
                        " code=" + std::to_string(static_cast<std::uint32_t>(AcceptFailure.Code)) +
                        " native=" + std::to_string(AcceptFailure.Native.value());
                }
                State->Harness->Stop();
                co_return;
            }
            State->Peer->Server = Plane->Transport();
            State->Peer->Authenticated = bool(Plane->AccountLease);
            State->Authenticated = State->Peer->Authenticated;
            State->Peer->Root = Plane->Mux()->Session;
            Plane->Mux()->Session.reset();
            State->Peer->WeakRoot = State->Peer->Root;
            if (State->FailurePoint == RealMatrixFailurePoint::BeforeReady)
            {
                State->Peer->Authenticated = false;
                State->Authenticated = false;
                State->Peer->Root.reset();
                (void)State->Peer->Ready.try_send(boost::system::error_code{});
                InjectRealFailure(State, "real root before-ready failure injection", true);
                co_return;
            }
            (void)State->Peer->Ready.try_send(boost::system::error_code{});
            Prism::Contract::MuxRootRequest Request;
            Request.Lease = std::move(Plane->AccountLease);
            Request.Metadata.TaskIdentity.SessionId = Prism::SessionId{7010};
            Request.Metadata.TaskIdentity.WorkerId = Prism::WorkerId{70};
            Request.Metadata.TaskIdentity.Generation = Prism::GenerationId{7};
            Request.GenerationUseState = State->Harness->UseState;
            State->Peer->Status = co_await State->Peer->Root->Run(std::move(Request));
            EXPECT_EQ(State->Harness->UseState->Outstanding(), 0U);
            State->Peer->Root.reset();
            State->RootFinished = true;
            MarkRealDiagnosticStage(State, RealDiagnosticStage::RootFinished);
        }
        catch (...)
        {
            State->Failure = std::current_exception();
            State->Harness->Stop();
        }
    }

    /**
     * @brief 接收测试连接并回显字面请求和批量载荷。
     * @param State 按值持有至协程结束的测试状态。
     * @return 等待后端协程退出及完成信号提交；失败记录在状态中。
     */
    inline auto RunRealBackend(std::shared_ptr<RootState> State)
        -> Net::awaitable<void>
    {
        /** @brief 在根会话测试作用域结束时处理收尾。 */
        struct Completion final
        {
            /** @brief 保持完成通知所需的根状态存活。 */
            std::shared_ptr<RootState> State;

            /** @brief 失败时停止测试资源，并通知后端协程结束。 */
            ~Completion()
            {
                if (!State->FailureMessage.empty())
                    State->Harness->Stop();
                (void)State->BackendDone.try_send(boost::system::error_code{});
            }
        } Done{State};

        try
        {
            auto Socket = std::make_shared<Tcp::socket>(State->Harness->Executor);
            boost::system::error_code Error;
            co_await State->Harness->Acceptor.async_accept(*Socket,
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                State->FailureMessage = "real benchmark backend accept failed";
                co_return;
            }
            State->Harness->Sockets.push_back(Socket);
            std::vector<std::byte> Literal(RealLiteral.size());
            const auto LiteralCount = co_await Net::async_read(*Socket, Net::buffer(Literal),
                Net::redirect_error(Net::use_awaitable, Error));
            const auto ExpectedLiteral = std::as_bytes(std::span(RealLiteral));
            State->LiteralValid = !Error && LiteralCount == Literal.size() &&
                std::equal(Literal.begin(), Literal.end(), ExpectedLiteral.begin(), ExpectedLiteral.end());
            if (!State->LiteralValid)
            {
                State->FailureMessage = "real benchmark literal request mismatch";
                co_return;
            }
            State->BackendBytes += LiteralCount;
            UpdateRealHash(State->BackendHash, Literal);
            co_await Net::async_write(*Socket, Net::buffer(Literal),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                State->FailureMessage = "real benchmark literal echo failed";
                co_return;
            }
            std::array<std::byte, RealBlockBytes> Buffer{};
            while (State->BackendBytes < RealTotalBytes + RealLiteral.size())
            {
                const auto Count = co_await Socket->async_read_some(Net::buffer(Buffer),
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error || Count == 0U)
                {
                    break;
                }
                State->BackendBytes += Count;
                UpdateRealHash(State->BackendHash, std::span(Buffer).first(Count));
                co_await Net::async_write(*Socket, Net::buffer(Buffer.data(), Count),
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    break;
                }
            }
            std::array<std::byte, 1> Tail{};
            const auto TailCount = co_await Socket->async_read_some(Net::buffer(Tail),
                Net::redirect_error(Net::use_awaitable, Error));
            State->BackendPeerClosed = TailCount == 0U && Error == Net::error::eof;
            Socket->close(Error);
        }
        catch (...)
        {
            State->Failure = std::current_exception();
            State->Harness->Stop();
        }
    }

    /**
     * @brief 发送认证请求并等待根会话的认证结果。
     * @param State 借用的测试状态 owner，须保持有效至协程结束。
     * @return 等待结束后，写入完整且认证成功时返回 true，否则返回 false。
     */
    inline auto AuthenticateRealRoot(const std::shared_ptr<RootState>& State)
        -> Net::awaitable<bool>
    {
        std::string_view Password;
        if (State->InvalidPassword)
        {
            Password = "wrong-task4-consumer-password";
        }
        else
        {
            Password = RootFixture::Password;
        }
        const auto Auth = Prism::Trojan::BuildRequest(Prism::Trojan::Credential(Password),
            Prism::Trojan::Command::Mux, {Prism::Trojan::AddressType::Domain, "root.test", 443});
        const auto Written = co_await State->Peer->Client->WriteExact(std::as_bytes(std::span(Auth)));
        if (Written.Failure.Failed() || Written.Bytes != Auth.size())
        {
            State->FailureMessage = "real root auth write failed";
            co_return false;
        }
        boost::system::error_code ReadyError;
        co_await State->Peer->Ready.async_receive(Net::redirect_error(Net::use_awaitable, ReadyError));
        if (ReadyError || !State->Peer->Authenticated)
        {
            State->FailureMessage = "real root auth did not complete";
            co_return false;
        }
        co_return true;
    }

    /**
     * @brief 发送目标和字面请求并验证回显。
     * @param State 借用的测试状态 owner，须保持有效至协程结束。
     * @param Stream 借用的传输 owner，须保持有效至协程结束。
     * @return 完整写入并收到有效回显时为 true，写入、读取或校验失败时为 false。
     */
    inline auto WriteRealLiteralRequest(const std::shared_ptr<RootState>& State,
        const Prism::SharedIoTransport& Stream)
        -> Net::awaitable<bool>
    {
        auto Request = RealTargetRequest(State->Harness->Acceptor.local_endpoint().port());
        const auto Literal = std::as_bytes(std::span(RealLiteral));
        Request.insert(Request.end(), Literal.begin(), Literal.end());
        const auto Written = co_await Stream->WriteExact(Request);
        if (Written.Failure.Failed() || Written.Bytes != Request.size())
        {
            State->FailureMessage =
                "real root literal request write failed bytes=" + std::to_string(Written.Bytes) +
                " expected=" + std::to_string(Request.size());
            co_return false;
        }
        std::vector<std::byte> Reply(RealLiteral.size() + 1U);
        const auto Read = co_await Stream->ReadExact(Reply);
        if (Read.Failure.Failed() || Read.Bytes != Reply.size())
        {
            State->FailureMessage =
                "real root literal response read failed bytes=" + std::to_string(Read.Bytes) +
                " expected=" + std::to_string(Reply.size()) +
                " code=" + std::to_string(static_cast<std::uint32_t>(Read.Failure.Code)) +
                " native=" + std::to_string(Read.Failure.Native.value()) +
                " backend_bytes=" + std::to_string(State->BackendBytes);
            if (!State->Harness->Reports.empty())
            {
                const auto& Child = State->Harness->Reports.back();
                State->FailureMessage +=
                    " child_code=" + std::to_string(static_cast<std::uint32_t>(Child.Relay.Failure.Code)) +
                    " child_up=" + std::to_string(Child.Relay.Total[0]) +
                    " child_down=" + std::to_string(Child.Relay.Total[1]) + " child_up_code=" +
                    std::to_string(static_cast<std::uint32_t>(Child.Relay.DirectionFailure[0].Code)) +
                    " child_down_code=" +
                    std::to_string(static_cast<std::uint32_t>(Child.Relay.DirectionFailure[1].Code));
            }
            co_return false;
        }
        if (Reply.front() != std::byte{0} ||
            !std::equal(Reply.begin() + 1, Reply.end(), Literal.begin(), Literal.end()))
        {
            State->FailureMessage = "real root literal response was invalid status=" +
                std::to_string(std::to_integer<unsigned int>(Reply.front())) +
                " backend_bytes=" + std::to_string(State->BackendBytes);
            co_return false;
        }
        State->LiteralValid = true;
        State->FirstConnections = State->Harness->Record->Runtime()->ActiveConnections();
        State->FirstStreams = State->Harness->Record->Runtime()->ActiveStreams();
        co_return true;
    }

    /**
     * @brief 将当前分配计数快照写入测试状态。
     * @param State 接收普通及对齐分配次数和字节数的状态。
     */
    inline auto RecordRealReportAllocations(const std::shared_ptr<RootState>& State)
        -> void
    {
        State->OrdinaryCalls = PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed);
        State->OrdinaryBytes = PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed);
        State->AlignedCalls = PrismMuxPerfAllocation::AlignedCalls.load(std::memory_order_relaxed);
        State->AlignedBytes = PrismMuxPerfAllocation::AlignedBytes.load(std::memory_order_relaxed);
    }

    /** @brief 区分测量开始和结束门控。 */
    enum class RealGate : std::uint8_t
    {
        /** @brief 允许测量开始。 */
        Start,
        /** @brief 允许测量结束。 */
        End,
    };

    /** @brief 向真实根会话测试投递指定门控动作。 */
    struct RealGatePost final
    {
        /** @brief 保持门控投递所需的根状态存活。 */
        std::shared_ptr<RootState> State;
        /** @brief 本次投递的开始或结束门控。 */
        RealGate Gate;

        /** @brief 投递门控信号，并记录送达结果或失败。 */
        inline auto operator()() const
            -> void
        {
            if (State->Diagnostic || State->Trace.Enabled)
            {
                if (Gate == RealGate::Start)
                {
                    State->Trace.StartPosted.store(true, std::memory_order_release);
                }
                else
                {
                    State->Trace.EndPosted.store(true, std::memory_order_release);
                }
            }
            bool Sent;
            if (Gate == RealGate::Start)
            {
                Sent = State->MeasureGo.try_send(boost::system::error_code{});
            }
            else
            {
                Sent = State->MeasureEnd.try_send(boost::system::error_code{});
            }
            if (State->Diagnostic || State->Trace.Enabled)
            {
                if (Gate == RealGate::Start)
                {
                    State->Trace.StartDelivered.store(Sent, std::memory_order_release);
                }
                else
                {
                    State->Trace.EndDelivered.store(Sent, std::memory_order_release);
                }
            }
            if (!Sent && State->FailureMessage.empty())
            {
                const char* FailureMessage;
                if (Gate == RealGate::Start)
                {
                    FailureMessage = "real matrix start gate delivery failed";
                }
                else
                {
                    FailureMessage = "real matrix end gate delivery failed";
                }
                State->FailureMessage = FailureMessage;
            }
        }
    };

    /**
     * @brief 向客户端执行器投递指定测量门控。
     * @param State 保活至投递动作执行的根状态。
     * @param Gate 要投递的开始或结束门控。
     */
    inline auto PostRealGate(const std::shared_ptr<RootState>& State, const RealGate Gate)
        -> void
    {
        Net::post(State->Peer->Client->Executor(), RealGatePost{State, Gate});
    }

    /**
     * @brief 在共享测量窗口中登记当前 lane 的失败。
     * @param State 保存测量窗口和登记状态的根状态。
     */
    inline auto MarkRealMeasureFailure(const std::shared_ptr<RootState>& State)
        -> void;

    /**
     * @brief 登记就绪并等待测量开始门控。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @return 无窗口或收到开始门控时为 true；注入失败或接收失败时为 false。
     */
    inline auto AwaitRealMeasureStart(const std::shared_ptr<RootState>& State)
        -> Net::awaitable<bool>
    {
        if (!State->Window)
        {
            co_return true;
        }
        SetRealTransferStage(State, RealTransferStage::AwaitStart);
        (void)ClaimRealMeasureReady(State);
        MarkRealDiagnosticStage(State, RealDiagnosticStage::MeasureReady);
        if (State->FailurePoint == RealMatrixFailurePoint::Start)
        {
            InjectRealFailure(State, "real root start-gate failure injection", true);
            co_return false;
        }
        boost::system::error_code Error;
        co_await State->MeasureGo.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            State->FailureMessage = "real matrix start gate receive failed";
            MarkRealMeasureFailure(State);
            co_return false;
        }
        if (State->Diagnostic || State->Trace.Enabled)
        {
            State->Trace.StartReceived.store(true, std::memory_order_release);
        }
        SetRealTransferStage(State, RealTransferStage::StartReceived);
        MarkRealDiagnosticStage(State, RealDiagnosticStage::MeasureGo);
        co_return true;
    }

    /**
     * @brief 等待测量结束门控。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @return 无窗口或收到结束门控时为 true，接收失败时为 false。
     */
    inline auto AwaitRealMeasureEnd(const std::shared_ptr<RootState>& State)
        -> Net::awaitable<bool>
    {
        if (!State->Window)
        {
            co_return true;
        }
        SetRealTransferStage(State, RealTransferStage::AwaitEnd);
        boost::system::error_code Error;
        co_await State->MeasureEnd.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            State->FailureMessage = "real matrix end gate receive failed";
            MarkRealMeasureFailure(State);
            co_return false;
        }
        if (State->Diagnostic || State->Trace.Enabled)
        {
            State->Trace.EndReceived.store(true, std::memory_order_release);
        }
        co_return true;
    }

    /**
     * @brief 登记当前 lane 的测量完成终态。
     * @param State 保存测量窗口和终态的根状态。
     */
    inline auto MarkRealMeasureComplete(const std::shared_ptr<RootState>& State)
        -> void
    {
        (void)ClaimRealMeasureTerminal(State, RealMeasureTerminal::Complete);
    }

    /**
     * @brief 将当前测量窗口标记为失败并尝试提交终态。
     * @param State 保存测量窗口和终态的根状态。
     */
    inline auto MarkRealMeasureFailure(const std::shared_ptr<RootState>& State)
        -> void
    {
        if (!State->Window)
        {
            return;
        }
        SetRealTransferStage(State, RealTransferStage::Failed);
        (void)ClaimRealMeasureFailureReadiness(State);
        (void)ClaimRealMeasureTerminal(State, RealMeasureTerminal::Failed);
    }

    /**
     * @brief 注入真实矩阵失败并可按需取消活动操作。
     * @param State 保存矩阵状态和异常引用的根状态。
     * @param Message 写入失败状态的借用文本。
     * @param CancelOperations 是否同时取消测量操作并停止 harness。
     */
    inline auto InjectRealFailure(const std::shared_ptr<RootState>& State, const std::string_view Message,
        const bool CancelOperations)
        -> void
    {
        State->FailureMessage = std::string(Message);
        State->Failure = std::make_exception_ptr(std::runtime_error(State->FailureMessage));
        if (!CancelOperations)
        {
            return;
        }
        State->MeasureGo.cancel();
        State->MeasureEnd.cancel();
        State->Harness->Stop();
        MarkRealMeasureFailure(State);
    }

    /**
     * @brief 取消真实矩阵操作并记录失败原因。
     * @param State 保存矩阵状态和异常引用的根状态。
     * @param Message 写入失败状态的借用文本。
     */
    inline auto CancelRealState(const std::shared_ptr<RootState>& State, const std::string_view Message)
        -> void
    {
        State->FailureMessage = std::string(Message);
        State->Failure = std::make_exception_ptr(std::runtime_error(State->FailureMessage));
        State->MeasureGo.cancel();
        State->MeasureEnd.cancel();
        State->Harness->Stop();
        MarkRealMeasureFailure(State);
    }

    /**
     * @brief 根据发送量和延迟样本生成测试报告。
     * @param Sent 已发送的字节数。
     * @param Started 测量开始时间。
     * @param Latencies 延迟样本集合。
     * @return 包含字节数、样本数及可计算指标的报告；无样本时仅填前两项。
     */
    inline auto FinishRealReport(std::size_t Sent, std::chrono::steady_clock::time_point Started,
        const std::vector<double>& Latencies)
        -> Prism::BenchReport;

} // namespace Prism::Testing::MuxRealRoot
