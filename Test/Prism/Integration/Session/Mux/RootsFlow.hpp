/**
 * @file RootsFlow.hpp
 * @brief 配置化 Mux 双 root 场景的异步流程与 drain 验证.
 */
#pragma once

#include "RootsPrep.hpp"
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Composition/Protocol/ProtoCat.hpp>

namespace
{
    /**
     * @brief 接受并回显指定根的上游连接。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Index 根索引，须小于二。
     * @return 等待该上游流程结束；失败记录在场景状态中。
     */
    auto RunMultiBackend(const std::shared_ptr<MultiRootState> &State, const std::size_t Index)
        -> Net::awaitable<void>
    {
        try
        {
            State->BackendStage[Index] = "accept";
            auto Socket = std::make_shared<Tcp::socket>(State->Executor);
            boost::system::error_code Error;
            co_await State->BackendAcceptor[Index]->async_accept(
                *Socket, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                if (!State->StopRequested)
                    State->FailureMessage = "multi-root backend accept failed: " + Error.message();
                State->Stop("backend-accept");
                co_return;
            }
            State->BackendSocket[Index] = Socket;
            State->BackendStage[Index] = "read-payload";
            const auto Payload = MultiRootPayload(Index);
            std::vector<std::byte> Received(Payload.size());
            const auto Count = co_await Net::async_read(
                *Socket, Net::buffer(Received), Net::redirect_error(Net::use_awaitable, Error));
            const auto Expected = std::as_bytes(std::span(Payload));
            if (Error || Count != Received.size() ||
                !std::equal(Received.begin(), Received.end(), Expected.begin(), Expected.end()))
            {
                State->FailureMessage = "multi-root backend literal payload was invalid";
                State->Stop("backend-payload");
                co_return;
            }
            State->BackendBytes[Index] = Count;
            State->BackendReceived[Index] = true;
            (void)State->BackendReady.try_send(boost::system::error_code{});
            if (Index == 0)
            {
                State->BackendStage[Index] = "echo";
            }
            else
            {
                State->BackendStage[Index] = "wait-first-backend-eof";
            }
            if (Index == 0)
            {
                co_await Net::async_write(
                    *Socket, Net::buffer(Received), Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    State->FailureMessage = "first multi-root backend echo failed";
                    State->Stop("backend-echo");
                    co_return;
                }
            }
            else
            {
                State->BackendStage[Index] = "echo-second";
                co_await State->SecondEchoGate.async_receive(Net::use_awaitable);
                if (State->StopRequested) co_return;
                co_await Net::async_write(
                    *Socket, Net::buffer(Received), Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    State->FailureMessage = "second multi-root backend echo failed";
                    State->Stop("backend-second-echo");
                    co_return;
                }
                State->SecondBackendEchoed = true;
                State->BackendStage[Index] = "pending-peer-close";
            }
            std::array<std::byte, 1> Tail{};
            const auto TailCount = co_await Socket->async_read_some(
                Net::buffer(Tail), Net::redirect_error(Net::use_awaitable, Error));
            State->BackendTailBytes[Index] = TailCount;
            if (Error)
            {
                State->BackendTailError[Index] =
                    std::string(Error.category().name()) + ":" + Error.message();
            }
            else
            {
                State->BackendTailError[Index] = "none";
            }
            State->BackendPeerClosed[Index] = TailCount == 0U && Error == Net::error::eof;
            Socket->close(Error);
            State->BackendClosed[Index] = true;
            State->BackendSocket[Index].reset();
            State->BackendStage[Index] = "done";
            if (Index == 0)
            {
                const bool Sent = State->FirstBackendEof.try_send(boost::system::error_code{});
                std::fprintf(stderr,
                    "[ConfiguredMuxSession] signal=first-backend-eof sent=%d tail=%zu error=%s\n",
                    static_cast<int>(Sent), State->BackendTailBytes[Index], State->BackendTailError[Index].c_str());
                std::fflush(stderr);
            }
        }
        catch (...)
        {
            State->Failure = std::current_exception();
            State->Stop("backend-exception");
        }
        (void)State->BackendDone.try_send(boost::system::error_code{});
    }

    /**
     * @brief 接受指定根的传输并运行其 Mux 会话。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Index 根索引，须小于二。
     * @return 等待会话运行结束或接入失败，结果记录在场景状态中。
     */
    auto RunMultiServer(const std::shared_ptr<MultiRootState> &State, const std::size_t Index)
        -> Net::awaitable<void>
    {
        try
        {
            State->ServerStage[Index] = "accept";
            auto Plane = co_await State->Factory[Index]->Accept(
                MakeMultiRootAcceptInput(State, Index));
            if (State->StopRequested)
            {
                if (Plane && Plane->Mux() && Plane->Mux()->Session)
                    Plane->Mux()->Session->Close();
                co_return;
            }
            if (!Plane)
            {
                const auto Failure = Plane.error();
                const auto Native = Prism::Fault::ToNative(Failure);
                State->FailureMessage = "multi-root factory Accept failed: " + Native.message() +
                    " value=" + std::to_string(static_cast<int>(Failure.Code));
                State->Stop("server-plane");
                co_return;
            }
            if (!Plane->IsMux() || !Plane->Mux() || !Plane->Mux()->Session)
            {
                State->FailureMessage = "multi-root factory did not publish a mux plane";
                State->Stop("server-plane");
                co_return;
            }
            State->Authenticated[Index] = Plane->ProtocolAuthenticated;
            State->LeaseValid[Index] = static_cast<bool>(Plane->AccountLease);
            State->Root[Index] = Plane->Mux()->Session;
            State->WeakRoot[Index] = State->Root[Index];
            (void)State->RootReady.try_send(boost::system::error_code{});
            State->ServerStage[Index] = "root-run";
            Prism::Contract::ReqMeta Metadata;
            Metadata.SourceIp = "127.0.0.1";
            Metadata.TaskIdentity.SessionId = Prism::SessionId{5000U + Index};
            Metadata.TaskIdentity.TaskId = Prism::TaskId{6000U + Index};
            State->RunStatus[Index] = co_await State->Root[Index]->Run(
                Prism::Contract::MuxRootRequest{.Lease = std::move(Plane->AccountLease),
                    .Metadata = Metadata, .GenerationUseState = State->UseState});
            State->RootReturned[Index] = true;
            State->Root[Index].reset();
            State->ServerStage[Index] = "done";
        }
        catch (...)
        {
            State->Failure = std::current_exception();
            State->Stop("server-exception");
        }
        const bool Sent = State->RootDone.try_send(boost::system::error_code{});
        std::fprintf(stderr, "[ConfiguredMuxSession] signal=root-done index=%zu sent=%d\n",
            Index, static_cast<int>(Sent));
        std::fflush(stderr);
    }

    /**
     * @brief 运行指定子流的请求与回显流程。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Index 子流所属根的索引，须小于二。
     * @return 等待流程结束；写入失败、停止请求或第二路回显失败时返回 false，否则返回 true。
     */
    auto RunMultiClientChild(const std::shared_ptr<MultiRootState> &State, const std::size_t Index)
        -> Net::awaitable<bool>
    {
        const auto Stream = State->Child[Index];
        const auto Request = BuildMultiRootRequest(State, Index);
        std::error_code IoError;
        const auto RequestWrite = co_await Stream->WriteExact(Request);
        IoError = Prism::Fault::ToNative(RequestWrite.Failure);
        if (IoError)
        {
            State->FailureMessage = "multi-root child request write failed";
            State->Stop("client-child-write");
            co_return false;
        }
        if (Index == 0)
        {
            State->ClientStage[Index] = "first-read";
            std::vector<std::byte> Reply(MultiRootPayload(Index).size() + 1U);
            const auto ReplyRead = co_await Stream->ReadExact(Reply);
            IoError = Prism::Fault::ToNative(ReplyRead.Failure);
            const auto Bytes = std::as_bytes(std::span(MultiRootPayload(Index)));
            State->FirstEchoed = !IoError && Reply.front() == std::byte{0} &&
                std::equal(Reply.begin() + 1, Reply.end(), Bytes.begin(), Bytes.end());
            (void)State->FirstEcho.try_send(boost::system::error_code{});
            co_await State->FirstCloseRequest.async_receive(Net::use_awaitable);
            if (State->StopRequested) co_return false;
            std::array<std::byte, 1> Tail{};
            IoError.clear();
            const auto TailRead = co_await Stream->ReadExact(Tail);
            IoError = Prism::Fault::ToNative(TailRead.Failure);
            const bool Sent = State->FirstClientClosed.try_send(boost::system::error_code{});
            std::fprintf(stderr, "[ConfiguredMuxSession] signal=first-client-closed sent=%d\n",
                static_cast<int>(Sent));
            std::fflush(stderr);
        }
        else
        {
            State->ClientStage[Index] = "second-pending-read";
            State->SecondPendingSignaled = State->SecondPending.try_send(boost::system::error_code{});
            std::vector<std::byte> Reply(MultiRootPayload(Index).size() + 1U);
            IoError.clear();
            const auto ReplyRead = co_await Stream->ReadExact(Reply);
            IoError = Prism::Fault::ToNative(ReplyRead.Failure);
            const auto Bytes = std::as_bytes(std::span(MultiRootPayload(Index)));
            State->SecondPayloadEchoed = !IoError && Reply.front() == std::byte{0} &&
                std::equal(Reply.begin() + 1, Reply.end(), Bytes.begin(), Bytes.end());
            if (!State->SecondPayloadEchoed)
            {
                State->FailureMessage = "second multi-root literal echo was invalid";
                State->Stop("client-second-echo");
                co_return false;
            }
            (void)State->SecondEcho.try_send(boost::system::error_code{});
            State->ClientStage[Index] = "second-pending-after-echo";
            std::array<std::byte, 1> Tail{};
            IoError.clear();
            const auto TailRead = co_await Stream->ReadExact(Tail);
            IoError = Prism::Fault::ToNative(TailRead.Failure);
            State->ClientReadReturned[Index] = true;
        }
        co_return true;
    }

    /**
     * @brief 认证并运行指定根的 Mux 客户端。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Index 根索引，须小于二。
     * @return 等待客户端流程结束；失败或异常记录在场景状态中。
     */
    auto RunMultiClient(const std::shared_ptr<MultiRootState> &State, const std::size_t Index)
        -> Net::awaitable<void>
    {
        try
        {
            State->ClientStage[Index] = "auth";
            Prism::SharedIoCarrier Connection;
            if (State->Family == ProtocolFamily::Socks5)
            {
                const Prism::Socks5::ClientConfig Configuration{
                    true, "configured-account", "task4-provider-password"};
                const Prism::Socks5::Address Target{
                    Prism::Socks5::AddressType::Ipv4, "127.0.0.1", 80};
                auto Connected = co_await Prism::Socks5::Connect(
                    Prism::Socks5::ConnectParameters{State->Client[Index], Configuration, Target});
                if (!Connected)
                {
                    const auto Native = Prism::Fault::ToNative(Connected.error());
                    State->FailureMessage = "multi-root SOCKS5 authentication failed: " +
                        Native.message() + " code=" +
                        std::to_string(static_cast<int>(Connected.error().Code));
                    State->Stop("client-socks-auth");
                    co_return;
                }
                Connection = std::move(*Connected);
            }
            else
            {
                Prism::Shadowsocks2022::ClientConfig Configuration;
                const auto Psk = Prism::Shadowsocks2022::DecodePsk("d3d3d3d3d3d3d3d3d3d3dw==");
                if (!Psk)
                {
                    State->FailureMessage = "multi-root SS2022 PSK did not decode";
                    State->Stop("client-ss-auth");
                    co_return;
                }
                Configuration.Psk = *Psk;
                auto Connected = co_await Prism::Shadowsocks2022::Connect(
                    State->Client[Index], Configuration,
                    {Prism::Shadowsocks2022::AddressType::Ipv4, "127.0.0.1", 80});
                if (!Connected)
                {
                    const auto Native = Prism::Fault::ToNative(Connected.error());
                    State->FailureMessage = "multi-root SS2022 authentication failed: " +
                        Native.message() + " code=" +
                        std::to_string(static_cast<int>(Connected.error().Code));
                    State->Stop("client-ss-auth");
                    co_return;
                }
                Connection = std::move(*Connected);
            }
            const std::array<std::byte, 2> Envelope{std::byte{0}, std::byte{0}};
            State->ClientStage[Index] = "envelope";
            const auto EnvelopeWrite = co_await Connection->WriteExact(Envelope);
            if (EnvelopeWrite.Failure.Failed() || EnvelopeWrite.Bytes != Envelope.size())
            {
                State->FailureMessage = "multi-root smux envelope write failed";
                State->Stop("client-envelope");
                co_return;
            }
            State->ClientMux[Index] = std::make_shared<Prism::Mux::Smux::Client<>>();
            if (!State->ClientMux[Index]->Connect(std::move(Connection)))
            {
                State->FailureMessage = "multi-root smux client did not connect";
                State->Stop("client-smux-connect");
                co_return;
            }
            State->ClientStage[Index] = "open-child";
            auto Stream = co_await State->ClientMux[Index]->OpenStream();
            if (!Stream)
            {
                State->FailureMessage = "multi-root client did not open child";
                State->Stop("client-open-child");
                co_return;
            }
            State->Child[Index] = Stream;
            if (!co_await RunMultiClientChild(State, Index))
            {
                co_return;
            }
            if (const auto Session = State->ClientMux[Index]->Session())
            {
                co_await Session->Close();
            }
            State->ClientDone[Index] = true;
            (void)State->ClientFinished.try_send(boost::system::error_code{});
            State->ClientStage[Index] = "done";
        }
        catch (...)
        {
            State->Failure = std::current_exception();
            State->Stop("client-exception");
        }
    }

    /**
     * @brief 排空指定根绑定并记录本次结果。
     * @param State 场景共享指针的引用，须保持有效直至协程完成。
     * @param Index 根绑定索引，须小于二。
     * @return 排空尝试结束并尝试发送完成信号后完成。
     */
    auto RunMultiDrain(const std::shared_ptr<MultiRootState> &State, const std::size_t Index)
        -> Net::awaitable<void>
    {
        (void)State->DrainEntered.try_send(boost::system::error_code{});
        try
        {
            // 两个 waiter 分别排空独立 RootBind；BoundCat 的并发访问不在其契约内。
            const auto Result = co_await State->RootBinding[Index]->Drain();
            State->DrainSucceeded[Index]=static_cast<bool>(Result);
            State->DrainFailed[Index]=!Result;
            if(!Result)State->DrainFailure[Index]=Result.error();
        }
        catch (...)
        {
            State->DrainFailed[Index] = true;
            State->Failure = std::current_exception();
        }
        (void)State->DrainDone.try_send(boost::system::error_code{});
    }

    /**
     * @brief 等待双根场景的看门狗，到期时停止场景。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @return 等待定时器结束；等待出错或取消时不发出超时停止请求。
     */
    auto RunMultiWatchdog(const std::shared_ptr<MultiRootState> &State)
        -> Net::awaitable<void>
    {
        State->Deadline.expires_after(std::chrono::seconds(8));
        boost::system::error_code Error;
        co_await State->Deadline.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
        {
            State->TimedOut = true;
            State->FailureMessage = "multi-root timeout coordinator=" + State->CoordinatorStage +
                " backend0=" + State->BackendStage[0] + " backend1=" + State->BackendStage[1] +
                " server0=" + State->ServerStage[0] + " server1=" + State->ServerStage[1] +
                " client0=" + State->ClientStage[0] + " client1=" + State->ClientStage[1];
            std::fprintf(stderr, "[ConfiguredMuxSession] %s\n", State->FailureMessage.c_str());
            std::fflush(stderr);
            State->Stop("watchdog");
        }
    }

    /**
     * @brief 记录一个 Mux 子任务的完成，异常时请求停止场景。
     * @param State 共享场景状态。
     * @param Error 完成回调交付的异常，可为空。
     */
    auto CompleteMultiTask(
        const std::shared_ptr<MultiRootState> &State,
        std::exception_ptr Error)
        -> void
    {
        if (Error)
        {
            State->Failure = std::move(Error);
            State->Stop("child-handler");
        }
        ++State->TasksCompleted;
        (void)State->TasksDone.try_send(boost::system::error_code{});
    }

    /**
     * @brief 等待已登记的 Mux 子任务完成回调。
     * @param State 场景共享指针的引用，须保持有效直至协程完成。
     * @return 已完成数达到已启动数后完成。
     */
    auto WaitForMultiTasks(const std::shared_ptr<MultiRootState> &State)
        -> Net::awaitable<void>
    {
        while (State->TasksCompleted < State->TasksStarted)
            co_await State->TasksDone.async_receive(Net::use_awaitable);
    }

    /**
     * @brief 停机时等待已登记的子任务完成。
     * @param State 场景共享指针的引用，须保持有效直至协程完成。
     * @return 请求停止且子任务完成后返回 true；未请求停止时返回 false。
     */
    auto ExitForMultiStop(const std::shared_ptr<MultiRootState> &State)
        -> Net::awaitable<bool>
    {
        if (!State->StopRequested) co_return false;
        co_await WaitForMultiTasks(State);
        co_return true;
    }

    /**
     * @brief 协调两个根的接入、关闭、回显及排空。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @return 等待场景协调结束及已登记子任务完成；等待异常可传播。
     */
    auto RunMultiScenario(const std::shared_ptr<MultiRootState> &State)
        -> Net::awaitable<void>
    {
        State->CoordinatorStage = "spawn";
        for (std::size_t Index = 0; Index < 2; ++Index)
        {
            Net::co_spawn(State->Io, RunMultiBackend(State, Index),
                [State](std::exception_ptr Error) { CompleteMultiTask(State, std::move(Error)); });
            ++State->TasksStarted;
            Net::co_spawn(State->Io, RunMultiServer(State, Index),
                [State](std::exception_ptr Error) { CompleteMultiTask(State, std::move(Error)); });
            ++State->TasksStarted;
            Net::co_spawn(State->Io, RunMultiClient(State, Index),
                [State](std::exception_ptr Error) { CompleteMultiTask(State, std::move(Error)); });
            ++State->TasksStarted;
        }
        for (std::size_t Index = 0; Index < 2; ++Index)
        {
            State->CoordinatorStage = "wait-root-backend-" + std::to_string(Index);
            co_await State->RootReady.async_receive(Net::use_awaitable);
            if (co_await ExitForMultiStop(State)) co_return;
            co_await State->BackendReady.async_receive(Net::use_awaitable);
            if (co_await ExitForMultiStop(State)) co_return;
        }
        State->CoordinatorStage = "wait-first-echo";
        co_await State->FirstEcho.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        State->CoordinatorStage = "wait-second-pending";
        co_await State->SecondPending.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        if (State->Failure)
        {
            co_await WaitForMultiTasks(State);
            co_return;
        }
        State->ConnectionsBeforeClose = State->Record->Runtime()->ActiveConnections();
        State->StreamsBeforeClose = State->Record->Runtime()->ActiveStreams();
        State->Root[0]->Close();
        (void)State->FirstCloseRequest.try_send(boost::system::error_code{});
        State->CoordinatorStage = "wait-root0-done";
        co_await State->RootDone.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        State->CoordinatorStage = "wait-first-client-close";
        co_await State->FirstClientClosed.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        State->CoordinatorStage = "wait-first-backend-eof";
        co_await State->FirstBackendEof.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        State->ConnectionsAfterFirstClose = State->Record->Runtime()->ActiveConnections();
        State->StreamsAfterFirstClose = State->Record->Runtime()->ActiveStreams();
        State->FirstRootClosedSiblingActive = State->RootReturned[0] && !State->RootReturned[1] &&
            !State->ClientReadReturned[1] && State->ConnectionsAfterFirstClose == 1U &&
            State->StreamsAfterFirstClose == 1U;
        (void)State->SecondEchoGate.try_send(boost::system::error_code{});
        State->CoordinatorStage = "wait-second-echo";
        co_await State->SecondEcho.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        for (std::size_t Index = 0; Index < 2; ++Index)
        {
            Net::co_spawn(State->Io, RunMultiDrain(State, Index),
                [State](std::exception_ptr Error) { CompleteMultiTask(State, std::move(Error)); });
            ++State->TasksStarted;
        }
        State->CoordinatorStage = "wait-drain-entered";
        co_await State->DrainEntered.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        co_await State->DrainEntered.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        State->CoordinatorStage = "wait-drain-done";
        co_await State->DrainDone.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        co_await State->DrainDone.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        State->CoordinatorStage = "wait-second-close";
        co_await State->RootDone.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        co_await State->BackendDone.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        co_await State->BackendDone.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        co_await State->ClientFinished.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        co_await State->ClientFinished.async_receive(Net::use_awaitable);
        if (co_await ExitForMultiStop(State)) co_return;
        const auto CatalogDrain = co_await State->Bound->Drain();
        State->CatalogDrained = static_cast<bool>(CatalogDrain);
        if (!CatalogDrain)
        {
            State->CatalogDrainFailure = CatalogDrain.error();
            State->FailureMessage = "multi-root catalog drain failed: " +
                DescribeMuxFailure(CatalogDrain.error());
        }
        State->ConnectionsAfterDrain = State->Record->Runtime()->ActiveConnections();
        State->StreamsAfterDrain = State->Record->Runtime()->ActiveStreams();
        State->CoordinatorStage = "done";
        State->Deadline.cancel();
        co_await WaitForMultiTasks(State);
    }

    /**
     * @brief 释放场景持有的子流、根绑定、端点和账户资源。
     * @param State 待清理的共享场景状态。
     */
    auto CleanupMultiRoot(const std::shared_ptr<MultiRootState> &State)
        -> void
    {
        State->WeakRecord = State->Record;
        for (auto &Value : State->Child)
        {
            Value.reset();
        }
        for (auto &Value : State->ClientMux)
        {
            Value.reset();
        }
        for (auto &Value : State->Root)
        {
            Value.reset();
        }
        for (auto &Value : State->Factory)
        {
            Value.reset();
        }
        for (auto &Value : State->RootBinding)
        {
            Value.reset();
        }
        State->Bound.reset();
        for (auto &Value : State->Client)
        {
            Value.reset();
        }
        for (auto &Value : State->Server)
        {
            Value.reset();
        }
        for (const auto &Value : State->BackendAcceptor)
        {
            if (Value)
            {
                boost::system::error_code Error;
                Value->close(Error);
            }
        }
        State->Egress.reset();
        State->Record.reset();
        State->Directory.reset();
        State->AdmissionPublication.reset();
        State->Pin.reset();
    }

    /**
     * @brief 准备并驱动指定协议族的双根场景。
     * @param Family 场景使用的协议族。
     * @return 准备失败或事件循环和清理结束后返回共享场景状态。
     */
    auto MultiRootScenario(const ProtocolFamily Family)
        -> std::shared_ptr<MultiRootState>
    {
        auto State = std::make_shared<MultiRootState>(Family);
        State->DebugState("sync-constructed");
        if (!PrepareMultiRoot(State))
        {
            State->DebugState("prepare-failed");
            return State;
        }
        State->DebugState("prepare-complete");
        State->CoordinatorStage = "io-run-start";
        State->DebugState("io-run-start");
        Net::co_spawn(State->Io, RunMultiScenario(State),
            [State](std::exception_ptr Error) { if (Error) { State->Failure = Error; State->Stop("scenario-handler"); } });
        Net::co_spawn(State->Io, RunMultiWatchdog(State),
            [State](std::exception_ptr Error) { if (Error) { State->Failure = Error; State->Stop("watchdog-handler"); } });
        State->Io.run();
        CleanupMultiRoot(State);
        return State;
    }

    /**
     * @brief 断言双根场景的结果和资源退休状态。
     * @param State 待检查的场景状态；为空时测试失败。
     */
    auto VerifyMultiRootScenario(const std::shared_ptr<MultiRootState> &State)
        -> void
    {
        ASSERT_TRUE(State);
        EXPECT_FALSE(State->Failure);
        EXPECT_FALSE(State->TimedOut) << State->FailureMessage;
        EXPECT_TRUE(State->SetupError.empty()) << State->SetupError;
        EXPECT_TRUE(State->LoopbackBound);
        EXPECT_TRUE(State->NoColdAuthentication);
        EXPECT_TRUE(State->DistinctFactories);
        EXPECT_TRUE(State->DistinctRootBindings);
        EXPECT_TRUE(State->FirstEchoed);
        EXPECT_TRUE(State->SecondPendingSignaled);
        EXPECT_TRUE(State->SecondBackendEchoed);
        EXPECT_TRUE(State->SecondPayloadEchoed);
        EXPECT_EQ(State->Dials, 2U);
        EXPECT_TRUE(State->Authenticated[0]);
        EXPECT_TRUE(State->Authenticated[1]);
        EXPECT_TRUE(State->LeaseValid[0]);
        EXPECT_TRUE(State->LeaseValid[1]);
        EXPECT_TRUE(State->BackendReceived[0]);
        EXPECT_TRUE(State->BackendReceived[1]);
        EXPECT_EQ(State->BackendBytes[0], MultiRootPayload(0).size());
        EXPECT_EQ(State->BackendBytes[1], MultiRootPayload(1).size());
        EXPECT_TRUE(State->FirstRootClosedSiblingActive);
        EXPECT_TRUE(State->DrainSucceeded[0]) << DescribeMuxFailure(State->DrainFailure[0]);
        EXPECT_TRUE(State->DrainSucceeded[1]) << DescribeMuxFailure(State->DrainFailure[1]);
        EXPECT_TRUE(State->CatalogDrained)
            << State->FailureMessage << " " << DescribeMuxFailure(State->CatalogDrainFailure);
        ASSERT_TRUE(State->UseState);
        EXPECT_EQ(State->UseState->Outstanding(), 0U);
        EXPECT_FALSE(State->DrainFailed[0]);
        EXPECT_FALSE(State->DrainFailed[1]);
        EXPECT_TRUE(State->RootReturned[0]);
        EXPECT_TRUE(State->RootReturned[1]);
        EXPECT_TRUE(State->RunStatus[0]) << DescribeMuxResult(State->RunStatus[0]);
        EXPECT_TRUE(State->RunStatus[1]) << DescribeMuxResult(State->RunStatus[1]);
        EXPECT_TRUE(State->ClientReadReturned[1]);
        EXPECT_TRUE(State->BackendClosed[0]);
        EXPECT_TRUE(State->BackendClosed[1]);
        EXPECT_TRUE(State->BackendPeerClosed[0]);
        EXPECT_TRUE(State->BackendPeerClosed[1]);
        EXPECT_EQ(State->ConnectionsBeforeClose, 2U);
        EXPECT_EQ(State->StreamsBeforeClose, 2U);
        EXPECT_EQ(State->ConnectionsAfterFirstClose, 1U);
        EXPECT_EQ(State->StreamsAfterFirstClose, 1U);
        EXPECT_EQ(State->ConnectionsAfterDrain, 0U);
        EXPECT_EQ(State->StreamsAfterDrain, 0U);
        EXPECT_TRUE(State->WeakRoot[0].expired());
        EXPECT_TRUE(State->WeakRoot[1].expired());
        EXPECT_EQ(State->TasksCompleted, State->TasksStarted);
        EXPECT_TRUE(State->WeakRecord.expired());
        EXPECT_TRUE(State->WeakGeneration.expired());
        if (State->Failure)
        {
            try
            {
                std::rethrow_exception(State->Failure);
            }
            catch (const std::exception &Error)
            {
                ADD_FAILURE() << Error.what();
            }
        }
    }
} // namespace
