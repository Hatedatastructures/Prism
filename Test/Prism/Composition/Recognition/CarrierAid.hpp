/**
 * @file CarrierAid.hpp
 * @brief RecognitionCarrier.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

#include "../../Protocols/Ws/Admission/FactHelp.hpp"
#include <gtest/gtest.h>
#include <TestSupport/Fixtures/StreamFact.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <string>
#include <stdexcept>
#include <span>
#include <system_error>
#include <vector>

#include <Prism/Composition/Recognition/TlsFactory.hpp>
#include <Prism/Composition/Recognition/Shadowtls.hpp>
#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Composition/Recognition/CandReg.hpp>
#include <Prism/Protocols/Shadowtls/Shadowtls.hpp>
#include <Prism/Protocols/Anytls/Anytls.hpp>
#include <Prism/Protocols/Gun/Gun.hpp>
#include <Prism/Protocols/Xhttp/Xhttp.hpp>
#include <Prism/Protocols/Ws/WsStream.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>
#include <Prism/Runtime/Recognition/Pipeline.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include "HelloKit.hpp"

namespace
{

    /** @brief 测试使用的 Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief Composition 识别层命名空间别名。 */
    namespace Composition = Prism::Composition::Recognition;

    /** @brief 记录载体握手的客户端错误、提交结果和异常。 */
    struct HandshakeRun
    {
        /** @brief 客户端握手返回的错误。 */
        Prism::Error ClientError{Prism::Error::None};

        /** @brief 服务端候选提交结果。 */
        Core::CommitResult Commit;

        /** @brief 任一侧协程完成回调携带的首个异常。 */
        std::exception_ptr Exception;
    };
    /** @brief 持有载体握手测试的事件循环与运行状态。 */
    struct HandshakeState
    {
        /**
         * @brief 绑定记录客户端和服务端完成状态的事件循环。
         * @param Context 两侧协程共同运行和停止的事件循环。
         */
        explicit HandshakeState(Net::io_context& Context) : Io(Context)
        {
        }

        /**
         * @brief 合并一侧协程完成，并在两侧完成后停止事件循环。
         * @param Error 该侧协程完成异常；仅保存首个异常。
         */
        void Complete(std::exception_ptr Error)
        {
            if (Error && !Result.Exception)
            {
                Result.Exception = Error;
            }
            ++Completed;
            if (Completed == 2)
            {
                Io.stop();
            }
        }

        /** @brief 两侧协程运行使用的事件循环。 */
        Net::io_context& Io;

        /** @brief 客户端结果和服务端提交结果。 */
        HandshakeRun Result;

        /** @brief 已执行完成回调的协程数量。 */
        std::size_t Completed{0};
    };

    /**
     * @brief 客户侧握手执行函数。
     * @param 1 按值接收并在握手期间持有共享载体的参数。
     * @return 等待握手结束并交付客户端错误。
     */
    using ClientHandshakeFn = std::function<Net::awaitable<Prism::Error>(Prism::SharedIoCarrier)>;

    /**
     * @brief 关闭测试传输并等待本层活动预约全部退栈。
     * @param Transport 可空的共享传输；为空时直接返回。
     * @return 等待关闭请求和 activity 排空，失败由测试断言记录。
     */
    auto CloseAndDrain(Prism::SharedIoCarrier Transport)
        -> Net::awaitable<void>
    {
        if (!Transport)
        {
            co_return;
        }
        const auto CloseResult = Transport->Close();
        EXPECT_TRUE(CloseResult);
        const auto DrainResult = co_await Transport->Activity()->Drain();
        EXPECT_TRUE(DrainResult);
    }

    /**
     * @brief 用内存传输运行一次服务端提交和客户端握手。
     * @param Binding 按值移交并同步取用的 TLS 候选绑定。
     * @param Client 按值移交的客户端握手函数。
     * @return 两侧完成后的客户端错误、提交结果和首个异常。
     */
    auto RunConcreteHandshake(Composition::TlsCandidateBinding Binding, ClientHandshakeFn Client)
        -> HandshakeRun
    {
        Net::io_context Io;
        auto [Writer, Reader] = Prism::MakeMemoryPair(Io.get_executor());
        auto ClientRaw = std::make_shared<Prism::MemStream>(std::move(Writer));
        auto ServerRaw = std::make_shared<Prism::MemStream>(std::move(Reader));
        auto State = std::make_shared<HandshakeState>(Io);
        Net::co_spawn(
            Io,
            [ServerRaw, Binding = std::move(Binding), State]() mutable -> Net::awaitable<void>
            {
                Core::CommitContext Context;
                Context.Candidate = Binding.Spec.Id;
                Context.Inbound = ServerRaw;
                Context.Bytes = Prism::Tests::WsFactorySupport::WebSocketTestBytes();
                State->Result.Commit = co_await Binding.Spec.Commit(std::move(Context));
                co_await CloseAndDrain(State->Result.Commit.Transport);
            },
            [State](std::exception_ptr Error) { State->Complete(Error); });
        Net::co_spawn(
            Io, [ClientRaw, Client = std::move(Client), State]() mutable -> Net::awaitable<void>
            { State->Result.ClientError = co_await Client(ClientRaw); },
            [State](std::exception_ptr Error) { State->Complete(Error); });
        Io.run();
        if (State->Result.Exception)
        {
            try
            {
                std::rethrow_exception(State->Result.Exception);
            }
            catch (const std::exception& Error)
            {
                ADD_FAILURE() << Error.what();
            }
            catch (...)
            {
                ADD_FAILURE() << "unknown coroutine exception";
            }
        }
        auto Result = std::move(State->Result);
        Result.Commit.Transport.reset();
        State.reset();
        return Result;
    }
    /** @brief 记录 WebSocket 接入的失败和调用次数。 */
    struct WsAcceptState
    {
        /** @brief 最近一次 WebSocket 接入失败。 */
        Prism::Fault::Failure Failure{};

        /** @brief WebSocket 接入函数已调用次数。 */
        std::size_t Calls{0};

        /**
         * @brief 执行一次 WebSocket 服务端接入并记录失败。
         * @param Input 按值移交的入站载体、预读字节和接入上下文。
         * @return 等待接入结束，成功交付载体，失败交付错误码。
         */
        auto Run(Core::CarrierAcceptInput Input)
            -> Net::awaitable<Core::CarrierAcceptResult>
        {
            ++Calls;
            Failure = {};
            auto Accepted = co_await Prism::Ws::Accept(
                Prism::Ws::AcceptOptions{std::move(Input.Inbound), std::move(Input.Bytes), {}});
            Core::CarrierAcceptResult Result;
            if (!Accepted)
            {
                Failure = Accepted.error();
                Result.Code = Failure.Code;
                Result.NativeError = Failure.Native;
                co_return Result;
            }
            if (!Accepted->Connection)
            {
                Failure = {Prism::Fault::Code::ProtocolError};
                Result.Code = Failure.Code;
                co_return Result;
            }
            Result.Transport = Prism::SharedIoCarrier(std::move(Accepted->Connection));
            co_return Result;
        }
    };

    /**
     * @brief 创建共享调用状态的 WebSocket 接入回调。
     * @param State 回调生命周期内共享持有的失败与调用计数状态。
     * @return 可复制且同步返回对应 awaitable 的接入函数。
     */
    auto MakeWsAccept(const std::shared_ptr<WsAcceptState>& State)
        -> Composition::CarrierAcceptFn
    {
        return [State](Core::CarrierAcceptInput Input) { return State->Run(std::move(Input)); };
    }

    /** @brief AnyTLS 协议对测试发送的固定六字节负载。 */
    inline constexpr std::array<std::byte, 6> AnytlsPayload{
        std::byte{0x50}, std::byte{0x72}, std::byte{0x69}, std::byte{0x73}, std::byte{0x6D}, std::byte{0x21}};
    /** @brief 保存 AnyTLS 协议测试的密码和负载选项。 */
    struct AnytlsProtocolOptions
    {
        /** @brief AnyTLS 客户端密码。 */
        std::string ClientPassword;

        /** @brief AnyTLS 服务端密码。 */
        std::string ServerPassword;

        /** @brief 客户端连接后是否发送固定测试负载。 */
        bool TransferPayload{false};
    };
    /** @brief 记录 AnyTLS 协议测试的客户端与服务端结果。 */
    struct AnytlsProtocolOutcome
    {
        /** @brief AnyTLS 客户端连接失败。 */
        Prism::Fault::Failure ClientError;

        /** @brief AnyTLS 服务端接入失败。 */
        Prism::Fault::Failure ServerError;

        /** @brief 客户端是否连接成功。 */
        bool ClientConnected{false};

        /** @brief 服务端是否接入成功。 */
        bool ServerConnected{false};

        /** @brief 三秒协议期限是否先到期。 */
        bool TimedOut{false};

        /** @brief 服务端读取结果对应的原生错误。 */
        std::error_code ReadError;

        /** @brief 客户端写入结果对应的原生错误。 */
        std::error_code WriteError;

        /** @brief 服务端实际读取的字节数。 */
        std::size_t ReadBytes{0};

        /** @brief 客户端实际写入的字节数。 */
        std::size_t WrittenBytes{0};

        /** @brief 服务端收到的固定容量负载。 */
        std::array<std::byte, AnytlsPayload.size()> Received{};

        /** @brief 任一侧协程完成回调携带的首个异常。 */
        std::exception_ptr Exception;
    };
    /** @brief 持有 AnyTLS 协议测试的选项、超时和运行状态。 */
    struct AnytlsProtocolState
    {
        /**
         * @brief 创建带协议期限和已协商选项的测试状态。
         * @param Context 协议期限计时器使用的事件循环。
         * @param Options 按值移交的客户端、服务端选项。
         */
        AnytlsProtocolState(Net::io_context& Context, AnytlsProtocolOptions Options)
            : Deadline(Context), Options(std::move(Options))
        {
        }

        /**
         * @brief 合并一侧完成，并在两侧完成后取消协议期限。
         * @param Error 该侧完成异常；仅保存首个异常。
         */
        auto Complete(std::exception_ptr Error)
            -> void
        {
            if (Error && !Outcome.Exception)
            {
                Outcome.Exception = Error;
            }
            ++Completed;
            if (Completed == 2)
            {
                (void)Deadline.cancel();
            }
        }

        /** @brief 限制协议对运行三秒的计时器。 */
        Net::steady_timer Deadline;

        /** @brief 客户端和服务端密码及负载开关。 */
        AnytlsProtocolOptions Options;

        /** @brief 两侧连接、读写和超时结果。 */
        AnytlsProtocolOutcome Outcome;

        /** @brief 已执行完成回调的协议协程数量。 */
        std::size_t Completed{0};
    };

    /**
     * @brief 持有 AnyTLS 协议对的超时回调及其原始传输 owner。
     * @details 仅无错误时标记超时并关闭两端。
     */
    struct AnytlsProtocolTimeout final
    {
        /** @brief 保存超时结果的共享场景状态。 */
        std::shared_ptr<AnytlsProtocolState> State;
        /** @brief 持有的客户端原始载体。 */
        Prism::SharedIoCarrier ClientRaw;
        /** @brief 持有的服务端原始载体。 */
        Prism::SharedIoCarrier ServerRaw;

        /**
         * @brief 处理定时器完成事件。
         * @param Error 定时器完成状态；有错误时不关闭载体。
         */
        auto operator()(boost::system::error_code Error) const
            -> void
        {
            if (Error)
            {
                return;
            }
            State->Outcome.TimedOut = true;
            const auto ClientCloseResult = ClientRaw->Close();
            const auto ServerCloseResult = ServerRaw->Close();
            EXPECT_TRUE(ClientCloseResult);
            EXPECT_TRUE(ServerCloseResult);
        }
    };

    /**
     * @brief 执行 AnyTLS 服务端接入、一次读取和载体关闭排空。
     * @param State 记录连接、读取和异常结果的状态。
     * @param Inbound 按值移交的入站共享载体。
     * @return 等待接入、读取和成功连接关闭排空结束。
     */
    auto RunAnytlsAccept(std::shared_ptr<AnytlsProtocolState> State, Prism::SharedIoCarrier Inbound)
        -> Net::awaitable<void>
    {
        const Prism::Anytls::ServerConfig Config{State->Options.ServerPassword};
        auto Accepted = co_await Prism::Anytls::Accept(std::move(Inbound), Config);
        if (!Accepted)
        {
            State->Outcome.ServerError = Accepted.error();
            State->Outcome.ServerConnected = false;
            co_return;
        }
        State->Outcome.ServerError = {};
        State->Outcome.ServerConnected = true;
        auto Conn = std::move(*Accepted);
        const auto Read = co_await Conn->ReadSome(State->Outcome.Received);
        State->Outcome.ReadError = Prism::Fault::ToNative(Read.Failure);
        State->Outcome.ReadBytes = Read.Bytes;
        co_await CloseAndDrain(Conn);
    }

    /**
     * @brief 执行 AnyTLS 客户端连接、可选写入和载体关闭排空。
     * @param State 记录连接和写入结果的状态。
     * @param Inbound 按值移交的入站共享载体。
     * @return 等待连接、可选写入和成功连接关闭排空结束。
     */
    auto RunAnytlsConnect(std::shared_ptr<AnytlsProtocolState> State, Prism::SharedIoCarrier Inbound)
        -> Net::awaitable<void>
    {
        const Prism::Anytls::ClientConfig Config{State->Options.ClientPassword};
        auto Connected = co_await Prism::Anytls::Connect(std::move(Inbound), Config);
        if (!Connected)
        {
            State->Outcome.ClientError = Connected.error();
            State->Outcome.ClientConnected = false;
            co_return;
        }
        State->Outcome.ClientError = {};
        State->Outcome.ClientConnected = true;
        auto Conn = std::move(*Connected);
        if (State->Options.TransferPayload)
        {
            const auto Write = co_await Conn->WriteSome(AnytlsPayload);
            State->Outcome.WriteError = Prism::Fault::ToNative(Write.Failure);
            State->Outcome.WrittenBytes = Write.Bytes;
        }
        co_await CloseAndDrain(Conn);
    }

    /**
     * @brief 通过内存传输运行完整 AnyTLS 客户端服务端协议对。
     * @param Options 按值移交的密码和负载选项。
     * @return 两侧结果；停止事件循环后关闭并排空原始载体。
     */
    auto RunAnytlsProtocolPair(AnytlsProtocolOptions Options)
        -> AnytlsProtocolOutcome
    {
        Net::io_context Io;
        auto [Writer, Reader] = Prism::MakeMemoryPair(Io.get_executor());
        Prism::SharedIoCarrier ClientRaw = std::make_shared<Prism::MemStream>(std::move(Writer));
        Prism::SharedIoCarrier ServerRaw = std::make_shared<Prism::MemStream>(std::move(Reader));
        auto State = std::make_shared<AnytlsProtocolState>(Io, std::move(Options));
        State->Deadline.expires_after(std::chrono::seconds(3));
        State->Deadline.async_wait(AnytlsProtocolTimeout{State, ClientRaw, ServerRaw});

        const auto Complete = [State](std::exception_ptr Error) { State->Complete(Error); };
        Net::co_spawn(Io, RunAnytlsAccept(State, ServerRaw), Complete);
        Net::co_spawn(Io, RunAnytlsConnect(State, ClientRaw), Complete);
        Io.run();
        const auto ClientCloseResult = ClientRaw->Close();
        const auto ServerCloseResult = ServerRaw->Close();
        EXPECT_TRUE(ClientCloseResult);
        EXPECT_TRUE(ServerCloseResult);
        return std::move(State->Outcome);
    }

    /**
     * @brief 执行一次测试 WebSocket 客户端连接并关闭排空。
     * @param Inbound 按值移交并连接的共享载体。
     * @param Host 按值移交的 WebSocket 主机名。
     * @return 连接及排空成功时返回 None，否则返回 IoError。
     */
    auto RunWsClient(Prism::SharedIoCarrier Inbound, std::string Host)
        -> Net::awaitable<Prism::Error>
    {
        auto Connected =
            co_await Prism::Ws::Connect(Prism::Tests::WsFactorySupport::MakeConnectOptionsForTest(
                std::move(Inbound), Prism::Ws::ClientOptions{std::move(Host)}));
        if (!Connected)
        {
            co_return Prism::Error::IoError;
        }
        auto Connection = std::move(Connected->Connection);
        co_await CloseAndDrain(Connection);
        co_return Prism::Error::None;
    }

    /**
     * @brief 写入缺少 WebSocket 升级头的无效客户端请求。
     * @param Inbound 按值持有并写入的共享载体。
     * @param Host 忽略的测试主机参数。
     * @return 完整写入时返回 None，写入失败返回 IoError。
     */
    auto RunBadWsClient(Prism::SharedIoCarrier Inbound, std::string Host)
        -> Net::awaitable<Prism::Error>
    {
        (void)Host;
        const std::string Request = "GET / HTTP/1.1\r\nHost: edge.example\r\n\r\n";
        std::error_code Error;
        const auto Write = co_await Inbound->WriteSome(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Request.data()), Request.size()));
        Error = Prism::Fault::ToNative(Write.Failure);
        if (Error)
        {
            co_return Prism::Error::IoError;
        }
        co_return Prism::Error::None;
    }

    /**
     * @brief 将字符串复制为字节快照存储。
     * @param Data 调用期间借用的源字符串。
     * @return 持有独立字节存储的快照。
     */
    auto SnapshotOf(std::string_view Data)
        -> Core::ProbeSnapshot
    {
        auto Storage = std::make_shared<std::vector<std::byte>>();
        Storage->reserve(Data.size());
        for (const auto Character : Data)
        {
            Storage->push_back(static_cast<std::byte>(static_cast<unsigned char>(Character)));
        }
        Core::ProbeSnapshot Snapshot;
        Snapshot.Storage = std::move(Storage);
        return Snapshot;
    }

    /**
     * @brief 在独立事件循环中同步驱动一次候选准备协程。
     * @param Prepare 按值移交的准备函数。
     * @param Context 按值移交的准备上下文。
     * @return 准备协程成功交付的结果。
     */
    auto RunPrepare(Core::PrepareFn Prepare, Core::PrepareContext Context)
        -> Core::PrepareResult
    {
        Net::io_context Io;
        Core::PrepareResult Result;
        std::exception_ptr Failure;
        Net::co_spawn(Io, Prepare(std::move(Context)),
                      [&Result, &Failure, &Io](std::exception_ptr Error, Core::PrepareResult Value)
                      {
                          Failure = std::move(Error);
                          if (!Failure)
                          {
                              Result = std::move(Value);
                          }
                          Io.stop();
                      });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        return Result;
    }
    /** @brief 记录 AnyTLS 候选接入的结果和异常。 */
    struct AnytlsCandidateAcceptOutcome
    {
        /** @brief 候选接入最终错误码。 */
        Prism::Fault::Code Code{Prism::Fault::Code::ProtocolError};

        /** @brief 接入结果是否声明为 mux。 */
        bool IsMux{false};

        /** @brief 接入结果是否声明协议认证成功。 */
        bool ProtocolAuthenticated{false};

        /** @brief 接入结果是否携带传输。 */
        bool HasTransport{false};

        /** @brief mux 结果是否携带 session owner。 */
        bool HasOwner{false};

        /** @brief 接入协程完成回调携带的异常。 */
        std::exception_ptr Exception;
    };
    /** @brief 持有 AnyTLS 候选接入的绑定和客户端载体。 */
    struct AnytlsCandidateAcceptState
    {
        /** @brief 被测 AnyTLS 候选绑定。 */
        Composition::CandidateBinding Binding;

        /** @brief 向服务端写入认证帧的客户端载体。 */
        Prism::SharedIoCarrier Client;

        /** @brief 交给候选接入函数的服务端载体。 */
        Prism::SharedIoCarrier Server;

        /** @brief 候选接入使用的字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;

        /** @brief 发送前按值持有的认证帧。 */
        std::string Frame;

        /** @brief 接入结果和异常。 */
        AnytlsCandidateAcceptOutcome Outcome;
    };

    /**
     * @brief 循环写入完整帧并允许底层部分写入。
     * @param Transport 非空共享载体，须有效至等待结束。
     * @param Frame 按值持有并借出至每次写入结束的帧。
     * @return 全部字节写入时返回 true；错误、零进度或越界进度返回 false。
     */
    auto WriteFrame(Prism::SharedIoCarrier Transport, std::string Frame)
        -> Net::awaitable<bool>
    {
        std::size_t Offset = 0;
        while (Offset < Frame.size())
        {
            std::error_code Error;
            const auto Bytes = std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(Frame.data() + Offset), Frame.size() - Offset);
            const auto Write = co_await Transport->WriteSome(Bytes);
            Error = Prism::Fault::ToNative(Write.Failure);
            const auto Written = Write.Bytes;
            if (Error || Written == 0 || Written > Frame.size() - Offset)
            {
                co_return false;
            }
            Offset += Written;
        }
        co_return true;
    }

    /**
     * @brief 发送认证帧、执行候选接入并收口返回的 mux 与传输。
     * @param State 提供双端载体、字节池、帧和结果存储。
     * @return 等待写帧、接入、mux 排空及所有传输关闭排空结束。
     */
    auto RunAnytlsCandidateAccept(std::shared_ptr<AnytlsCandidateAcceptState> State)
        -> Net::awaitable<void>
    {
        if (!co_await WriteFrame(State->Client, std::move(State->Frame)))
        {
            State->Outcome.Code = Prism::Fault::Code::IoError;
            co_return;
        }
        Prism::Contract::ProtocolDataPlane Context;
        auto Inbound = State->Server;
        auto GenerationUseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Accepted = co_await State->Binding.Accept->Accept(
            Prism::Contract::StreamAcceptInput{std::move(Inbound),
                                               {},
                                               std::move(State->Bytes),
                                               std::move(GenerationUseState)});
        if (Accepted)
        {
            State->Outcome.Code = Prism::Fault::Code::Success;
            Context = std::move(*Accepted);
            Inbound = Context.Transport();
        }
        else
        {
            State->Outcome.Code = Accepted.error().Code;
        }
        State->Outcome.IsMux = Context.IsMux();
        State->Outcome.ProtocolAuthenticated = Context.ProtocolAuthenticated;
        const auto Transport = Context.Transport();
        State->Outcome.HasTransport = static_cast<bool>(Transport);
        if (const auto* Mux = Context.Mux())
        {
            State->Outcome.HasOwner = bool(Mux->Session);
            if (Mux->Session)
            {
                const auto Session = Mux->Session;
                Session->Close();
                const auto Activity = Session->Activity();
                EXPECT_NE(Activity, nullptr);
                if (Activity)
                {
                    const auto Drained = co_await Activity->Drain();
                    EXPECT_TRUE(Drained);
                    EXPECT_TRUE(Activity->IsRetired());
                    EXPECT_TRUE(Session->IsRetired());
                }
            }
        }
        if (Transport)
        {
            co_await CloseAndDrain(Transport);
        }
        co_await CloseAndDrain(State->Client);
        co_await CloseAndDrain(State->Server);
    }

    /**
     * @brief 为内存传输建立状态并运行一次 AnyTLS 候选接入。
     * @param Binding 按值移交的候选绑定。
     * @param Frame 按值移交的认证帧。
     * @return 候选结果及完成回调异常；返回前关闭原始载体。
     */
    auto RunAnytlsCandidateAccept(Composition::CandidateBinding Binding, std::string Frame)
        -> AnytlsCandidateAcceptOutcome
    {
        Net::io_context Io;
        auto [Writer, Reader] = Prism::MakeMemoryPair(Io.get_executor());
        auto State = std::make_shared<AnytlsCandidateAcceptState>(
            AnytlsCandidateAcceptState{std::move(Binding),
                                       std::make_shared<Prism::MemStream>(std::move(Writer)),
                                       std::make_shared<Prism::MemStream>(std::move(Reader)),
                                       Prism::Tests::WsFactorySupport::WebSocketTestBytes(),
                                       std::move(Frame),
                                       {}});
        Net::co_spawn(Io, RunAnytlsCandidateAccept(State),
                      [State](std::exception_ptr Error) { State->Outcome.Exception = Error; });
        Io.run();
        const auto ClientCloseResult = State->Client->Close();
        const auto ServerCloseResult = State->Server->Close();
        EXPECT_TRUE(ClientCloseResult);
        EXPECT_TRUE(ServerCloseResult);
        return std::move(State->Outcome);
    }

    /**
     * @brief 构造带指定填充长度的 AnyTLS 认证帧。
     * @param Password 借用并编码的认证密码。
     * @param PadLen 追加的空填充字节数。
     * @return 返回拥有型认证帧；构建错误由测试断言记录。
     */
    auto MakeAnytlsAuthFrame(std::string_view Password, const std::uint16_t PadLen = 0)
        -> std::string
    {
        std::string Frame;
        EXPECT_EQ(Prism::Anytls::BuildAuthFrame(Password, PadLen, Frame), Prism::Error::None);
        return Frame;
    }

} // namespace
