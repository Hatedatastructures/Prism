/**
 * @file Factory.hpp
 * @brief XHTTP 工厂端到端场景的客户端和服务端协程。
 */
#pragma once

#include "StreamOne.hpp"

namespace
{
    /** @brief 保存工厂客户端的载体、TLS 上下文与配置。 */
    struct FactoryClientRequest final
    {
        /** @brief 客户端工厂接收的原始共享传输。 */
        SharedIoCarrier Raw;
        /** @brief 客户端 TLS 握手使用的共享上下文。 */
        SharedSslContext Context;
        /** @brief 客户端工厂使用的 XHTTP 配置。 */
        Xhttp::Config Config;
        /** @brief 客户端请求使用的 HTTP Host。 */
        std::string Host;
        /** @brief 客户端发送并校验的测试负载。 */
        std::string Payload;
        /** @brief 客户端最终成功状态的共享结果。 */
        std::shared_ptr<bool> Succeeded;
        /** @brief 可选的分离场景阶段与错误记录。 */
        std::shared_ptr<FactoryScenarioRequest::SplitTrace> Trace;
    };

    /** @brief 保存工厂服务端的载体、TLS 上下文与配置。 */
    struct FactoryServerRequest final
    {
        /** @brief 服务端工厂接收的原始共享传输。 */
        SharedIoCarrier Raw;
        /** @brief 服务端 TLS 握手使用的共享上下文。 */
        SharedSslContext Context;
        /** @brief 服务端工厂使用的 XHTTP 配置。 */
        Xhttp::Config Config;
        /** @brief 服务端读取并回显的测试负载。 */
        std::string Payload;
        /** @brief 服务端最终成功状态的共享结果。 */
        std::shared_ptr<bool> Succeeded;
        /** @brief 可选的分离场景阶段与错误记录。 */
        std::shared_ptr<FactoryScenarioRequest::SplitTrace> Trace;
    };

    /**
     * @brief 选择客户端完成后记录的处理阶段。
     * @param Succeeded 客户端业务是否成功。
     * @return 成功返回 payload 与 end-stream 阶段，否则返回 payload 不匹配阶段。
     */
    [[nodiscard]] auto SelectClientStage(const bool Succeeded)
        -> const char *
    {
        if (Succeeded)
        {
            return "response:payload+end-stream";
        }
        return "response:payload-mismatch";
    }

    /**
     * @brief 选择服务端写入后记录的处理阶段。
     * @param Succeeded 服务端写入是否成功。
     * @return 成功返回 write:ok，否则返回 write:failed。
     */
    [[nodiscard]] auto SelectServerStage(const bool Succeeded)
        -> const char *
    {
        if (Succeeded)
        {
            return "write:ok";
        }
        return "write:failed";
    }

    /**
     * @brief 选择服务端写入关闭后记录的处理阶段。
     * @param Succeeded 写方向关闭是否成功。
     * @return 成功返回 write-shutdown:ok，否则返回 write-shutdown:failed。
     */
    [[nodiscard]] auto SelectShutdownStage(const bool Succeeded)
        -> const char *
    {
        if (Succeeded)
        {
            return "write-shutdown:ok";
        }
        return "write-shutdown:failed";
    }

    /**
     * @brief 建立工厂客户端、写入负载并校验回显和关闭。
     * @param Request 按值接管的客户端资源、配置和结果位置。
     * @return 等待客户端 I/O、关闭与排空结束，结果写入 Request.Succeeded。
     */
    auto RunFactoryClient(FactoryClientRequest Request)
        -> Net::awaitable<void>
    {
        *Request.Succeeded = false;
        if (Request.Trace)
            Request.Trace->ClientStage = "connect:start";
        auto Connected = co_await Xhttp::Connect(
            Xhttp::ClientConnectRequest{std::move(Request.Raw), Request.Context.get(), Request.Config,
                                        Request.Host});
        if (!Connected)
        {
            if (Request.Trace)
                Request.Trace->ClientStage = "connect:failed";
            co_return;
        }
        if (Request.Trace)
            Request.Trace->ClientStage = "connect:ok";
        auto Transport = std::move(*Connected);

        const auto PayloadBytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(Request.Payload.data()), Request.Payload.size());
        std::error_code WriteError;
        const auto Write = co_await Transport->WriteExact(PayloadBytes);
        WriteError = Prism::Fault::ToNative(Write.Failure);
        const auto BytesWritten = Write.Bytes;
        if (WriteError || BytesWritten != PayloadBytes.size())
        {
            if (Request.Trace)
            {
                Request.Trace->ClientBytes = BytesWritten;
                Request.Trace->ClientError = ErrorText(WriteError);
                Request.Trace->ClientStage = "write:failed";
            }
            const auto Retirement = co_await CloseAndDrainXhttp(Transport);
            if (!Retirement)
                *Request.Succeeded = false;
            co_return;
        }
        if (Request.Trace)
            Request.Trace->ClientStage = "write:ok";

        const auto Finished = co_await Transport->WriteShutdown();
        if (!Finished)
        {
            if (Request.Trace)
            {
                Request.Trace->ClientError = ErrorText(Prism::Fault::ToNative(Finished.error()));
                Request.Trace->ClientStage = "write-shutdown:failed";
            }
            const auto Retirement = co_await CloseAndDrainXhttp(Transport);
            if (!Retirement)
                *Request.Succeeded = false;
            co_return;
        }

        std::vector<std::byte> Received;
        std::array<std::byte, 256> Buffer{};
        std::error_code ReadError;
        bool ResponseEnded = false;
        if (Request.Trace)
            Request.Trace->ClientStage = "read:response";
        while (!ResponseEnded)
        {
            const auto Read = co_await Transport->ReadSome(Buffer);
            ReadError = Prism::Fault::ToNative(Read.Failure);
            const auto BytesRead = Read.Bytes;
            if (BytesRead == 0 && Read.Failure.Code == Prism::Fault::Code::Eof)
            {
                ResponseEnded = true;
                if (Request.Trace)
                    Request.Trace->ClientStage = "read:end-stream";
                break;
            }
            if (ReadError)
            {
                if (Request.Trace)
                {
                    Request.Trace->ClientError = ErrorText(ReadError);
                    Request.Trace->ClientStage = "read:failed";
                }
                const auto Retirement = co_await CloseAndDrainXhttp(Transport);
                if (!Retirement)
                    *Request.Succeeded = false;
                co_return;
            }
            if (BytesRead == 0)
                co_return;
            const auto ReceivedSpan = std::span<const std::byte>(Buffer.data(), BytesRead);
            Received.insert(Received.end(), ReceivedSpan.begin(), ReceivedSpan.end());
            if (Request.Trace)
                Request.Trace->ClientBytes += BytesRead;
        }

        const auto ReceivedBytes = std::span<const std::byte>(Received);
        const bool PayloadValid =
            Received.size() == Request.Payload.size() && HasPayload(ReceivedBytes, Request.Payload);
        *Request.Succeeded = ResponseEnded && PayloadValid;
        if (Request.Trace)
        {
            Request.Trace->ClientStage = SelectClientStage(*Request.Succeeded);
        }
        const auto Retirement = co_await CloseAndDrainXhttp(Transport);
        *Request.Succeeded = *Request.Succeeded && Retirement.has_value();
        if (Request.Trace)
        {
            if (!Retirement)
            {
                Request.Trace->ClientError = ErrorText(Prism::Fault::ToNative(Retirement.error()));
                Request.Trace->ClientStage = "close-drain:failed";
            }
            else if (*Request.Succeeded)
            {
                Request.Trace->ClientStage = "complete";
            }
        }
        Transport.reset();
        co_return;
    }

    /**
     * @brief 接受工厂服务端、回显首个负载并完成关闭。
     * @param Request 按值接管的服务端资源、配置和结果位置。
     * @return 等待服务端 I/O、关闭与排空结束，结果写入 Request.Succeeded。
     */
    auto RunFactoryServer(FactoryServerRequest Request)
        -> Net::awaitable<void>
    {
        *Request.Succeeded = false;
        if (Request.Trace)
            Request.Trace->ServerStage = "accept:start";
        auto Accepted = co_await Xhttp::Accept(Xhttp::AcceptRequest{std::move(Request.Raw), *Request.Context,
                                                                    Request.Config});
        if (!Accepted)
        {
            if (Request.Trace)
            {
                Request.Trace->ServerStage = "accept:failed";
                Request.Trace->ServerError = ErrorText(Prism::Fault::ToNative(Accepted.error()));
            }
            co_return;
        }
        if (Request.Trace)
            Request.Trace->ServerStage = "accept:ok";
        auto Transport = std::move(Accepted->Transport);

        std::array<std::byte, 256> Buffer{};
        std::error_code ReadError;
        if (Request.Trace)
            Request.Trace->ServerStage = "read:start";
        const auto Read = co_await Transport->ReadSome(Buffer);
        ReadError = Prism::Fault::ToNative(Read.Failure);
        const auto BytesRead = Read.Bytes;
        if (Request.Trace)
        {
            Request.Trace->ServerBytes = BytesRead;
            Request.Trace->ServerError = ErrorText(ReadError);
        }
        if (ReadError || BytesRead == 0)
        {
            if (Request.Trace)
                Request.Trace->ServerStage = "read:failed";
            const auto Retirement = co_await CloseAndDrainXhttp(Transport);
            if (!Retirement && Request.Trace)
                Request.Trace->ServerRetirementError = ErrorText(Prism::Fault::ToNative(Retirement.error()));
            if (!Retirement)
                *Request.Succeeded = false;
            co_return;
        }

        const auto EchoSpan = std::span<const std::byte>(Buffer.data(), BytesRead);
        std::error_code WriteError;
        if (Request.Trace)
            Request.Trace->ServerStage = "write:start";
        const auto Write = co_await Transport->WriteExact(EchoSpan);
        WriteError = Prism::Fault::ToNative(Write.Failure);
        const auto BytesWritten = Write.Bytes;
        const bool WriteSucceeded = !WriteError && BytesWritten == EchoSpan.size();
        *Request.Succeeded = WriteSucceeded;
        if (Request.Trace)
        {
            Request.Trace->ServerBytes = BytesWritten;
            Request.Trace->ServerError = ErrorText(WriteError);
            Request.Trace->ServerStage = SelectServerStage(WriteSucceeded);
        }
        if (WriteSucceeded && Request.Trace)
            Request.Trace->ServerStage = "write-shutdown:start";
        if (WriteSucceeded)
        {
            const auto Finished = co_await Transport->WriteShutdown();
            const bool FinishSucceeded = Finished.has_value();
            *Request.Succeeded = FinishSucceeded;
            if (Request.Trace)
            {
                Request.Trace->ServerStage = SelectShutdownStage(FinishSucceeded);
                if (!Finished)
                    Request.Trace->ServerError = ErrorText(Prism::Fault::ToNative(Finished.error()));
            }
        }
        const bool ResponseFinished = *Request.Succeeded;
        if (ResponseFinished && Request.Trace)
            Request.Trace->ServerStage = "close-drain:start";
        const auto Retirement = co_await CloseAndDrainXhttp(Transport);
        *Request.Succeeded = *Request.Succeeded && Retirement.has_value();
        if (Request.Trace)
        {
            if (!Retirement)
            {
                Request.Trace->ServerRetirementError = ErrorText(Prism::Fault::ToNative(Retirement.error()));
                if (ResponseFinished)
                    Request.Trace->ServerStage = "close-drain:failed";
            }
            else if (ResponseFinished)
            {
                Request.Trace->ServerStage = "close-drain:ok";
            }
        }
        Transport.reset();
        co_return;
    }

    /**
     * @brief 在场景执行器上并行运行工厂客户端和服务端。
     * @param Request 按值接管的双端资源、配置和结果位置。
     * @return 等待客户端与服务端协程都结束。
     */
    auto RunFactoryPair(FactoryScenarioRequest Request)
        -> Net::awaitable<void>
    {
        FactoryClientRequest ClientRequest{std::move(Request.ClientRaw),
                                           Request.ClientContext,
                                           Request.Config,
                                           "example.com",
                                           Request.Payload,
                                           Request.ClientSucceeded,
                                           Request.Trace};
        FactoryServerRequest ServerRequest{
            std::move(Request.ServerRaw), Request.ServerContext, Request.Config, Request.Payload,
            Request.ServerSucceeded,      Request.Trace};
        auto ClientOperation =
            Net::co_spawn(Request.Executor, RunFactoryClient(std::move(ClientRequest)), Net::use_awaitable);
        auto ServerOperation =
            Net::co_spawn(Request.Executor, RunFactoryServer(std::move(ServerRequest)), Net::use_awaitable);
        co_await (std::move(ClientOperation) && std::move(ServerOperation));
        co_return;
    }

    /**
     * @brief 运行工厂双端场景并与五秒 watchdog 竞争。
     * @param Request 按值接管的双端资源、配置和 watchdog 结果。
     * @return 等待双端完成或 watchdog 到期，并关闭排空仍存活的原始载体。
     */
    auto RunFactoryScenario(FactoryScenarioRequest Request)
        -> Net::awaitable<void>
    {
        auto PairOperation = Net::co_spawn(Request.Executor, RunFactoryPair(Request), Net::use_awaitable);
        auto WatchdogOperation = Net::co_spawn(
            Request.Executor, RunWatchdog(Request.Executor, std::chrono::seconds(5), Request.TimedOut),
            Net::use_awaitable);
        try
        {
            auto RaceResult = co_await (std::move(PairOperation) || std::move(WatchdogOperation));
            (void)RaceResult;
        }
        catch (...)
        {
            *Request.ClientSucceeded = false;
            *Request.ServerSucceeded = false;
            if (Request.Trace)
                Request.Trace->Exception = "pair:exception";
        }
        if (Request.ClientRaw)
        {
            const auto Retirement = co_await CloseAndDrainXhttp(Request.ClientRaw);
            if (!Retirement)
                *Request.ClientSucceeded = false;
        }
        if (Request.ServerRaw)
        {
            const auto Retirement = co_await CloseAndDrainXhttp(Request.ServerRaw);
            if (!Retirement)
                *Request.ServerSucceeded = false;
        }
        co_return;
    }
}
