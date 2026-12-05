/**
 * @file ScnClient.hpp
 * @brief 配置化 Mux 单根场景的客户端辅助流程。
 */
#pragma once

#include "ScnTypes.hpp"

namespace
{
    /**
     * @brief 发送 Mux 封装头并连接客户端会话。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Connection 按值保活的底层连接。
     * @return 等待连接准备结束；写入或连接失败时返回空指针。
     */
    auto MakeSmuxClient(const std::shared_ptr<ScenarioState> &State,
        Prism::SharedIoCarrier Connection)
        -> Net::awaitable<std::shared_ptr<Prism::Mux::Smux::Client<>>>
    {
        const std::array<std::byte, 2> Envelope{std::byte{0}, std::byte{0}};
        std::error_code IoError;
        const auto EnvelopeWrite = co_await Connection->WriteExact(Envelope);
        IoError = Prism::Fault::ToNative(EnvelopeWrite.Failure);
        if (IoError)
        {
            State->FailureMessage = "SingMux envelope write failed";
            co_return nullptr;
        }
        auto Client = std::make_shared<Prism::Mux::Smux::Client<>>();
        if (!Client->Connect(std::move(Connection)))
        {
            State->FailureMessage = "SingMux client session did not connect";
            co_return nullptr;
        }
        co_return Client;
    }

    /**
     * @brief 构造发往场景回环上游的子流请求。
     * @param State 提供上游端口的场景状态。
     * @param Data 要复制到请求中的载荷，仅在调用期间借用。
     * @return 拥有目标和载荷字节的请求。
     */
    auto BuildLiteralRequest(
        const std::shared_ptr<ScenarioState> &State,
        const std::string_view Data)
        -> std::vector<std::byte>
    {
        const auto Port = State->BackendPort;
        std::vector<std::byte> Request{
            std::byte{0}, std::byte{0}, std::byte{1}, std::byte{127}, std::byte{0},
            std::byte{0}, std::byte{1}, std::byte{static_cast<std::uint8_t>(Port >> 8)},
            std::byte{static_cast<std::uint8_t>(Port)}};
        const auto PayloadBytes = std::as_bytes(std::span(Data));
        Request.insert(Request.end(), PayloadBytes.begin(), PayloadBytes.end());
        return Request;
    }

    /**
     * @brief 打开首个子流并发送目标请求。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Client 客户端句柄的引用，须保持有效至协程结束。
     * @return 等待开流和写入结束；成功交付子流与请求，失败交付空结果。
     */
    auto OpenFirstChild(const std::shared_ptr<ScenarioState> &State,
        const std::shared_ptr<Prism::Mux::Smux::Client<>> &Client)
        -> Net::awaitable<std::pair<Prism::SharedIoCarrier, std::vector<std::byte>>>
    {
        auto Stream = co_await Client->OpenStream();
        if (!Stream)
        {
            State->FailureMessage = "SingMux client did not open a child stream";
            co_return std::pair<Prism::SharedIoCarrier, std::vector<std::byte>>{};
        }
        auto Request = BuildLiteralRequest(State, Payload);
        std::error_code IoError;
        const auto RequestWrite = co_await Stream->WriteExact(Request);
        IoError = Prism::Fault::ToNative(RequestWrite.Failure);
        if (IoError)
        {
            State->FailureMessage = "SingMux target request write failed";
            co_return std::pair<Prism::SharedIoCarrier, std::vector<std::byte>>{};
        }
        co_return std::pair{std::move(Stream), std::move(Request)};
    }

    /**
     * @brief 读取首个子流的回显或取消场景结果。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Stream 子流句柄的引用，须保持有效至协程结束。
     * @return 等待读取结束；普通回显不匹配时返回 false，取消场景记录结果后返回 true。
     */
    auto ReadFirstChildReply(const std::shared_ptr<ScenarioState> &State,
        const Prism::SharedIoCarrier &Stream)
        -> Net::awaitable<bool>
    {
        std::error_code IoError;
        if (State->Kind == ScenarioKind::CancelPending)
        {
            State->ClientReadPendingSignaled = true;
            (void)State->ClientReadPending.try_send(boost::system::error_code{});
            std::vector<std::byte> PendingReply(Payload.size() + 1);
            const auto PendingRead = co_await Stream->ReadExact(PendingReply);
            IoError = Prism::Fault::ToNative(PendingRead.Failure);
            State->ClientReadCount = PendingRead.Bytes;
            State->ClientReadReturned = true;
            if (IoError)
            {
                State->ClientReadError =
                    std::string(IoError.category().name()) + ":" + IoError.message();
            }
            else
            {
                State->ClientReadError = "none";
            }
            if (State->ClientReadCount != 0U)
                State->FailureMessage = "cancel-pending client read returned payload bytes";
            co_return true;
        }
        std::vector<std::byte> Reply(Payload.size() + 1);
        const auto PayloadBytes = std::as_bytes(std::span(Payload));
        const auto ReplyRead = co_await Stream->ReadExact(Reply);
        IoError = Prism::Fault::ToNative(ReplyRead.Failure);
        if (IoError || Reply.front() != std::byte{0} ||
            !std::equal(Reply.begin() + 1, Reply.end(), PayloadBytes.begin(), PayloadBytes.end()))
        {
            State->FailureMessage = "SingMux child reply did not contain status 0 and the literal payload";
            co_return false;
        }
        State->CountersAtEcho = State->Record &&
            State->Record->Runtime()->ActiveConnections() == 1U &&
            State->Record->Runtime()->ActiveStreams() == 1U;
        co_return true;
    }

    /**
     * @brief 在配额场景中验证首个子流仍可回显续传数据。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Stream 子流句柄的引用，须保持有效至协程结束。
     * @return 等待续传验证结束；读写失败或载荷不符时返回 false。
     */
    auto VerifyFirstContinuation(const std::shared_ptr<ScenarioState> &State,
        const Prism::SharedIoCarrier &Stream)
        -> Net::awaitable<bool>
    {
        const auto ContinuationBytes = std::as_bytes(std::span(Continuation));
        std::error_code IoError;
        const auto ContinuationWrite = co_await Stream->WriteExact(ContinuationBytes);
        IoError = Prism::Fault::ToNative(ContinuationWrite.Failure);
        if (IoError)
        {
            State->FailureMessage = "quota first child continuation write failed";
            co_return false;
        }
        std::vector<std::byte> Reply(Continuation.size());
        const auto ContinuationRead = co_await Stream->ReadExact(Reply);
        IoError = Prism::Fault::ToNative(ContinuationRead.Failure);
        const auto Count = ContinuationRead.Bytes;
        if (IoError || Count != Continuation.size() ||
            !std::equal(Reply.begin(), Reply.end(), ContinuationBytes.begin(), ContinuationBytes.end()))
        {
            State->FailureMessage = "quota first child continuation echo failed";
            co_return false;
        }
        State->ContinuationEchoed = true;
        State->BackendOpenAtContinuation = !State->BackendClosed;
        co_return true;
    }

    /**
     * @brief 关闭首个子流后开启替换子流并验证回显。
     * @param State 场景句柄的引用，须保持有效至协程结束。
     * @param Client 客户端句柄的引用，须保持有效至协程结束。
     * @param Stream 按值保活的首个子流。
     * @return 等待替换流程结束；停止请求或检查失败时返回 false，否则返回 true。
     */
    auto RunReplacementClient(const std::shared_ptr<ScenarioState> &State,
        const std::shared_ptr<Prism::Mux::Smux::Client<>> &Client,
        Prism::SharedIoCarrier Stream)
        -> Net::awaitable<bool>
    {
        (void)co_await Stream->WriteShutdown();
        co_await State->FirstBackendDone.async_receive(Net::use_awaitable);
        if (State->StopRequested) co_return false;
        std::array<std::byte, 1> FirstTail{};
        const auto FirstTailRead = co_await Stream->ReadExact(FirstTail);
        const auto IoError = Prism::Fault::ToNative(FirstTailRead.Failure);
        State->FirstClientFinCount = FirstTailRead.Bytes;
        if (IoError)
        {
            State->FirstClientFinError =
                std::string(IoError.category().name()) + ":" + IoError.message();
        }
        else
        {
            State->FirstClientFinError = "none";
        }
        State->FirstClientFinReturned = FirstTailRead.Bytes == 0U;
        State->FirstLeaseReleased = State->Record &&
            State->Record->Runtime()->ActiveConnections() == 1U &&
            State->Record->Runtime()->ActiveStreams() == 0U;
        if (!State->FirstClientFinReturned || !State->FirstLeaseReleased)
        {
            State->FailureMessage = "first child FIN did not release its stream lease";
            co_return false;
        }
        Stream.reset();
        auto Second = co_await Client->OpenStream();
        State->ReplacementOpened = static_cast<bool>(Second);
        if (!Second)
        {
            State->FailureMessage = "replacement child did not open";
            co_return false;
        }
        const auto ReplacementRequest = BuildLiteralRequest(State, ReplacementPayload);
        const auto ReplacementWrite = co_await Second->WriteExact(ReplacementRequest);
        if (ReplacementWrite.Failure.Failed() || ReplacementWrite.Bytes != ReplacementRequest.size())
        {
            State->FailureMessage = "replacement child echo did not match its literal payload";
            co_return false;
        }
        std::vector<std::byte> ReplacementReply(ReplacementPayload.size() + 1);
        const auto ReplacementRead = co_await Second->ReadExact(ReplacementReply);
        const auto ReplacementCount = ReplacementRead.Bytes;
        const auto ReplacementBytes = std::as_bytes(std::span(ReplacementPayload));
        if (ReplacementRead.Failure.Failed() || ReplacementCount != ReplacementReply.size() ||
            ReplacementReply.front() != std::byte{0} ||
            !std::equal(ReplacementReply.begin() + 1, ReplacementReply.end(),
                ReplacementBytes.begin(), ReplacementBytes.end()))
        {
            State->FailureMessage = "replacement child echo did not match its literal payload";
            co_return false;
        }
        State->ReplacementEchoed = true;
        State->CountersAtReplacementEcho = State->Record &&
            State->Record->Runtime()->ActiveConnections() == 1U &&
            State->Record->Runtime()->ActiveStreams() == 1U;
        (void)co_await Second->WriteShutdown();
        co_return true;
    }

} // namespace
