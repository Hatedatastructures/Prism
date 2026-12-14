/**
 * @file Relay.hpp
 * @brief AnyTLS 实际 child 的增量目标、独立 nested scope、统一 Net relay 与完成报告。
 */
#pragma once
#include <Prism/Protocols/Proxy/AnyTls/Session/StreamIo.hpp>
#include <Prism/Protocols/Multiplex/RootBind.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>

#include <cstddef>
#include <vector>

namespace Prism::Anytls::Detail
{
    /**
     * @brief 按对端版本发送子流状态。
     * @param Root 在发送期间保活的根会话。
     * @param Id 子流编号。
     * @param Error 状态文本，须保持有效至等待结束。
     * @return 发送成功或无需发送时为 true，发送失败时停止根会话并返回 false。
     */
    inline auto SendStatus(std::shared_ptr<State> Root, std::uint32_t Id, std::string_view Error)
        -> Net::awaitable<bool>
    {
        if (Root->PeerVersion < 2 && Error.empty())
            co_return true;
        auto StatusCommand = Command::Fin;
        if (Root->PeerVersion >= 2)
            StatusCommand = Command::SynAck;
        Frame Value{StatusCommand, Id};
        const auto Bytes = std::as_bytes(std::span(Error));
        if (Root->PeerVersion >= 2)
            Value.Payload.assign(Bytes.begin(), Bytes.end());
        const auto Sent = co_await Root->Writer->Send(std::move(Value));
        if (Sent.Failure.Failed())
        {
            Root->RecordTerminalFailure(Sent.Failure);
            Root->Stop();
            co_return false;
        }
        co_return true;
    }

    /**
     * @brief 尝试退休创建失败的嵌套根并保留首因。
     * @param Retirement 保存待退休资源的 owner。
     * @param Failure 创建时的首个失败。
     * @return 等待退休尝试结束后返回原失败；未完成的资源保留以供重试。
     */
    inline auto RetireFailedMuxCreate(std::shared_ptr<TransferRetire> Retirement,
        Prism::Fault::Failure Failure)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        Retirement->RetainForRetry();
        try
        {
            (void)co_await Retirement->RetireAndDrain();
        }
        catch (...)
        {
            // 实物已保留；后续关闭只由原 executor 的显式 Storage::Retry 触发。
        }
        co_return Failure;
    }

    /** @brief 从子流解析出的目标、字节偏移和特殊路由标记。 */
    struct TargetRequest final
    {
        /** @brief 解析得到的转发目标。 */
        Prism::Network::Target Target;
        /** @brief 目标地址占用的字节数。 */
        std::size_t Consumed{0};
        /** @brief 目标是否表示嵌套多路复用。 */
        bool NestedMux{false};
        /** @brief 目标是否表示尚不支持的 UDP 路由。 */
        bool UnsupportedUdp{false};
    };

    /** @brief 已解析目标及其后尚未转发的载荷。 */
    struct ParsedStream final
    {
        /** @brief 子流目标请求。 */
        TargetRequest Request;
        /** @brief 与目标地址同批接收的剩余字节。 */
        std::vector<std::byte> Tail;
    };

    /**
     * @brief 从子流逐批接收并解析目标。
     * @param Stream 在读取期间保活的子流。
     * @return 等待解析结束；成功时返回目标和剩余字节，失败时返回协议错误。
     */
    [[nodiscard]] auto ReadTarget(std::shared_ptr<StreamState> Stream)
        -> Net::awaitable<std::expected<ParsedStream, Error>>;

    /**
     * @brief 解析子流目标并运行普通转发或嵌套多路复用。
     * @param Root 操作期间持有的根会话。
     * @param Stream 操作期间持有的子流状态。
     * @param Observation 按值接收的流量观测状态。
     * @return 等待转发结束后返回结果与失败原因。
     * @note 返回后仍须由完成流程尝试退休子流资源。
     */
    inline auto RelayStream(std::shared_ptr<State> Root, std::shared_ptr<StreamState> Stream,
        Prism::Foundation::TrafficObservation Observation)
        -> Net::awaitable<Prism::Network::Relay::Result>
    {
        using Prism::Fault::Code;
        auto Parsed = co_await ReadTarget(Stream);
        if (!Parsed || Parsed->Request.UnsupportedUdp)
        {
            (void)co_await SendStatus(Root, Stream->Id, "UnsupportedTarget");
            co_return Prism::Network::Relay::Result{.Failure = {Code::NotSupported}};
        }
        auto Inbound = std::make_shared<StreamIo>(StreamIo::Input{Root, Stream, std::move(Parsed->Tail)});
        if (Parsed->Request.NestedMux)
        {
            Prism::Mux::RootOpts Options{.Services = Root->Services,
                .Admission = Root->Admission,
                .GenerationUseState = Root->GenerationUseState};
            Prism::Contract::ProtocolDataPlane Plane;
            Plane.Protocol = Prism::Contract::ProtocolType::AnyTls;
            Plane.Root = Prism::Contract::MuxRootDataPlane{Inbound, {}};
            if (!Stream->Retirement ||
                !Stream->Retirement->AttachMuxRootParentStreamLease(std::move(Stream->Lease)))
            {
                co_return Prism::Network::Relay::Result{.Failure = {Code::ResourceUnavailable}};
            }
            Stream->RetirementAttached = true;
            auto CreateRequest = Prism::Contract::MuxRootTicket::Prepare(Stream->Retirement,
                Root->GenerationUseState, std::move(Plane));
            if (!CreateRequest)
            {
                if (Plane.HasTransport())
                {
                    Stream->Retirement->AttachMuxRootPlane(std::move(Plane));
                }
                const auto Failure =
                    co_await RetireFailedMuxCreate(Stream->Retirement, CreateRequest.error());
                co_return Prism::Network::Relay::Result{.Failure = Failure};
            }
            Prism::Mux::NestedRootFactory NestedFactory(std::move(Options));
            auto Created = NestedFactory.Create(*CreateRequest);
            if (!Created)
            {
                const auto Failure = co_await RetireFailedMuxCreate(Stream->Retirement, Created.error());
                co_return Prism::Network::Relay::Result{.Failure = Failure};
            }
            auto Nested = std::move(*Created);
            Stream->Nested = Nested;
            CreateRequest->Transfer();
            if (!co_await SendStatus(Root, Stream->Id, ""))
                co_return Prism::Network::Relay::Result{.Failure = {Code::IoError}};
            Prism::Contract::MuxRootRequest Request;
            Request.Metadata = Root->Metadata;
            Request.Metadata.TaskIdentity = Stream->Identity;
            Request.GenerationUseState = Root->GenerationUseState;
            const auto NestedResult = co_await Nested->Run(std::move(Request));
            if (!NestedResult)
            {
                co_return Prism::Network::Relay::Result{.Failure = NestedResult.error()};
            }
            Stream->Nested.reset();
            co_return Prism::Network::Relay::Result{};
        }
        if (!Root->Services.Egress || Root->Stopping.load())
            co_return Prism::Network::Relay::Result{.Failure = {Code::Canceled}};
        auto Dialed = co_await Root->Services.Egress->Connect(Parsed->Request.Target);
        if (!Dialed)
        {
            (void)co_await SendStatus(Root, Stream->Id, "DialFailed");
            co_return Prism::Network::Relay::Result{.Failure = Dialed.error()};
        }
        Stream->Outbound = std::move(*Dialed);
        if (!co_await SendStatus(Root, Stream->Id, ""))
            co_return Prism::Network::Relay::Result{.Failure = {Code::IoError}};
        Prism::Network::Relay::Request Relay{Inbound, Stream->Outbound, Root->Services.BufferSize,
            Root->Services.IdleTimeout, Observation, Root->Services.Bytes, {}, Root->RelayBuffers};
        Relay.Budget = Prism::Account::TransferFor(Stream->Lease.Binding());
        auto Result = co_await Prism::Network::Relay::Run(std::move(Relay));
        const bool ExpectedOwnerClose = Result.Failure.Code == Prism::Fault::Code::Canceled &&
            Root->Stopping.load(std::memory_order_acquire);
        if (Result.Failure.Succeeded() || ExpectedOwnerClose)
        {
            const auto Flushed = co_await Root->Writer->Flush();
            if (!Flushed)
                Result.Failure = Flushed.error();
            else if (ExpectedOwnerClose)
                Result.Failure = {};
        }
        co_return Result;
    }

    /**
     * @brief 将完成异常映射为故障。
     * @param Exception 待转换的异常；空指针返回 I/O 失败。
     * @return Boost 或系统错误保留原生码；其他异常返回 I/O 错误。
     */
    [[nodiscard]] inline auto RelayFailureFromException(const std::exception_ptr Exception) noexcept
        -> Prism::Fault::Failure
    {
        try
        {
            if (Exception)
                std::rethrow_exception(Exception);
        }
        catch (const boost::system::system_error& Error)
        {
            const auto Native = static_cast<std::error_code>(Error.code());
            return Prism::Fault::FromNative(Native);
        }
        catch (const std::system_error& Error)
        {
            return Prism::Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Prism::Fault::Code::IoError};
        }
        return {Prism::Fault::Code::IoError};
    }

    /** @brief 保存子流中继结果和异常。 */
    struct StreamCompletion final
    {
        /** @brief 中继及资源退休过程记录的结果。 */
        Prism::Network::Relay::Result Relay;
        /** @brief 中继完成过程捕获的异常。 */
        std::exception_ptr Failure;
    };

    /**
     * @brief 尝试退休子流持有的出站或嵌套会话资源。
     * @param Root 操作期间持有的根会话。
     * @param Stream 操作期间持有的子流状态。
     * @param[in,out] Completion 保存转发结果及首个完成异常；须保持有效至等待结束。
     * @return 等待退休尝试结束；失败写入完成状态或根会话。
     */
    inline auto DrainStreamOwners(std::shared_ptr<State> Root, std::shared_ptr<StreamState> Stream,
        StreamCompletion& Completion)
        -> Net::awaitable<void>
    {
        if (Stream->Outbound)
        {
            if (!Stream->Retirement)
            {
                const Prism::Fault::Failure MissingOwner{Prism::Fault::Code::Blocked};
                Root->RecordTerminalFailure(MissingOwner);
                if (!Completion.Relay.Failure.Failed())
                    Completion.Relay.Failure = MissingOwner;
            }
            else
            {
                const auto Attached =
                    Stream->Retirement->Attach(std::move(Stream->Outbound), std::move(Stream->Lease));
                if (!Attached)
                {
                    Root->RecordTerminalFailure(Attached.error());
                    if (!Completion.Relay.Failure.Failed())
                        Completion.Relay.Failure = Attached.error();
                }
                else
                {
                    Stream->RetirementAttached = true;
                    Stream->Retirement->RetainForRetry();
                    std::expected<void, Prism::Fault::Failure> Retired;
                    try
                    {
                        Retired = co_await Stream->Retirement->RetireAndDrain();
                    }
                    catch (...)
                    {
                        Retired = std::unexpected(RelayFailureFromException(std::current_exception()));
                    }
                    if (!Retired)
                    {
                        Root->RecordTerminalFailure(Retired.error());
                        if (!Completion.Relay.Failure.Failed())
                            Completion.Relay.Failure = Retired.error();
                    }
                }
            }
        }
        if (!Stream->Outbound && !Stream->Nested && Stream->RetirementAttached && Stream->Retirement &&
            !Stream->Retirement->IsRetired())
        {
            Stream->Retirement->RetainForRetry();
            std::expected<void, Prism::Fault::Failure> Retired;
            try
            {
                Retired = co_await Stream->Retirement->RetireAndDrain();
            }
            catch (...)
            {
                Retired = std::unexpected(RelayFailureFromException(std::current_exception()));
            }
            if (!Retired)
            {
                Root->RecordTerminalFailure(Retired.error());
                if (!Completion.Relay.Failure.Failed())
                    Completion.Relay.Failure = Retired.error();
            }
            if (!Stream->Retirement->IsRetired())
                Root->ChildRetirementFailed = true;
        }
        if (!Stream->Nested)
            co_return;
        try
        {
            Stream->Nested->Close();
            const auto Activity = Stream->Nested->Activity();
            std::expected<void, Prism::Fault::Failure> NestedDrain;
            if (Activity)
                NestedDrain = co_await Activity->Drain();
            else
                NestedDrain = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            const auto NestedRetired = Stream->Nested->IsRetired();
            if (!NestedDrain)
            {
                Root->RecordTerminalFailure(NestedDrain.error());
                if (!Completion.Relay.Failure.Failed())
                    Completion.Relay.Failure = NestedDrain.error();
            }
            if (NestedRetired)
                Stream->Nested.reset();
            else
            {
                Prism::Fault::Failure Failure;
                if (NestedDrain)
                {
                    Failure = {Prism::Fault::Code::Blocked};
                }
                else
                {
                    Failure = NestedDrain.error();
                }
                Root->RecordTerminalFailure(Failure);
                if (!Completion.Relay.Failure.Failed())
                    Completion.Relay.Failure = Failure;
                Root->ChildRetirementFailed = true;
            }
        }
        catch (...)
        {
            if (!Completion.Failure)
                Completion.Failure = std::current_exception();
            Root->ChildRetirementFailed = true;
            Root->RecordTerminalFailure(RelayFailureFromException(std::current_exception()));
        }
    }

    /**
     * @brief 作为直接子流的唯一完成 owner 运行中继并退休资源。
     * @param Root 操作期间持有的根会话。
     * @param Stream 本次任务独占持有的子流状态。
     * @return 等待中继、任务和资源处理结束；首个完成异常会在结束时重新抛出。
     */
    inline auto RunStream(std::shared_ptr<State> Root, std::shared_ptr<StreamState> Stream)
        -> Net::awaitable<void>
    {
        StreamCompletion Completion{.Failure = Stream->CloseFailure};
        const auto Binding = Root->Admission.Binding();
        Prism::Foundation::TrafficObservation Observation{Root->Services.Traffic,
            Prism::Foundation::TrafficEvent{.Generation = Root->Metadata.TaskIdentity.Generation,
                .Worker = Root->Metadata.TaskIdentity.WorkerId,
                .Session = Root->Metadata.TaskIdentity.SessionId,
                .Stream = Stream->Identity.StreamId,
                .Task = Stream->Identity.TaskId,
                .Account = [&Binding]() -> Prism::AccountId
                {
                    if (Binding)
                    {
                        return Binding->AccountId();
                    }
                    return {};
                }()}};
        try
        {
            Completion.Relay = co_await Net::co_spawn(Root->Executor, RelayStream(Root, Stream, Observation),
                Net::bind_cancellation_slot(Stream->Cancellation.slot(), Net::use_awaitable));
        }
        catch (...)
        {
            Completion.Relay.Failure = RelayFailureFromException(std::current_exception());
        }
        if (Stream->CloseFailure)
            Completion.Failure = Stream->CloseFailure;
        const auto EarlyControlFailure = Stream->ControlFailure.Load();
        if (EarlyControlFailure.Failed())
            Root->RecordTerminalFailure(EarlyControlFailure);
        if (Completion.Failure)
            Root->RecordTerminalFailure(RelayFailureFromException(Completion.Failure));
        const bool ExpectedLocalCancellation = Stream->IsExpectedRelayCancellation(Completion.Relay.Failure,
            Root->Stopping.load(std::memory_order_acquire));
        if (Completion.Relay.Failure.Failed() && !ExpectedLocalCancellation)
            Root->RecordTerminalFailure(Completion.Relay.Failure);
        try
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        }
        catch (...)
        {
            if (!Completion.Failure)
                Completion.Failure = std::current_exception();
        }
        try
        {
            Stream->CloseInput();
        }
        catch (...)
        {
            if (!Completion.Failure)
                Completion.Failure = std::current_exception();
        }
        co_await DrainStreamOwners(Root, Stream, Completion);
        std::expected<void, Prism::Fault::Failure> TasksDrained;
        try
        {
            TasksDrained = co_await Stream->Tasks->Drain();
        }
        catch (...)
        {
            if (!Completion.Failure)
                Completion.Failure = std::current_exception();
        }
        if (!TasksDrained)
            Root->RecordTerminalFailure(TasksDrained.error());
        const auto ControlFailure = Stream->ControlFailure.Load();
        if (ControlFailure.Failed())
            Root->RecordTerminalFailure(ControlFailure);
        if (Completion.Failure)
            Root->RecordTerminalFailure(RelayFailureFromException(Completion.Failure));
        if (!Stream->Outbound && !Stream->Nested && Stream->Lease)
            Stream->Lease.Release();
        Observation.Complete();
        if (TasksDrained && !Completion.Failure && Root->Services.Traffic &&
            Stream->Identity.StreamId.Value() != 0U)
        {
            const auto Retired = co_await Prism::Foundation::RetireTraffic(Root->Services.Traffic,
                Prism::Foundation::TrafficRetirement{Prism::Foundation::StreamTrafficOwner{
                    Stream->Identity.WorkerId, Stream->Identity.SessionId, Stream->Identity.StreamId}});
            (void)Retired;
        }
        const bool RetirementUnknown =
            Stream->RetirementAttached && (!Stream->Retirement || !Stream->Retirement->IsRetired());
        const auto StreamStats = Stream->Tasks->Stats();
        if (!Stream->Nested && !Stream->Outbound && !Stream->Lease && !RetirementUnknown &&
            StreamStats.Active == 0U && !StreamStats.DrainBlocked)
            Root->Streams.erase(Stream->Id);
        if (!Completion.Failure && Stream->CloseFailure)
            Completion.Failure = Stream->CloseFailure;
        if (Completion.Failure)
            std::rethrow_exception(Completion.Failure);
    }

    /**
     * @brief 以配额超限状态拒绝子流。
     * @param Root 发送状态期间持有的根会话。
     * @param Id 要拒绝的子流编号。
     * @return 等待状态发送结束，不返回结果。
     */
    inline auto RejectStream(std::shared_ptr<State> Root, std::uint32_t Id)
        -> Net::awaitable<void>
    {
        (void)co_await SendStatus(Root, Id, "StreamQuotaExceeded");
    }

    /**
     * @brief 创建子流状态并登记中继任务。
     * @param Root 创建子流时使用的根会话。
     * @param Id 新建子流的编号。
     * @return 中继或拒绝任务成功启动并登记时返回 true，否则返回 false。
     * @details SYN 立即持有 StreamLease。
     */
    inline auto OpenStream(std::shared_ptr<State> Root, std::uint32_t Id)
        -> bool
    {
        auto Identity = Root->Metadata.TaskIdentity;
        Identity.StreamId = Prism::StreamId{Id};
        Prism::Lifecycle::TaskRequest Request{.Context = Prism::Lifecycle::FromParent(Identity),
            .StartOnSubmit = true};
        auto Prepared = TransferRetire::Prepare();
        if (!Prepared)
        {
            Root->RecordTerminalFailure(Prepared.error());
            return false;
        }
        Prism::Account::StreamLease Lease;
        if (Root->Admission)
        {
            auto Acquired = Root->Admission.Acquire();
            if (!Acquired)
                return bool(Root->Children->SpawnTracked(std::move(Request), RejectStream(Root, Id)));
            Lease = std::move(*Acquired);
        }
        auto Stream = std::make_shared<StreamState>(Root->Executor, Root->Children->CreateChild());
        Stream->Retirement = std::move(*Prepared);
        Stream->Id = Id;
        Stream->Lease = std::move(Lease);
        const auto Weak = std::weak_ptr<StreamState>(Stream);
        Request.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Cancel();
        };
        const auto Task = Root->Children->SpawnTracked(std::move(Request), RunStream(Root, Stream));
        if (!Task)
        {
            Stream->Cancel();
            return false;
        }
        Stream->Identity = Task->Identity();
        Root->Streams.emplace(Id, std::move(Stream));
        return true;
    }
} // namespace Prism::Anytls::Detail
