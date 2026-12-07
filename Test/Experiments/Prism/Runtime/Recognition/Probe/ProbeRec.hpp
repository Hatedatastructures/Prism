/**
 * @file ProbeRec.hpp
 * @brief 实验用首包探测、TLS/SNI 路由和回放处理。
 * @details 失败时回放取决于传输状态。
 */
#pragma once

#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <Experiments/Prism/Runtime/Recognition/Probe/Prefix.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>
#include <Prism/Runtime/Recognition/Controller.hpp>
#include <Experiments/Prism/Runtime/Recognition/Route/Route.hpp>
#include <Experiments/Prism/Runtime/Recognition/Scheme/Executor.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>
#include <Prism/Network/Transport/Stream/ReplayIo.hpp>

namespace Prism::Recognition::Experiment
{
    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 使用借用路由表和方案执行器的实验识别器。 */
    class ProbeRec final
    {
    public:
        /**
         * @brief 设置可选路由表和方案执行器。
         * @param Routes 可空路由表；使用期间由调用方保持有效。
         * @param Executor 可空方案执行器；使用期间由调用方保持有效。
         */
        explicit ProbeRec(SniRouteTable* Routes = nullptr, Executor* Executor = nullptr)
            : Routes_(Routes), Executor_(Executor)
        {
        }

        /**
         * @brief 使用内部探测缓冲识别传输。
         * @param Transport 协程共享持有的传输；允许为空。
         * @return 等待识别结束，返回状态及可能的回放传输。
         * @details 识别期间本对象须保持有效。
         */
        [[nodiscard]] auto Recognize(SharedIoTransport Transport)
            -> Net::awaitable<RecognizeResult>
        {
            auto Bytes = std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{MaxTlsClientHelloBytes, 1});
            ProbeBuf Buffer(MaxTlsClientHelloBytes, std::move(Bytes));
            co_return co_await Execute(std::move(Transport), Buffer, {});
        }

        /**
         * @brief 使用调用方缓冲和控制条件识别传输。
         * @param Transport 协程共享持有的传输；允许为空。
         * @param Buffer 探测缓冲，借用至协程结束。
         * @param Control 取消和期限条件。
         * @return 等待识别结束，返回状态及可能的回放传输。
         * @details 识别期间本对象须保持有效。
         */
        [[nodiscard]] auto Recognize(SharedIoTransport Transport, ProbeBuf& Buffer,
                                     RecognitionControl Control = {})
            -> Net::awaitable<RecognizeResult>
        {
            co_return co_await Execute(std::move(Transport), Buffer, std::move(Control));
        }

    private:
        /** @brief 保存一次试探识别的结果、载体、缓冲和期限。 */
        struct RecognitionState final
        {
            /** @brief 跨阶段累积的识别结果。 */
            RecognizeResult Result{};
            /** @brief 缓冲探测得到的协议结果。 */
            ProbeResult Probe{};
            /** @brief 从 TLS ClientHello 提取的特征。 */
            ClientHelloFeatures Features{};
            /** @brief 当前阶段持有的传输载体。 */
            SharedIoTransport Transport;
            /** @brief 借用至识别协程结束的探测缓冲。 */
            ProbeBuf* Buffer{nullptr};
            /** @brief 本次识别的取消和期限控制副本。 */
            RecognitionControl Control{};
            /** @brief 从控制值取得的绝对截止时间。 */
            RecognitionControl::Clock::time_point Deadline{RecognitionControl::Clock::time_point::max()};
        };

        /**
         * @brief 为当前识别状态构造回放结果。
         * @param State 识别期间借用并更新的状态。
         * @param UseBuffer 是否通过缓冲回放，而非包装借用前缀。
         * @param Prefix 借用至调用返回的前缀字节。
         * @return 已复制前缀并附加回放传输的识别结果。
         */
        [[nodiscard]] static auto ReplayContext(RecognitionState& State, bool UseBuffer,
                                                std::span<const std::byte> Prefix)
            -> RecognizeResult
        {
            return ReplayProbeResult(ReplayRequest{std::move(State.Result), State.Buffer,
                                                   std::move(State.Transport), UseBuffer, Prefix});
        }

        /**
         * @brief 读取当前取消或期限事件。
         * @param Control 借用的识别控制值。
         * @param Deadline 用于比较的绝对截止时间。
         * @return 取消或超时事件；尚无控制事件时返回空值。
         */
        [[nodiscard]] static auto ControlEvent(RecognitionControl& Control,
                                               RecognitionControl::Clock::time_point Deadline)
            -> std::optional<RecognitionControlEvent>
        {
            return GetControlEvent(Control, Deadline);
        }

        /**
         * @brief 识别前校验载体并安装控制。
         * @param State 识别期间借用并更新的状态。
         * @return 已结束的早期结果；应继续探测时返回空值。
         */
        [[nodiscard]] static auto PrepareProbe(RecognitionState& State)
            -> std::optional<RecognizeResult>
        {
            if (!State.Transport)
            {
                return std::move(State.Result);
            }
            const bool HasExistingBuffer = !State.Buffer->Empty();
            if (!detail::ArmControl(State.Control, State.Transport, State.Deadline))
            {
                detail::SetResultStatus(
                    ResultStatusRequest{&State.Result, RecognitionStatus::IoError,
                                        std::make_error_code(std::errc::operation_not_supported)});
                return std::move(State.Result);
            }
            const auto Event = ControlEvent(State.Control, State.Deadline);
            if (!Event)
            {
                return std::nullopt;
            }
            detail::InvokeCancel(State.Control);
            detail::SetControlStatus(State.Result, *Event);
            std::span<const std::byte> Prefix;
            if (HasExistingBuffer)
            {
                Prefix = State.Buffer->Data();
            }
            return ReplayContext(State, HasExistingBuffer, Prefix);
        }

        /**
         * @brief 在传输执行器上启动识别流程。
         * @param Transport 按值接收并在阶段间转移的传输。
         * @param Buffer 借用至协程结束的探测缓冲。
         * @param Control 按值接收的取消和期限控制。
         * @return 等待完整识别流程结束后的结果。
         */
        [[nodiscard]] auto Execute(SharedIoTransport Transport, ProbeBuf& Buffer, RecognitionControl Control)
            -> Net::awaitable<RecognizeResult>
        {
            RecognitionState State;
            State.Control = std::move(Control);
            State.Deadline = State.Control.Deadline;
            State.Transport = std::move(Transport);
            State.Buffer = &Buffer;
            if (!State.Transport)
            {
                co_return State.Result;
            }

            co_await Net::dispatch(State.Transport->Executor(), Net::use_awaitable);
            if (auto Early = PrepareProbe(State))
            {
                co_return std::move(*Early);
            }
            co_return co_await ProbeStage(std::move(State));
        }

        /**
         * @brief 执行缓冲首包探测阶段。
         * @param State 按值移交的当前识别状态。
         * @return 等待探测和控制竞速结束后的识别结果。
         */
        [[nodiscard]] auto ProbeStage(RecognitionState State)
            -> Net::awaitable<RecognizeResult>
        {
            auto Race = co_await detail::AwaitWithControl(ProbeBuffered(State.Transport, *State.Buffer),
                                                          ControlRaceRequest{State.Control, State.Deadline});
            const auto Prefix = State.Buffer->Data();
            if (Race.Controlled)
            {
                detail::SetControlStatus(State.Result, Race.Event);
                co_return ReplayContext(State, true, Prefix);
            }
            if (const auto Event = ControlEvent(State.Control, State.Deadline))
            {
                detail::InvokeCancel(State.Control);
                detail::SetControlStatus(State.Result, *Event);
                co_return ReplayContext(State, true, Prefix);
            }
            State.Probe = std::move(Race.Value);
            State.Result.detected = State.Probe.Type;
            State.Result.success = true;
            State.Result.Status = RecognitionStatus::Accepted;
            State.Result.ProbeBytes = Prefix.size();
            if (!State.Probe.Success)
            {
                State.Result.success = false;
                co_return ReplayContext(State, true, Prefix);
            }
            if (State.Probe.Type != Prism::Contract::ProtocolType::Tls)
            {
                co_return ReplayContext(State, true, Prefix);
            }
            co_return co_await ReadStage(std::move(State));
        }

        /**
         * @brief 读取 TLS ClientHello 并回放预读字节。
         * @param State 按值移交的当前识别状态。
         * @return 等待读取、回放和后续路由结束后的识别结果。
         */
        [[nodiscard]] auto ReadStage(RecognitionState State)
            -> Net::awaitable<RecognizeResult>
        {
            auto Race = co_await detail::AwaitWithControl(ReadClientHello(*State.Transport, *State.Buffer),
                                                          ControlRaceRequest{State.Control, State.Deadline});
            const auto Captured = State.Buffer->Data();
            if (Race.Controlled)
            {
                detail::SetControlStatus(State.Result, Race.Event);
                co_return ReplayContext(State, true, Captured);
            }
            if (const auto Event = ControlEvent(State.Control, State.Deadline))
            {
                detail::InvokeCancel(State.Control);
                detail::SetControlStatus(State.Result, *Event);
                co_return ReplayContext(State, true, Captured);
            }
            const auto [ReadError, Features] = std::move(Race.Value);
            State.Features = Features;
            State.Result.preread.assign(Captured.begin(), Captured.end());
            State.Result.ProbeBytes = Captured.size();
            auto Replayed = State.Buffer->Replay(State.Transport);
            if (!Replayed)
            {
                auto Failure = Replayed.error();
                if (ReadError != Error::None)
                {
                    Failure = Prism::Fault::FromNative(Prism::make_error_code(ReadError));
                }
                detail::SetResultStatus(ResultStatusRequest{&State.Result, RecognitionStatus::IoError,
                    Prism::Fault::ToNative(Failure)});
                State.Result.FaultCode = Failure.Code;
                State.Result.NativeError = Failure.Native;
                State.Result.transport = std::move(State.Transport);
                co_return std::move(State.Result);
            }
            if (ReadError != Error::None)
            {
                State.Result.transport = std::move(*Replayed);
                State.Result.success = false;
                co_return std::move(State.Result);
            }
            State.Transport = std::move(*Replayed);
            co_return co_await RouteStage(std::move(State));
        }

        /**
         * @brief 按 SNI 选择路由和方案执行器。
         * @param State 按值移交的当前识别状态。
         * @return 等待路由检查或方案执行结束后的识别结果。
         */
        [[nodiscard]] auto RouteStage(RecognitionState State)
            -> Net::awaitable<RecognizeResult>
        {
            if (!Routes_)
            {
                State.Result.transport = std::move(State.Transport);
                State.Result.success = false;
                co_return std::move(State.Result);
            }
            if (!State.Transport)
            {
                State.Result.success = false;
                co_return std::move(State.Result);
            }
            auto Pool =
                std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 1});
            auto Created = Prism::Transport::ReplayIo::Create(
                State.Transport,
                Prism::Transport::ReplayOptions{Prism::Recognition::MaxTlsClientHelloBytes,
                                                Prism::Transport::ReplayMode::Candidate, std::move(Pool)});
            if (!Created)
            {
                State.Result.transport = std::move(State.Transport);
                State.Result.success = false;
                co_return std::move(State.Result);
            }
            auto Owner = std::move(*Created);
            const auto Route = Routes_->LookupValue(State.Features.ServerName);
            if (!Route)
            {
                (void)Owner->Rewind();
                State.Result.transport = std::move(Owner);
                State.Result.success = false;
                co_return std::move(State.Result);
            }
            State.Result.scheme = Route->Scheme;
            if (Route->Protocol != Prism::Contract::ProtocolType::Unknown)
            {
                State.Result.detected = Route->Protocol;
            }
            if (State.Result.scheme.empty())
            {
                (void)Owner->Rewind();
                State.Result.transport = std::move(Owner);
                State.Result.success = Route->AllowFallback;
                co_return std::move(State.Result);
            }
            if (!Executor_ || !Executor_->Has(State.Result.scheme))
            {
                (void)Owner->Rewind();
                State.Result.transport = std::move(Owner);
                State.Result.success = false;
                co_return std::move(State.Result);
            }
            (void)Owner->Rewind();
            co_return co_await ExecuteStage(std::move(State), std::move(Owner));
        }

        /**
         * @brief 在控制竞速下执行已选方案。
         * @param State 按值移交的当前识别状态。
         * @param Owner 按值移交的可回退重放传输。
         * @return 等待方案执行和控制竞速结束后的识别结果。
         */
        [[nodiscard]] auto ExecuteStage(RecognitionState State,
                                        std::shared_ptr<Prism::Transport::ReplayIo> Owner)
            -> Net::awaitable<RecognizeResult>
        {
            detail::ControlRaceResult<SharedIoTransport> Race;
            try
            {
                Race = co_await detail::AwaitWithControl(Executor_->Execute(State.Result.scheme, Owner),
                                                         ControlRaceRequest{State.Control, State.Deadline});
            }
            catch (...)
            {
                RecoverSchemeFailure(State.Result, std::move(Owner));
                co_return std::move(State.Result);
            }
            if (Race.Controlled)
            {
                detail::SetControlStatus(State.Result, Race.Event);
                RecoverSchemeFailure(State.Result, std::move(Owner));
                co_return std::move(State.Result);
            }
            if (const auto Event = ControlEvent(State.Control, State.Deadline))
            {
                detail::InvokeCancel(State.Control);
                detail::SetControlStatus(State.Result, *Event);
                RecoverSchemeFailure(State.Result, std::move(Owner));
                co_return std::move(State.Result);
            }
            auto Wrapped = std::move(Race.Value);
            if (!Wrapped)
            {
                RecoverSchemeFailure(State.Result, std::move(Owner));
                co_return std::move(State.Result);
            }
            State.Result.transport = std::move(Wrapped);
            co_return std::move(State.Result);
        }

        /**
         * @brief 检查取消和期限是否已经触发。
         * @param Control 借用的识别控制值。
         * @param Deadline 用于比较的绝对截止时间。
         * @return 已取消或超时时返回事件，否则返回空值。
         */
        [[nodiscard]] static auto GetControlEvent(const RecognitionControl& Control,
                                                  RecognitionControl::Clock::time_point Deadline)
            -> std::optional<RecognitionControlEvent>
        {
            if (Control.IsCancelled())
            {
                return RecognitionControlEvent::Cancelled;
            }
            if (Deadline != RecognitionControl::Clock::time_point::max() &&
                RecognitionControl::Clock::now() >= Deadline)
            {
                return RecognitionControlEvent::TimedOut;
            }
            return std::nullopt;
        }

        /** @brief 保存回放识别输入所需的结果、载体和借用前缀。 */
        struct ReplayRequest final
        {
            /** @brief 待移入最终结果的识别状态。 */
            RecognizeResult Result;
            /** @brief 仅在 UseBuffer 为 true 时借用的探测缓冲。 */
            ProbeBuf* Buffer;
            /** @brief 待回放或等待包装的传输载体。 */
            SharedIoTransport Transport;
            /** @brief 是否通过探测缓冲回放。 */
            bool UseBuffer{false};
            /** @brief 仅在调用期间借用的预读前缀。 */
            std::span<const std::byte> Prefix;
        };

        /**
         * @brief 回放缓冲或包装预读前缀并生成结果。
         * @param Request 按值移交的识别结果、载体和借用前缀。
         * @return 复制前缀并附加回放或包装传输的识别结果。
         */
        [[nodiscard]] static auto ReplayProbeResult(ReplayRequest Request)
            -> RecognizeResult
        {
            auto Result = std::move(Request.Result);
            const auto Prefix = Request.Prefix;
            Result.ProbeBytes = Prefix.size();
            Result.preread.assign(Prefix.begin(), Prefix.end());
            if (Request.UseBuffer)
            {
                auto Replay = Request.Buffer->Replay(Request.Transport);
                if (!Replay)
                {
                    const auto Failure = Replay.error();
                    const bool HasPriorFailure = Result.Error ||
                        Result.FaultCode != Prism::Fault::Code::Success ||
                        (Result.Status != RecognitionStatus::NoMatch &&
                            Result.Status != RecognitionStatus::Accepted);
                    Result.transport = std::move(Request.Transport);
                    if (!HasPriorFailure)
                    {
                        detail::SetResultStatus(ResultStatusRequest{&Result, RecognitionStatus::IoError,
                            Prism::Fault::ToNative(Failure)});
                        Result.FaultCode = Failure.Code;
                        Result.NativeError = Failure.Native;
                    }
                    return Result;
                }
                Result.transport = std::move(*Replay);
            }
            else
            {
                Result.transport = WrapPreread(std::move(Request.Transport), Prefix,
                                               std::make_shared<Prism::Memory::BytePool>(
                                                   Prism::Memory::BytePoolOptions{.BlockCount = 1}));
            }
            return Result;
        }

        /**
         * @brief 回收方案失败后的传输或关闭不可回退传输。
         * @param Result 识别期间借用并标记失败的输出结果。
         * @param ReplayOwner 按值移交的可回退重放传输。
         */
        static auto RecoverSchemeFailure(RecognizeResult& Result,
                                         std::shared_ptr<Prism::Transport::ReplayIo> ReplayOwner)
            -> void
        {
            Result.success = false;
            if (!ReplayOwner)
            {
                Result.transport.reset();
                return;
            }
            if (ReplayOwner->CanRewind())
            {
                (void)ReplayOwner->Rewind();
                Result.transport = std::move(ReplayOwner);
                return;
            }
            (void)ReplayOwner->Cancel();
            (void)ReplayOwner->Close();
            Result.transport.reset();
        }

        /**
         * @brief 从借用字节的前缀识别协议。
         * @param Data 仅在调用期间借用的字节范围。
         * @return 前 MaxProbeSize 字节的识别类型；无字节时为 Unknown。
         */
        [[nodiscard]] static auto DetectBuffered(std::span<const std::byte> Data)
            -> Prism::Contract::ProtocolType
        {
            const auto ProbeSize = (std::min)(Data.size(), MaxProbeSize);
            if (ProbeSize == 0)
            {
                return Prism::Contract::ProtocolType::Unknown;
            }
            const auto Bytes =
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Data.data()), ProbeSize);
            return Detect(Bytes);
        }

        /**
         * @brief 读取并按需累积前缀后执行协议探测。
         * @param Transport 按值持有的当前传输载体。
         * @param Buffer 借用至协程结束的探测缓冲。
         * @return 等待探测结束后的协议类型、预读副本和成功标记。
         */
        [[nodiscard]] static auto ProbeBuffered(SharedIoTransport Transport, ProbeBuf& Buffer)
            -> Net::awaitable<ProbeResult>
        {
            ProbeResult Result;
            while (true)
            {
                const auto Data = Buffer.Data();
                const auto ProbeSize = (std::min)(Data.size(), MaxProbeSize);
                if (ProbeSize == 0)
                {
                    const auto Fill = co_await Buffer.ReadSome(*Transport, MaxProbeSize);
                    if (Fill.Status != RecognitionStatus::Accepted)
                    {
                        const auto Current = Buffer.Data();
                        const auto CurrentSize = (std::min)(Current.size(), MaxProbeSize);
                        Result.PreReadSize = CurrentSize;
                        std::copy_n(Current.begin(), CurrentSize, Result.PreRead.begin());
                        Result.Type = DetectBuffered(Current);
                        Result.Success = false;
                        co_return Result;
                    }
                    continue;
                }
                Result.PreReadSize = ProbeSize;
                std::copy_n(Data.begin(), ProbeSize, Result.PreRead.begin());
                Result.Type = DetectBuffered(Data);
                Result.Success = Result.Type != Prism::Contract::ProtocolType::Unknown;
                if (Result.Success || ProbeSize == 0 || ProbeSize >= MaxProbeSize)
                {
                    co_return Result;
                }

                const auto Bytes = std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Data.data()), ProbeSize);
                if (!CouldBeProtocolPrefix(Bytes))
                {
                    co_return Result;
                }

                const auto Fill = co_await Buffer.ReadSome(*Transport, MaxProbeSize - ProbeSize);
                if (Fill.Status != RecognitionStatus::Accepted)
                {
                    const auto Current = Buffer.Data();
                    const auto CurrentSize = (std::min)(Current.size(), MaxProbeSize);
                    Result.PreReadSize = CurrentSize;
                    std::copy_n(Current.begin(), CurrentSize, Result.PreRead.begin());
                    Result.Type = DetectBuffered(Current);
                    Result.Success = false;
                    co_return Result;
                }
            }
        }

        /** @brief 可空借用的 SNI 路由表。 */
        SniRouteTable* Routes_{nullptr};
        /** @brief 可空借用的方案执行器。 */
        Executor* Executor_{nullptr};
    };
}
