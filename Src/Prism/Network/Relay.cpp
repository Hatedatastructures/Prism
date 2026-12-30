/**
 * @file Relay.cpp
 * @brief 双向中继入口、协议应答与上游端点准备实现。
 */
#include <Prism/Network/Relay.hpp>

#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Network/Dialer/RelayService.hpp>
#include <Prism/Network/Relay/State.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <variant>

namespace Prism::Network::Relay
{
    namespace
    {
        /** @brief 记录回复是否已尝试及对应失败结果。 */
        struct ReplyResult final
        {
            /** @brief 回复动作返回的失败原因。 */
            Fault::Failure Failure{};
            /** @brief 是否已经实际调用一次性回复回调。 */
            bool Attempted{false};
        };

        /**
         * @brief 取消后不得启动回复；一旦调用，即使异常也不能重复回复。
         * @param[in,out] Input 持有回复回调与取消检查的中继请求。
         * @param Status 传递给回复回调的拨号状态。
         * @return 等待回复尝试结束后返回是否尝试及失败结果。
         */
        [[nodiscard]] auto ReplyOnce(Request& Input, const Fault::Failure Status)
            -> Net::awaitable<ReplyResult>
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            bool Canceled = Status.Code == Fault::Code::Canceled ||
                Cancellation.cancelled() != Net::cancellation_type::none;
            try
            {
                if (Input.IsCancelled && Input.IsCancelled())
                    Canceled = true;
            }
            catch (...)
            {
                Input.Reply = {};
                co_return ReplyResult{Detail::CurrentFailure(), false};
            }
            if (Canceled)
            {
                Input.Reply = {};
                co_return ReplyResult{{Fault::Code::Canceled}, false};
            }
            if (!Input.Reply)
                co_return ReplyResult{};
            auto Action = std::move(Input.Reply);
            Input.Reply = {};
            Fault::Failure Failure;
            try
            {
                Failure = co_await Action(Status);
            }
            catch (...)
            {
                Failure = Detail::CurrentFailure();
            }
            co_return ReplyResult{Failure, true};
        }

        /**
         * @brief 先尝试失败回复，再关闭与排空；设置失败仍是返回首因。
         * @param[in,out] Input 持有载体和回复动作的中继请求。
         * @param Failure 设置阶段记录的首个失败原因。
         * @return 等待回复、关闭及排空后返回中继结果。
         */
        [[nodiscard]] auto RejectSetup(Request& Input, const Fault::Failure Failure)
            -> Net::awaitable<Result>
        {
            const auto ReplyFailure = co_await ReplyOnce(Input, Failure);
            auto Output = co_await Detail::Reject(std::move(Input), Failure);
            Output.SetupFailed = true;
            if (ReplyFailure.Attempted)
                Output.FailureReply = ReplyFailure.Failure;
            co_return Output;
        }

        /**
         * @brief 包装、装饰并登记上游端点。
         * @param Input 持有端点和一次性装饰动作的请求，原地更新载体。
         * @return 上游准备首因。发生装饰失败时仍登记可关闭的原载体。
         */
        [[nodiscard]] auto PrepareOutbound(Request& Input)
            -> Fault::Failure
        {
            if (auto* Socket = std::get_if<Net::ip::tcp::socket>(&Input.Outbound))
            {
                if (!Socket->is_open())
                    return {Fault::Code::BadGateway};
                Input.Outbound = SharedIoTransport{std::make_shared<Transport::Reliable>(std::move(*Socket))};
            }
            auto& Carrier = std::get<SharedIoTransport>(Input.Outbound);
            if (!Carrier)
                return {Fault::Code::BadGateway};
            Fault::Failure Failure;
            if (auto Decorate = std::exchange(Input.DecorateOutbound, {}))
            {
                try
                {
                    auto Decorated = Decorate(Carrier);
                    if (Decorated)
                        Carrier = std::move(Decorated);
                    else
                        Failure = {Fault::Code::IoError};
                }
                catch (...)
                {
                    Failure = Detail::CurrentFailure();
                }
            }
            if (!Input.Register)
                return Failure;
            Registration Item{.Outbound = Carrier};
            try
            {
                const auto Registered = Input.Register(Item);
                if (!Registered)
                {
                    if (Failure.Failed())
                    {
                        return Failure;
                    }
                    return Registered.error();
                }
                if (!Item.Outbound)
                {
                    if (Failure.Failed())
                    {
                        return Failure;
                    }
                    return Fault::Failure{Fault::Code::Blocked};
                }
                Carrier = std::move(Item.Outbound);
            }
            catch (...)
            {
                if (Failure.Succeeded())
                    Failure = Detail::CurrentFailure();
            }
            return Failure;
        }

        /**
         * @brief 判断端点能否按原生上限准备，装饰后的上游由实际载体处理。
         * @param Input 转发请求。
         * @return 对未装饰的原生 socket 返回真。
         */
        [[nodiscard]] auto HasRawOutbound(const Request& Input) noexcept
            -> bool
        {
            return std::holds_alternative<Net::ip::tcp::socket>(Input.Outbound) && !Input.DecorateOutbound;
        }

        /**
         * @brief 在中继执行域校验输入、交付成功回复并启动双向转发。
         * @param Input 按值接管的中继请求。
         * @return 等待转发与两端退休后返回中继结果。
         */
        [[nodiscard]] auto RunPreparedValue(Request Input)
            -> Net::awaitable<Result>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            if (Input.SetupFailure.Failed())
                co_return co_await RejectSetup(Input, Input.SetupFailure);
            if (!Input.Budget)
            {
                co_return co_await RejectSetup(Input, Input.Budget.error());
            }
            const bool Raw = HasRawOutbound(Input);
            Fault::Failure SetupFailure;
            try
            {
                SetupFailure = PrepareOutbound(Input);
            }
            catch (...)
            {
                SetupFailure = Detail::CurrentFailure();
            }
            if (Input.ReadLimit)
                Input.BufferSize = (std::min)(Input.BufferSize, *Input.ReadLimit);
            if (SetupFailure.Succeeded())
            {
                if (!Input.Inbound)
                    SetupFailure = {Fault::Code::BadGateway};
                else if (!Input.Bytes)
                    SetupFailure = {Fault::Code::ResourceUnavailable};
                else if (Input.BufferSize < 2 || Input.BufferSize > Input.Bytes->BlockSize())
                    SetupFailure = {Fault::Code::InvalidArgument};
            }
            std::shared_ptr<Detail::RelayState> Owner;
            if (SetupFailure.Succeeded())
            {
                const auto Executor = co_await Net::this_coro::executor;
                try
                {
                    Owner = std::make_shared<Detail::RelayState>(Input, Raw, Executor);
                }
                catch (...)
                {
                    SetupFailure = Detail::CurrentFailure();
                }
            }
            if (!Owner)
            {
                if (SetupFailure.Succeeded())
                    SetupFailure = {Fault::Code::ResourceUnavailable};
                co_return co_await RejectSetup(Input, SetupFailure);
            }
            const auto ReplyFailure = co_await ReplyOnce(Owner->Input, {});
            if (ReplyFailure.Failure.Failed())
            {
                auto Result = co_await Detail::Reject(std::move(Owner->Input), ReplyFailure.Failure);
                Result.ReplyFailed = ReplyFailure.Attempted;
                Result.SetupFailed = !ReplyFailure.Attempted;
                co_return Result;
            }
            Result Output;
            Fault::Failure Fatal;
            try
            {
                Output = co_await Detail::RunOnExecutor(Owner);
            }
            catch (...)
            {
                Fatal = Detail::CurrentFailure();
            }
            if (Fatal.Succeeded())
                co_return Output;
            Owner->Record(0, Fatal);
            for (auto& Stream : Owner->Fast)
                Stream.reset();
            Owner->Close();
            for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
                if (Owner->Retirement[Direction] && !Owner->Retirement[Direction]->Arm())
                    Owner->Record(Direction, {Fault::Code::Blocked});
            try
            {
                co_await Detail::FinishByteRelay(Owner);
            }
            catch (...)
            {
                Owner->Record(0, Detail::CurrentFailure());
                for (const auto& Retirement : Owner->Retirement)
                    if (Retirement)
                    {
                        if (!Retirement->IsRetired())
                            Owner->Output.RetirementPending = true;
                        Retirement->RequestRetirement();
                    }
            }
            co_return std::move(Owner->Output);
        }

        /**
         * @brief 从跨执行器投递包装中取出请求并运行。
         * @param Submission 共享持有的中继请求。
         * @return 等待中继结束后返回结果。
         */
        [[nodiscard]] auto RunPrepared(const std::shared_ptr<Request> Submission)
            -> Net::awaitable<Result>
        {
            co_return co_await RunPreparedValue(std::move(*Submission));
        }
    } // namespace

    auto Run(Request Input)
        -> Net::awaitable<Result>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!Input.Inbound)
            co_return co_await Detail::Reject(std::move(Input), {Fault::Code::BadGateway});
        std::shared_ptr<Request> Submission;
        Fault::Failure Failure;
        try
        {
            const auto Executor = Detail::MakeRelayExecutor(Input.Inbound->Executor());
            const auto CurrentExecutor = co_await Net::this_coro::executor;
            if (CurrentExecutor == Executor)
                co_return co_await RunPreparedValue(std::move(Input));
            Submission = std::make_shared<Request>(std::move(Input));
            auto Operation = RunPrepared(Submission);
            co_return co_await Net::co_spawn(Executor, std::move(Operation), Net::use_awaitable);
        }
        catch (...)
        {
            Failure = Detail::CurrentFailure();
        }
        if (Submission && Submission->Inbound)
            co_return co_await RejectSetup(*Submission, Failure);
        if (!Submission)
            co_return co_await RejectSetup(Input, Failure);
        co_return Result{.Failure = Failure};
    }
} // namespace Prism::Network::Relay

namespace Prism::Network
{
    RelayService::RelayService(StreamRelayOptions Options) : Options_(std::move(Options))
    {
    }

    auto RelayService::Run(Prism::Contract::StreamRelayRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return RunOwned(Options_, std::move(Request));
    }

    auto RelayService::RunOwned(StreamRelayOptions Options, Prism::Contract::StreamRelayRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Prism::Foundation::TrafficObservation Observation{Options.Traffic,
            Prism::Foundation::TrafficEvent{.Generation = Request.Metadata.TaskIdentity.Generation,
                .Worker = Request.Metadata.TaskIdentity.WorkerId,
                .Session = Request.Metadata.TaskIdentity.SessionId,
                .Stream = Request.Metadata.TaskIdentity.StreamId,
                .Task = Request.Metadata.TaskIdentity.TaskId,
                .Account = Request.AccountId,
                .Protocol = static_cast<std::uint64_t>(Request.Protocol)}};
        if (Request.Protocol != Prism::Contract::ProtocolType::Unknown)
        {
            Observation.Owner.Ingress = 1U;
            Observation.Owner.Transport = Prism::Foundation::TrafficTransport::Quic;
        }
        Observation.Transfer(Request.InitialUploadBytes,
            Prism::Foundation::TrafficObservation::Direction::Upload);
        Prism::Network::Relay::Request Relay{std::move(Request.Inbound), std::move(Request.Outbound),
            Options.BufferSize, Options.IdleTimeout, Observation, Options.Bytes};
        Relay.Budget = Prism::Account::TransferFor(Request.Lease.Binding());
        const auto Result = co_await Prism::Network::Relay::Run(std::move(Relay));
        Observation.Complete(Result.Failure);
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Network
