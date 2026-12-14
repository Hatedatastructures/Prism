/**
 * @file Pump.hpp
 * @brief Trojan/Vmess 共用的双向 UDP pump 与完整数据面资源。
 * @details 双地址族队列共用一个回复写入器。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Protocols/Common/Packet/Binding.hpp>
#include <Prism/Protocols/Common/Packet/Failure.hpp>
#include <Prism/Protocols/Common/Packet/OperationDeadline.hpp>
#include <Prism/Protocols/Common/Packet/Relay/Contract.hpp>
#include <Prism/Protocols/Common/Packet/Relay/State.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Protocols
{
    namespace Net = boost::asio;
    /** @brief 包中继使用的 UDP 协议类型。 */
    using Udp = Net::ip::udp;

    template <class Wire>
    class DatagramRetire;

    /**
     * @brief 以值持有载体、服务、I/O 队列与回复缓冲的转发 owner。
     * @tparam Wire 协议包收发适配类型。
     */
    template <class Wire>
    class DatagramPump final
    {
        /** @brief 中继使用的载体活动共享句柄。 */
        using ActivityPtr = std::shared_ptr<Prism::Contract::TransportAction>;
        /** @brief 包中继使用的类型化故障。 */
        using Failure = Prism::Fault::Failure;
        /** @brief 中继操作的成功或故障结果。 */
        using Result = std::expected<void, Failure>;
        /** @brief 排队等待处理的包响应通道。 */
        using ReplyQueue =
            Net::experimental::concurrent_channel<void(boost::system::error_code, DatagramReply)>;
        /** @brief 唤醒中继等待者的并发通知通道。 */
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        /** @brief 每个回复队列的最大排队项数。 */
        static constexpr std::size_t QueueLimit = 64;
        /** @brief 每个地址族最多记录的目标端点数。 */
        static constexpr std::size_t PeerLimit = 256;
        /** @brief 单次接收缓冲的最大字节数。 */
        static constexpr std::size_t MaxDatagram = 65535;

        friend class DatagramRetire<Wire>;

    public:
        /**
         * @brief 创建拥有协议载体和包服务的转发器。
         * @param Value 按值移交的协议载体。
         * @param Options 按值移交的服务与观测配置。
         */
        DatagramPump(Wire Value, DatagramRelayOptions Options)
            : Wire_(std::move(Value)), Options_(std::move(Options)),
              Deadline_(Wire_.Executor(), Options_.Services.IdleTimeout),
              Replies_(Wire_.Executor(), QueueLimit), V4_(Wire_.Executor(), false),
              V6_(Wire_.Executor(), true), CarrierActivities_(Wire_.TransportActivities())
        {
            Traffic_.Sink = Options_.Services.Traffic;
            Traffic_.Owner = Prism::Foundation::TrafficEvent{
                .Generation = Options_.Observation.Request.TaskIdentity.Generation,
                .Worker = Options_.Observation.Request.TaskIdentity.WorkerId,
                .Session = Options_.Observation.Request.TaskIdentity.SessionId,
                .Stream = Options_.Observation.Request.TaskIdentity.StreamId,
                .Task = Options_.Observation.Request.TaskIdentity.TaskId,
                .Account = Options_.Observation.AccountId};
        }

        /**
         * @brief 查询根载体的执行域。
         * @return 根载体执行器的副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            return Wire_.Executor();
        }

        /**
         * @brief 获取数据面运行使用的取消槽。
         * @return 本转发器取消信号的槽。
         */
        [[nodiscard]] auto CancellationSlot() noexcept
        {
            return Cancellation_.slot();
        }

        /**
         * @brief 查询完整 NextLayer 链的 Activity 快照。
         * @return 快照引用，须在转发器存活期间使用。
         */
        [[nodiscard]] auto TransportActivities() const noexcept
            -> const std::vector<ActivityPtr>&
        {
            return CarrierActivities_;
        }

        /**
         * @brief 在启动数据面前验证载体和协议目标。
         * @return 载体验证返回的错误码。
         */
        [[nodiscard]] auto Validate() const noexcept
            -> Prism::Fault::Code
        {
            return Wire_.Validate();
        }

        /**
         * @brief 取消当前双向 pump；最终关闭命令由 Retirement 发起。
         * @param CancelRun 为 true 时将取消保存为数据面首因。
         */
        auto Stop(bool CancelRun) noexcept
            -> void
        {
            Closed_ = true;
            if (CancelRun)
            {
                Preserve(Failure{Prism::Fault::Code::Canceled});
            }
            Cancellation_.emit(Net::cancellation_type::all);
            ClosePumps();
        }

        /**
         * @brief 按关闭意图提交 Wire control 并关闭两个地址族的本地 UDP socket。
         * @param CancelRun 是否保留显式取消语义。
         * @return 本轮控制均成功时返回成功，否则返回本轮首个失败。
         */
        [[nodiscard]] auto RequestControls(const bool CancelRun) noexcept
            -> Result
        {
            // 本次结果只看本轮控制动作；ControlFailure_ 仅保留历史首因。
            std::optional<Failure> First;
            if (CancelRun)
            {
                try
                {
                    const auto Control = Wire_.Cancel();
                    if (!Control)
                        Preserve(First, Control.error());
                }
                catch (...)
                {
                    Preserve(First, DatagramFailure::FromException(std::current_exception()));
                }
            }
            try
            {
                const auto Control = Wire_.Close();
                if (!Control)
                    Preserve(First, Control.error());
            }
            catch (...)
            {
                Preserve(First, DatagramFailure::FromException(std::current_exception()));
            }
            CloseSocket(V4_.Socket, &First);
            CloseSocket(V6_.Socket, &First);
            if (First)
            {
                Preserve(ControlFailure_, *First);
                return std::unexpected(*First);
            }
            return {};
        }

        /**
         * @brief 同时运行载体输入、双地址族 UDP 收发与唯一载体写入器。
         * @return 等待数据面结束；成功时返回空结果，否则返回记录的首个失败。
         * @note 数据面结束不表示载体已经退休。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<Result>
        {
            using Net::experimental::awaitable_operators::operator&&;
            try
            {
                const auto [Input, Writer, Families] = co_await (RunInputAndWriter() && RunFamilies());
                const auto [V4, V6] = Families;
                Record(Input);
                Record(Writer);
                Record(V4);
                Record(V6);
            }
            catch (...)
            {
                const auto Cause = DatagramFailure::FromException(std::current_exception());
                if (!IsClosingCancellation(Cause))
                    Preserve(Cause);
                ClosePumps();
            }
            if (FirstFailure_)
                co_return std::unexpected(*FirstFailure_);
            co_return Result{};
        }

        /** @brief 完成一次 Run 的统计报告；幂等保留到退休完成。 */
        auto Report() noexcept
            -> void
        {
            if (Reported_)
                return;
            Options_.Observation.Finish({Datagrams_, UpBytes_, DownBytes_});
            Reported_ = true;
        }

    private:
        /**
         * @brief 在完整退休成功后发布唯一终态事件。
         * @param Cause 终态事件记录的原因。
         */
        auto CompleteTraffic(const Failure Cause) noexcept
            -> void
        {
            if (TrafficCompleted_)
                return;
            if (!Reported_)
                Report();
            Traffic_.Complete(Cause);
            TrafficCompleted_ = true;
        }

        /** @brief 请求取消载体输入，并保留控制失败的首因。 */
        auto CancelInput() noexcept
            -> void
        {
            try
            {
                const auto Control = Wire_.Cancel();
                if (!Control)
                    Preserve(ControlFailure_, Control.error());
            }
            catch (...)
            {
                Preserve(ControlFailure_, DatagramFailure::FromException(std::current_exception()));
            }
        }

        /**
         * @brief 并发运行输入读取和回复写入。
         * @return 等待两者结束，分别返回输入与写入结果。
         */
        [[nodiscard]] auto RunInputAndWriter()
            -> Net::awaitable<std::tuple<Result, Result>>
        {
            using Net::experimental::awaitable_operators::operator&&;
            co_return co_await (ReadInputs() && WriteReplies());
        }

        /**
         * @brief 并发运行两个地址族并在结束后关闭回复队列。
         * @return 等待两个地址族结束，分别返回其结果。
         */
        [[nodiscard]] auto RunFamilies()
            -> Net::awaitable<std::tuple<Result, Result>>
        {
            using Net::experimental::awaitable_operators::operator&&;
            auto Results = co_await (RunFamily(V4_) && RunFamily(V6_));
            Replies_.close();
            co_return Results;
        }

        /**
         * @brief 读取并解析输入，随后送入对应地址族的有界队列。
         * @return 等待输入结束；正常结束返回空值，失败返回错误。
         */
        [[nodiscard]] auto ReadInputs()
            -> Net::awaitable<Result>;

        /**
         * @brief 发送已解析的包，并登记允许回复的端点。
         * @param Lane 地址族状态，须保持有效至等待结束。
         * @return 等待发送循环结束；正常结束返回空值，失败返回错误。
         */
        [[nodiscard]] auto SendPackets(DatagramFamilyLane& Lane)
            -> Net::awaitable<Result>
        {
            for (;;)
            {
                boost::system::error_code QueueError;
                auto Value =
                    co_await Lane.Outgoing.async_receive(Net::redirect_error(Net::use_awaitable, QueueError));
                if (QueueError)
                {
                    Lane.SenderFinished = true;
                    (void)Lane.Ready.try_send(boost::system::error_code{});
                    if (Lane.Socket.is_open() && Options_.Services.IdleTimeout.count() > 0)
                        Lane.Idle.expires_after(Options_.Services.IdleTimeout);
                    co_return Result{};
                }

                boost::system::error_code Error;
                if (!Lane.Socket.is_open())
                {
                    const auto Protocol = Detail::DatagramProtocol(Lane.IsV6);
                    Lane.Socket.open(Protocol, Error);
                    if (!Error)
                        Lane.Socket.bind(Udp::endpoint(Protocol, 0), Error);
                    if (Error)
                    {
                        const auto Cause = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                        Abort(Cause);
                        co_return std::unexpected(Cause);
                    }
                    (void)Lane.Ready.try_send(boost::system::error_code{});
                }

                if (!RememberPeer(Lane, Value.Target))
                {
                    const Failure Cause{Prism::Fault::Code::ResourceUnavailable};
                    Abort(Cause);
                    co_return std::unexpected(Cause);
                }

                std::optional<Prism::Contract::PayPermit> UpPermit;
                if (Prism::Contract::RequiresPermit(Options_.Observation.Budget))
                {
                    auto Grant = co_await Prism::Contract::ReservePacket(Options_.Observation.Budget,
                        Prism::Contract::PayloadDirection::Upload, Value.Payload.size());
                    if (!Grant)
                    {
                        Abort(Grant.error());
                        co_return std::unexpected(Grant.error());
                    }
                    if (Closed_)
                    {
                        co_return Result{};
                    }
                    UpPermit.emplace(std::move(*Grant));
                }
                const auto Sent = co_await Deadline_.AwaitIo(
                    Lane.Socket.async_send_to(Net::buffer(Value.Payload.data(), Value.Payload.size()),
                        Value.Target, Net::redirect_error(Net::use_awaitable, Error)),
                    Error);
                if (!Sent)
                {
                    const auto Cause = Sent.error();
                    Abort(Cause);
                    co_return std::unexpected(Cause);
                }
                if (UpPermit)
                {
                    UpPermit->Finish(*Sent);
                }
                UpBytes_ += *Sent;
                Traffic_.Transfer(*Sent, Prism::Foundation::TrafficObservation::Direction::Upload);
            }
        }

        /**
         * @brief 接收并转交来自本会话目标端点的回复。
         * @param Lane 地址族状态，须保持有效至等待结束。
         * @return 等待接收结束；正常结束返回空值，失败返回错误。
         */
        [[nodiscard]] auto ReceiveReplies(DatagramFamilyLane& Lane)
            -> Net::awaitable<Result>;

        /**
         * @brief 并发运行一个地址族的发送和接收。
         * @param Lane 地址族状态，须保持有效至等待结束。
         * @return 等待收发结束；成功无值，失败返回发送或接收错误。
         */
        [[nodiscard]] auto RunFamily(DatagramFamilyLane& Lane)
            -> Net::awaitable<Result>
        {
            using Net::experimental::awaitable_operators::operator&&;
            const auto [Sender, Receiver] = co_await (SendPackets(Lane) && ReceiveReplies(Lane));
            Record(Sender);
            Record(Receiver);
            if (!Sender)
                co_return std::unexpected(Sender.error());
            if (!Receiver)
                co_return std::unexpected(Receiver.error());
            co_return Result{};
        }

        /**
         * @brief 串行向载体发送两个地址族的回复。
         * @return 等待写入循环结束；正常结束返回空值，失败返回错误。
         */
        [[nodiscard]] auto WriteReplies()
            -> Net::awaitable<Result>
        {
            for (;;)
            {
                boost::system::error_code Error;
                auto Reply = co_await Replies_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    if (Closed_ || InputEnded_)
                        co_return Result{};
                    const auto Cause = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                    Abort(Cause);
                    co_return std::unexpected(Cause);
                }

                std::optional<Prism::Contract::PayPermit> DownPermit;
                if (Prism::Contract::RequiresPermit(Options_.Observation.Budget))
                {
                    auto Grant = co_await Prism::Contract::ReservePacket(Options_.Observation.Budget,
                        Prism::Contract::PayloadDirection::Download, Reply.Payload.size());
                    if (!Grant)
                    {
                        Abort(Grant.error());
                        co_return std::unexpected(Grant.error());
                    }
                    if (Closed_)
                    {
                        co_return Result{};
                    }
                    DownPermit.emplace(std::move(*Grant));
                }
                const auto Sent = co_await Deadline_.Await(Wire_.Send(Reply.Source, Reply.Payload));
                if (!Sent)
                {
                    if (IsClosingCancellation(Sent.error()))
                        co_return Result{};
                    Abort(Sent.error());
                    co_return std::unexpected(Sent.error());
                }
                if (DownPermit)
                {
                    DownPermit->Finish(Reply.Payload.size());
                }
                DownBytes_ += Reply.Payload.size();
                Traffic_.Transfer(Reply.Payload.size(),
                    Prism::Foundation::TrafficObservation::Direction::Download);
            }
        }

        /**
         * @brief 记录允许回复的端点。
         * @param[in,out] Lane 记录端点的地址族状态。
         * @param Target 待记录的目标端点。
         * @return 已存在或登记成功返回 true，容量已满返回 false。
         */
        [[nodiscard]] static auto RememberPeer(DatagramFamilyLane& Lane, const Udp::endpoint& Target)
            -> bool
        {
            if (ContainsPeer(Lane, Target))
                return true;
            if (Lane.Peers.size() == PeerLimit)
                return false;
            Lane.Peers.push_back(Target);
            return true;
        }

        /**
         * @brief 查询地址族是否记录了指定端点。
         * @param Lane 待查询的地址族状态。
         * @param Source 待匹配的来源端点。
         * @return 已记录时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto ContainsPeer(const DatagramFamilyLane& Lane, const Udp::endpoint& Source)
            -> bool
        {
            return std::find(Lane.Peers.begin(), Lane.Peers.end(), Source) != Lane.Peers.end();
        }

        /** @brief 结束输入并关闭两个地址族的出站队列。 */
        auto FinishInput() noexcept
            -> void;

        /**
         * @brief 记录失败、关闭队列和套接字并请求取消载体。
         * @param Cause 需要保留的失败原因。
         */
        auto Abort(const Failure Cause) noexcept
            -> void;

        /**
         * @brief 判断失败是否为关闭期间的取消。
         * @param Cause 待判断的失败。
         * @return 已关闭且失败为取消时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosingCancellation(const Failure& Cause) const noexcept
            -> bool;

        /** @brief 关闭收发队列和地址族套接字，并记录控制失败。 */
        auto ClosePumps() noexcept
            -> void;

        /**
         * @brief 取消并关闭已打开的 UDP 套接字。
         * @param Socket 将被关闭的套接字。
         * @param First 非空时保留首个取消或关闭错误。
         */
        auto CloseSocket(Udp::socket& Socket, std::optional<Failure>* First) noexcept
            -> void;

        /**
         * @brief 保存首个数据面失败。
         * @param Cause 候选失败；成功值和后续失败被忽略。
         */
        auto Preserve(const Failure Cause) noexcept
            -> void
        {
            if (Cause.Succeeded() || FirstFailure_)
                return;
            FirstFailure_ = Cause;
        }

        /**
         * @brief 从操作结果中保存数据面首因。
         * @param Value 待检查的操作结果。
         */
        auto Record(const Result& Value) noexcept
            -> void
        {
            if (!Value)
                Preserve(Value.error());
        }

        /**
         * @brief 在目标中保留首个失败。
         * @param[in,out] First 接收首因；已有值时不覆盖。
         * @param Next 待保存的结果，成功值被忽略。
         */
        static auto Preserve(std::optional<Failure>& First, const Failure Next) noexcept
            -> void
        {
            if (Next.Succeeded() || First)
                return;
            First = Next;
        }

        /** @brief 协议载体。 */
        Wire Wire_;
        /** @brief 服务与观测配置。 */
        DatagramRelayOptions Options_;
        /** @brief 数据面操作的空闲期限。 */
        OpDeadline Deadline_;
        /** @brief 等待载体写出的回复队列。 */
        ReplyQueue Replies_;
        /** @brief IPv4 收发状态。 */
        DatagramFamilyLane V4_;
        /** @brief IPv6 收发状态。 */
        DatagramFamilyLane V6_;
        /** @brief 载体链活动的共享句柄快照。 */
        std::vector<ActivityPtr> CarrierActivities_;
        /** @brief 流量与终态事件记录器。 */
        Prism::Foundation::TrafficObservation Traffic_;
        /** @brief 运行协程的取消信号。 */
        Net::cancellation_signal Cancellation_;
        /** @brief 数据面记录的首个失败。 */
        std::optional<Failure> FirstFailure_;
        /** @brief 载体及 socket 控制动作的首个失败。 */
        std::optional<Failure> ControlFailure_;
        /** @brief 发往目标的字节数。 */
        std::size_t UpBytes_{0};
        /** @brief 转交给载体的回复字节数。 */
        std::size_t DownBytes_{0};
        /** @brief 已读取的包数。 */
        std::uint64_t Datagrams_{0};
        /** @brief 输入及地址族出站队列是否已结束。 */
        bool InputEnded_{false};
        /** @brief 转发器是否已停止。 */
        bool Closed_{false};
        /** @brief 是否已提交本次统计报告。 */
        bool Reported_{false};
        /** @brief 是否已发布终态流量事件。 */
        bool TrafficCompleted_{false};
    };
} // namespace Prism::Protocols

#include <Prism/Protocols/Common/Packet/Relay/PumpClose.hpp>
#include <Prism/Protocols/Common/Packet/Relay/PumpRead.hpp>
