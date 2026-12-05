/**
 * @file ReadAccess.hpp
 * @brief HTTP/3 读取循环测试的访问和观察类型。
 */
#pragma once

#include <Prism/Protocols/Http3/NativeCli.hpp>

#include <Prism/Protocols/Http3/NativeSrv.hpp>

#include <Prism/Protocols/Http3/Detail/NativeCli.hpp>

#include <Prism/Protocols/Http3/Detail/NativeSrv.hpp>

#include <TestSupport/Prism/Quic/StreamAct.hpp>

#include <boost/asio/co_spawn.hpp>

#include <boost/asio/error.hpp>

#include <boost/asio/experimental/channel.hpp>

#include <boost/asio/io_context.hpp>

#include <boost/asio/post.hpp>

#include <gtest/gtest.h>

#include <algorithm>

#include <cstddef>

#include <cstdint>

#include <exception>

#include <functional>

#include <memory>

#include <optional>

#include <span>

#include <system_error>

#include <stdexcept>

#include <utility>

#include <vector>


namespace Prism::Http3::Detail
{
    /** @brief 测试读取循环观察到的事件类型。 */
    enum class ReadLoopEventKind : std::uint8_t
    {
        /** @brief 尚未观察到事件。 */
        None,
        /** @brief 已观察到数据事件。 */
        Data,
        /** @brief 已观察到错误事件。 */
        Error,
    };

    /** @brief 记录 HTTP/3 读取循环的事件、数据和终态。 */
    struct ReadLoopObservation final
    {
        /** @brief 读取循环发布的事件类别。 */
        ReadLoopEventKind Kind{ReadLoopEventKind::None};
        /** @brief 已捕获事件携带的载荷字节。 */
        std::vector<std::byte> Data;
        /** @brief 事件附带的读取错误码。 */
        std::error_code Error;
        /** @brief 读取循环保存的首个 Fault 失败。 */
        Prism::Fault::Failure Failure;
        /** @brief 事件是否标记流结束。 */
        bool Fin{false};
        /** @brief ReadLoop 返回后、显式关闭前 owner 是否关闭。 */
        bool ClosedAfterRead{false};
        /** @brief CloseOnExecutor 完成后 owner 是否关闭。 */
        bool ClosedAtEnd{false};
        /** @brief 关闭提供者后其活动是否已退休。 */
        bool ProviderRetiredAtEnd{false};
    };

    /** @brief 记录流容量限制测试的接纳结果。 */
    struct StreamCapacityObservation final
    {
        /** @brief 首个双向流是否已接纳且保持打开。 */
        bool FirstAccepted{false};
        /** @brief 超容量双向流是否已拒绝并关闭。 */
        bool SecondRejected{false};
        /** @brief 额外单向流是否已拒绝并关闭。 */
        bool ExtraUnidirectionalRejected{false};
        /** @brief 预置控制和既有流是否全部保持打开。 */
        bool ControlsPreserved{false};
        /** @brief 终态提供者是否仍保留在流表中。 */
        bool TerminalProviderRetained{false};
    };

    /** @brief 记录拒绝流在退休前后的保留与排空状态。 */
    struct RejectedRetirementObservation final
    {
        /** @brief 是否观察到拒绝或积压上限拒绝。 */
        bool Rejected{false};
        /** @brief 拒绝提供者是否在活动未退休时继续保留。 */
        bool RetainedWhileActive{false};
        /** @brief 测试等待的排空调用是否成功。 */
        bool Drained{false};
        /** @brief 排空后拒绝容器是否已释放。 */
        bool Released{false};
        /** @brief 原活动提供者是否保持打开。 */
        bool ActivePreserved{false};
    };

    /** @brief 为测试驱动并观察 HTTP/3 会话读取循环。 */
    struct Http3ReadLoopTestAccess final
    {
        /**
         * @brief 驱动积压上限拒绝、关闭与排空。
         * @param Owner 借用的服务端 owner；须活到等待结束。
         * @param Providers 按值移交的既有、拒绝及积压提供者。
         * @return 等待拒绝与排空结束后的保留状态观察。
         */
        [[nodiscard]] static auto RunServerRejectionLimit(
            SrvOwner &Owner,
            std::vector<Prism::Quic::SharedStreamProvider> Providers)
            -> Net::awaitable<RejectedRetirementObservation>
        {
            Owner.Streams_.emplace(Providers[0]->StreamId(), Providers[0]);
            Owner.PendingProviders_.push_back(Providers[1]);
            Owner.RejectedProviders_.assign(Providers.begin() + 2, Providers.end());
            SrvOwner::Event Event;
            Event.Type = SrvOwner::EventType::NewStream;
            Event.Provider = Providers[1];
            const auto Rejected = co_await Owner.HandleNewStream(Event);
            RejectedRetirementObservation Result;
            Result.Rejected = !Rejected && Rejected.error().Code == Prism::Fault::Code::ResourceUnavailable;
            Result.RetainedWhileActive = Providers[1]->IsClosed() && Owner.PendingProviders_.size() == 1U &&
                Owner.RejectedProviders_.size() == HeaderLimits::MaxPendingEvents;
            const auto Drained = co_await Owner.Drain();
            Result.Drained = Drained.has_value();
            Result.Released = Owner.PendingProviders_.empty() && Owner.RejectedProviders_.empty();
            co_return Result;
        }

        /**
         * @brief 将提供者副本登记到服务端流表。
         * @param Owner 借用的服务端 owner，须活到调用返回。
         * @param Provider 借用的共享提供者，按值复制到流表。
         */
        static auto RememberServerProvider(SrvOwner &Owner,
            const Prism::Quic::SharedStreamProvider &Provider)
            -> void
        {
            Owner.Streams_.emplace(Provider->StreamId(), Provider);
        }

        /**
         * @brief 驱动拒绝、外部释放和任务排空。
         * @param Owner 借用的服务端 owner；须活到等待结束。
         * @param Providers 按值移交的活动与拒绝提供者。
         * @param Release 按值接收的释放回调，在排空前调用一次。
         * @return 等待拒绝和任务排空结束后的保留状态观察。
         */
        [[nodiscard]] static auto RunServerRejection(
            SrvOwner &Owner,
            std::vector<Prism::Quic::SharedStreamProvider> Providers,
            std::function<void()> Release)
            -> Net::awaitable<RejectedRetirementObservation>
        {
            Owner.Streams_.emplace(Providers[0]->StreamId(), Providers[0]);
            Owner.PendingProviders_.push_back(Providers[1]);
            SrvOwner::Event Event;
            Event.Type = SrvOwner::EventType::NewStream;
            Event.Provider = Providers[1];
            const auto Rejected = co_await Owner.HandleNewStream(Event);
            Owner.PruneClosedStreams();
            RejectedRetirementObservation Result;
            Result.Rejected = Rejected.has_value() && Providers[1]->IsClosed();
            Result.RetainedWhileActive = Owner.RejectedProviders_.size() == 1U &&
                !Providers[1]->Activity()->IsRetired();
            Release();
            Owner.Tasks_.Seal();
            const auto Drained = co_await Owner.Tasks_.Drain();
            Result.Drained = Drained.has_value();
            Result.Released = Owner.RejectedProviders_.empty();
            Result.ActivePreserved = !Providers[0]->IsClosed();
            Owner.CloseOnExecutor();
            co_return Result;
        }

        /**
         * @brief 驱动终态流释放配额后的新流接纳。
         * @param Owner 借用的服务端 owner；须活到等待结束。
         * @param Providers 按值移交的终态流和新流提供者。
         * @return 等待接纳结束后的容量与保留状态观察。
         */
        [[nodiscard]] static auto RunServerTerminalCapacity(
            SrvOwner &Owner,
            std::vector<Prism::Quic::SharedStreamProvider> Providers)
            -> Net::awaitable<StreamCapacityObservation>
        {
            Owner.Streams_.emplace(Providers[0]->StreamId(), Providers[0]);
            SrvOwner::Event Event;
            Event.Type = SrvOwner::EventType::NewStream;
            Event.Provider = Providers[1];
            const auto Accepted = co_await Owner.HandleNewStream(Event);
            StreamCapacityObservation Result;
            Result.FirstAccepted = Accepted.has_value() && !Providers[1]->IsClosed();
            Result.TerminalProviderRetained = Owner.Streams_.contains(Providers[0]->StreamId());
            Owner.CloseOnExecutor();
            co_return Result;
        }

        /**
         * @brief 驱动控制流保留和双向、单向容量限制。
         * @param Owner 借用的服务端 owner；须活到等待结束。
         * @param Providers 按值移交六个预置流及三个容量探测流。
         * @return 等待三次探测结束后的容量观察。
         */
        [[nodiscard]] static auto RunServerCapacity(
            SrvOwner &Owner,
            std::vector<Prism::Quic::SharedStreamProvider> Providers)
            -> Net::awaitable<StreamCapacityObservation>
        {
            for (std::size_t Index = 0; Index < 6U; ++Index)
            {
                const auto &Provider = Providers[Index];
                Owner.Streams_.emplace(Provider->StreamId(), Provider);
                if (Index < 3U) Owner.Http3Streams_[Index] = Provider;
            }
            SrvOwner::Event Extra;
            Extra.Type = SrvOwner::EventType::NewStream;
            Extra.Unidirectional = true;
            Extra.Provider = Providers[8];
            const auto ExtraResult = co_await Owner.HandleNewStream(Extra);
            SrvOwner::Event First;
            First.Type = SrvOwner::EventType::NewStream;
            First.Provider = Providers[6];
            const auto FirstResult = co_await Owner.HandleNewStream(First);
            SrvOwner::Event Second;
            Second.Type = SrvOwner::EventType::NewStream;
            Second.Provider = Providers[7];
            const auto SecondResult = co_await Owner.HandleNewStream(Second);
            StreamCapacityObservation Result;
            Result.FirstAccepted = FirstResult.has_value() && !Providers[6]->IsClosed();
            Result.SecondRejected = SecondResult.has_value() && Providers[7]->IsClosed();
            Result.ExtraUnidirectionalRejected = ExtraResult.has_value() && Providers[8]->IsClosed();
            Result.ControlsPreserved = std::all_of(Providers.begin(), Providers.begin() + 6,
                [](const auto &Provider) { return !Provider->IsClosed(); });
            Owner.CloseOnExecutor();
            co_return Result;
        }

        /**
         * @brief 运行服务端读取循环并采集事件与终态。
         * @param Owner 借用的服务端 owner；须活到等待结束。
         * @param Provider 借用的共享流提供者；须活到等待结束。
         * @param Unidirectional 是否按单向流执行读取循环。
         * @return 等待读取循环、事件采集和关闭结束时返回观察值。
         */
        [[nodiscard]] static auto RunServer(
            SrvOwner &Owner,
            const Prism::Quic::SharedStreamProvider &Provider,
            const bool Unidirectional)
            -> Net::awaitable<ReadLoopObservation>
        {
            co_await Owner.ReadLoop(Provider, Unidirectional);
            ReadLoopObservation Result;
            Result.ClosedAfterRead = Owner.Closed_;
            Result.Failure = Owner.FirstFailure_;
            if (Owner.Events_)
            {
                const auto Event = co_await Owner.Events_->Receive();
                if (!Event)
                {
                    throw std::runtime_error("HTTP/3 read loop published a null event");
                }
                if (Event->Type == SrvOwner::EventType::Data)
                {
                    Result.Kind = ReadLoopEventKind::Data;
                }
                else
                {
                    Result.Kind = ReadLoopEventKind::Error;
                }
                Result.Data = std::move(Event->Data);
                Result.Error = Event->Error;
                Result.Fin = Event->Fin;
            }
            Owner.CloseOnExecutor();
            Result.ClosedAtEnd = Owner.Closed_;
            (void)Provider->Close();
            Result.ProviderRetiredAtEnd = Provider->Activity()->IsRetired();
            co_return Result;
        }

        /**
         * @brief 运行客户端读取循环并采集事件与终态。
         * @param Owner 借用的客户端 owner；须活到等待结束。
         * @param Provider 借用的共享流提供者；须活到等待结束。
         * @return 等待读取循环、事件采集和关闭结束时返回观察值。
         */
        [[nodiscard]] static auto RunClient(
            CliOwner &Owner,
            const Prism::Quic::SharedStreamProvider &Provider)
            -> Net::awaitable<ReadLoopObservation>
        {
            co_await Owner.ReadLoop(Provider);
            ReadLoopObservation Result;
            Result.ClosedAfterRead = Owner.Closed_;
            Result.Failure = Owner.FirstFailure_;
            if (Owner.Events_)
            {
                const auto Event = co_await Owner.Events_->Receive();
                if (!Event)
                {
                    throw std::runtime_error("HTTP/3 read loop published a null event");
                }
                if (Event->Type == CliOwner::EventType::Data)
                {
                    Result.Kind = ReadLoopEventKind::Data;
                }
                else
                {
                    Result.Kind = ReadLoopEventKind::Error;
                }
                Result.Data = std::move(Event->Data);
                Result.Error = Event->Error;
                Result.Fin = Event->Fin;
            }
            Owner.CloseOnExecutor();
            Result.ClosedAtEnd = Owner.Closed_;
            (void)Provider->Close();
            Result.ProviderRetiredAtEnd = Provider->Activity()->IsRetired();
            co_return Result;
        }

    };
}
