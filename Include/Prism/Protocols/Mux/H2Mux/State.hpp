/**
 * @file State.hpp
 * @brief H2Mux HTTP/2 会话的并发准入、共享传输及流退休 owner。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <Prism/Transport/Detail/TlsDataPlaneTakeover.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Fault/FailureState.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <Prism/Lifecycle/Task/Registry.hpp>

namespace Prism::Mux::H2Mux
{
    class Http2Stream;

    struct Http2State final : std::enable_shared_from_this<Http2State>
    {
        using FlushChannel = Net::experimental::channel<void(boost::system::error_code)>;
        using DrainChannel = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        using StreamDrainChannel = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
        using Failure = Prism::Fault::Failure;

        struct FlushResult final
        {
            Failure Error;
            bool CloseCanceled{false};

            [[nodiscard]] explicit operator bool() const noexcept
            {
                return Error.Succeeded();
            }

            [[nodiscard]] auto operator!() const noexcept -> bool
            {
                return Error.Failed();
            }
        };

        /** @brief 同一写门闩等待批次的实际写入结果，由 strand 串行访问。 */
        struct FlushBatch final
        {
            explicit FlushBatch(Net::any_io_executor Executor) : Notify(std::move(Executor), 1) {}

            FlushChannel Notify;
            FlushResult Result;
            bool Done{false};
        };

        Http2State(Prism::SharedTransmission RawValue, std::size_t MaxStreamsValue,
            bool DeferAcceptValue = false);

        /** @brief 根连接的串行执行器；缓存类型擦除结果供所有流和操作复用。 */
        const Net::any_io_executor Strand;
        Prism::SharedTransmission Raw;
        const std::size_t MaxStreams;
        std::shared_ptr<Prism::Http2::Session> Session;
        /** @brief root 自有 accept loop 在 catalog 登记后才提交 :status 200。 */
        std::atomic<bool> DeferAccept{false};
        Net::experimental::channel<void(boost::system::error_code)> Notify;
        Net::experimental::channel<void(boost::system::error_code)> RetirementNotify;
        Net::experimental::channel<void(boost::system::error_code)> ReceiveFlushNotify;
        StreamDrainChannel StreamDrainNotify;
        Net::experimental::channel<void(boost::system::error_code)> RunCompletionNotify;
        std::atomic<bool> NotifyPending{false};
        std::atomic<bool> RetirementPending{false};
        std::atomic<bool> StreamRetirementPending{false};
        std::atomic<bool> ReceiveFlushPending{false};
        std::atomic<bool> StreamDrainPending{false};
        /** @brief 当前有 owner 正在等待 accept；终态到达时已排队流必须交付给它。 */
        std::atomic<std::size_t> AcceptWaiters{0};
        std::shared_ptr<DrainChannel> DrainGate;
        std::shared_ptr<FlushChannel> FlushGate;
        /** @brief 等待写门闩的调用共享一个批次，不持有已经开始写入的批次。 */
        std::shared_ptr<FlushBatch> PendingFlush;
        /** @brief 持有写门闩的协程会继续收集待发帧；失败由对应调用者处理。 */
        std::atomic<bool> FlushInProgress{false};
        /** @brief 底层写失败后，后续写者必须收到相同失败，不能把已收集帧误报成功。 */
        std::optional<FlushResult> FlushFailure;
        /// TLS 数据面接管租约：稳态读写经 plane 同步驱动，旧异步 TLS 机器封止。
        Prism::Transport::Detail::TlsDataPlaneTakeover TlsTakeover;
        bool TlsTakeoverTried{false};
        /** @brief 惰性接管 TLS 数据面；失败保持空租约并回退原异步路径。 */
        auto EnsureTlsPlane() noexcept -> void
        {
            if (TlsTakeoverTried || !Raw || TlsTakeover.Plane())
                return;
            TlsTakeoverTried = true;
            TlsTakeover = Prism::Transport::Detail::TryTakeoverTlsDataPlane(*Raw);
        }
        std::deque<std::shared_ptr<Http2Stream>> Incoming;
        std::map<std::int32_t, std::shared_ptr<Http2Stream>> Streams;
        std::deque<std::int32_t> DeferredRefusedStreams;
        std::shared_ptr<Prism::Lifecycle::TaskRegistry> Tasks;
        Prism::Lifecycle::TaskIdentity Identity;
        Prism::Fault::FailureState FirstFailure;
        Prism::Fault::FailureState CloseCancellation;
        Prism::Fault::FailureState ConnectionTerminal;
        std::atomic<bool> CloseRequested{false};
        bool Closed{false};
        bool RetirementPumpStarted{false};
        bool TasksDrained{false};
        bool RawDrained{false};
        std::atomic<bool> RunCompleted{false};
        std::atomic<bool> Retired{false};

        auto OnHeaders(std::int32_t StreamId, const Prism::Http2::HeaderList &Headers,
                       bool EndStream) -> void;
        auto OnData(std::int32_t StreamId, std::span<const std::byte> Data) -> void;
        auto OnRemoteClose(const Prism::Http2::StreamReceiveClosure &Closure) -> void;
        auto ApplyRefusedStreams() -> void;
        auto RemoveIncoming(std::int32_t StreamId) -> void;
        [[nodiscard]] auto IsIncoming(std::int32_t StreamId) const -> bool;
        auto NotifyAccept() noexcept -> void;
        auto StartRetirementPump() -> std::expected<void, Failure>;
        [[nodiscard]] auto RunRetirementPump() -> Net::awaitable<void>;
        [[nodiscard]] auto RunReceiveFlushPump() -> Net::awaitable<void>;
        auto QueueRetirement() -> void;
        auto QueueReceiveFlush() -> void;
        auto NotifyStreamDrain() -> void;
        auto RetireStream(std::int32_t StreamId, const std::shared_ptr<Http2Stream> &Stream) -> void;
        auto RecordFailure(Failure Value) noexcept -> void;
        auto RecordConnectionTerminal(Failure Value) noexcept -> void;
        [[nodiscard]] auto ConnectionCloseFailure() const noexcept -> Failure;
        auto RecordCloseCancellation(Failure Value) noexcept -> void;
        [[nodiscard]] auto Drain() -> Net::awaitable<std::expected<void, Failure>>;
        [[nodiscard]] auto DrainStreams() -> Net::awaitable<bool>;
        [[nodiscard]] auto DrainRaw() -> Net::awaitable<bool>;
        auto RefreshRetirement() noexcept -> void;
        auto NotifyRunCompleted() noexcept -> void;
        [[nodiscard]] auto WaitForRunCompletion() -> Net::awaitable<void>;
        [[nodiscard]] auto WriteAll(std::span<const std::byte> Data)
            -> Net::awaitable<std::expected<void, Failure>>;
        /** @brief 保留状态直到写入完成，并在连接 strand 上交付共享批次回执。 */
        [[nodiscard]] auto Flush() -> Net::awaitable<FlushResult>;
        auto Close() -> void;

    private:
        [[nodiscard]] static auto FlushOwned(std::shared_ptr<Http2State> Owner, bool StrandBound)
            -> Net::awaitable<FlushResult>;
        [[nodiscard]] static auto WaitForFlushBatch(const std::shared_ptr<FlushBatch>& Batch)
            -> Net::awaitable<FlushResult>;
        [[nodiscard]] auto CoalesceImmediateFlush() -> Net::awaitable<void>;
        auto CompleteFlushBatch(const std::shared_ptr<FlushBatch>& Batch, const FlushResult& Result) -> void;

        bool CoalescingActive_{false};
        std::uint8_t CoalescingMisses_{0U};
        std::uint16_t CoalescingReprobeCountdown_{0U};
    };
}
