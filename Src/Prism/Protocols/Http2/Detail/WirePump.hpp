/**
 * @file WirePump.hpp
 * @brief HTTP/2 承载 整块 wire 写泵：单写协程串行驱动 H2 装配 + TLS 数据面。
 * @details 所有 wire 写（DATA 装配、控制帧、冲刷、close_notify）都由泵内唯一写协程
 *          串行执行；生产者（WriteData/Finish/FlushControl）只按序投递事件并等待装配完成。
 *          写完成语义为字节已进入批次（所有权移交），与 WireWriter 时代一致；
 *          teardown 按事件队列自然排空：END_STREAM 数据先于 close_notify 上 wire。
 *          背压：批次+事件队列是唯一在飞缓冲，窗口不足时写协程挂起在 AwaitWritable；
 *          读 driver 从不因 wire 背压挂起（FlushControl 不等待物理写），避免双向死锁。
 *          所有权：首次投递时启动写协程并以 shared_from_this 保活；Close 封死新写入，
 *          写协程排空批次后退出；Drain/IsRetired 反映写协程真实退栈。
 */
#pragma once

#include <Prism/Contract/Ingress/InboundAdmission.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Transport/Detail/TlsDataPlaneTakeover.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IByteStream.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <system_error>
#include <vector>

namespace Prism::Http2::Detail
{
    namespace Net = boost::asio;

    /// h2 会话共享指针。
    using SharedH2Session = std::shared_ptr<Session>;

    /**
     * @class WirePump
     * @brief HTTP/2 承载 的整块 wire 写 owner。
     */
    class WirePump final : public std::enable_shared_from_this<WirePump>
    {
    public:
        using WriteResult = std::expected<void, Prism::Fault::Failure>;
        using FailureCallback = std::function<void(Prism::Fault::Failure)>;
        using CompletionChannel =
            Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure)>;

        static constexpr std::size_t FlushThreshold{96U * 1024U};

        WirePump(
            Prism::SharedTransmission Carrier,
            SharedH2Session Session,
            FailureCallback OnFailure);

        WirePump(const WirePump &) = delete;
        auto operator=(const WirePump &) -> WirePump & = delete;

        /**
         * @brief 写入一段流数据：投递装配事件并等待全部帧进入批次（所有权移交）。
         * @details Data 借用至返回；完成后字节由事件副本与批次持有，与 WireWriter 契约一致。
         */
        [[nodiscard]] auto WriteData(std::int32_t StreamId, std::span<const std::byte> Data)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 两段载荷拼接进同一数据事件：前缀与正文共享一次装配与完成等待。
         * @details 用于 gRPC 信封等协议前缀必须与载荷保序的场景；语义与两次 WriteData 等价，
         *          但只有一次事件拷贝与一次完成交接。
         */
        [[nodiscard]] auto WriteDataParts(std::int32_t StreamId, std::span<const std::byte> Prefix,
            std::span<const std::byte> Data) -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 把已编码的控制帧字节按事件序插入 DATA 流之后。
         * @details 用于 gRPC trailers 等必须与最终 DATA 严格保序的控制帧；与 FlushControl
         *          的优先控制通道不同，本入口走常规事件队列，排在既有数据之后。
         *          Bytes 借用至返回；完成后字节由事件副本与批次持有。
         */
        [[nodiscard]] auto WriteControlOrdered(std::span<const std::byte> Bytes)
            -> Net::awaitable<WriteResult>;

        /** @brief 写 END_STREAM 空 DATA 帧；按事件序排在已提交数据之后。 */
        [[nodiscard]] auto Finish(std::int32_t StreamId) -> Net::awaitable<WriteResult>;

        /**
         * @brief 写半关闭：按事件序在已提交数据之后发送 close_notify。
         * @details teardown 必须使用本入口而不是 Encrypted->WriteShutdown——接管后旧 TLS 异步
         *          机器已封止驱动权，绕过泵会形成双驱动。
         */
        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<WriteResult>;

        /**
         * @brief 把会话 TxBuffer 中的控制帧投递进写协程；读泵在 Feed 后调用。
         * @details 本入口绝不挂起调用协程——写协程独立承担 wire 背压，读 driver 不会
         *          停止消费入站数据（否则窗口更新停摆形成双向死锁）。
         */
        [[nodiscard]] auto FlushControl() -> Net::awaitable<WriteResult>;

        /** @brief 封止新写入；写协程排空存量后退出。 */
        auto Close() noexcept -> void;

        [[nodiscard]] auto CloseFailure() const noexcept -> Prism::Fault::Failure;

        /** @brief 写协程真实退栈后为真；保持 WireWriter 时代的退休查询语义。 */
        [[nodiscard]] auto IsRetired() const noexcept -> bool;

        /** @brief 封止并等待写协程排空存量退栈。 */
        [[nodiscard]] auto Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 供读路径借用的数据面；未接管时为空。触发惰性接管尝试。 */
        [[nodiscard]] auto Plane() noexcept -> Prism::Transport::IByteStream *;

    private:
        enum class EventKind : std::uint8_t
        {
            Data,
            Control,
            EndStream,
            Shutdown,
        };

        struct Event final
        {
            EventKind Kind{EventKind::Data};
            std::int32_t StreamId{0};
            std::vector<std::byte> Payload;
            std::size_t Offset{0};
            std::shared_ptr<CompletionChannel> Done;
        };

        /** @brief 惰性接管 TLS 数据面；失败或已尝试后保持回退路径。 */
        auto EnsurePlane() noexcept -> void;

        /** @brief 记录首个 wire 失败并一次性通知关闭链。 */
        auto RecordFailure(Prism::Fault::Failure Failure) noexcept -> void;

        /** @brief 投递事件并按需要在连接 executor 上启动写协程。 */
        [[nodiscard]] auto PostEvent(std::shared_ptr<Event> Value) -> WriteResult;

        /** @brief 幂等启动写协程；写协程内共享 owner 保活到退栈。 */
        auto StartWriter() -> void;

        /** @brief 写协程主循环：按序装配事件、冲刷批次、排空后退休。 */
        [[nodiscard]] auto RunWriter() -> Net::awaitable<void>;

        /** @brief 冲刷批次到 wire：双缓冲交换后同步写尽；写协程内唯一调用点。 */
        [[nodiscard]] auto FlushBatch() -> Net::awaitable<WriteResult>;

        /**
         * @brief 冲刷控制帧批次：控制帧（WINDOW_UPDATE/SETTINGS/RST）对流控 DATA 有严格优先权。
         * @details h2 流控的正确性要求信用更新不被对端接收窗口耗尽而阻塞的 DATA 挡住——
         *          否则形成"写协程等信用、信用在写协程队列里"的结构死锁。控制帧独立小批次，
         *          任何 DATA 等待点之前先冲刷控制帧；与 DATA 的相对顺序由装配程序序保持：
         *          控制帧先到 wire 不构成协议违规（RFC 7540 帧间只要求单帧原子）。
         */
        [[nodiscard]] auto FlushControlBatch() -> Net::awaitable<WriteResult>;

        /** @brief 把 TxBuffer 的控制帧移到控制批次；返回是否产生了控制字节。 */
        [[nodiscard]] auto DrainControl() noexcept -> bool;

        /** @brief 装配当前 DATA 事件的下一帧；返回 false 表示需要等待或事件完结前失败。 */
        [[nodiscard]] auto AssembleDataFrame(Event &Current) -> Net::awaitable<bool>;

        /** @brief 冲刷一块密文到 plane 或回退载体。 */
        [[nodiscard]] auto WriteWire(std::span<const std::byte> Chunk) -> Net::awaitable<Prism::IoResult>;

        /** @brief 失败事件并推进到下一个。 */
        auto CompleteEvent(std::shared_ptr<Event> &Current, Prism::Fault::Failure Failure) noexcept -> void;

        Prism::SharedTransmission Carrier_;
        SharedH2Session Session_;
        FailureCallback OnFailure_;
        Prism::Transport::Detail::TlsDataPlaneTakeover Takeover_;
        bool TakeoverTried_{false};
        std::deque<std::shared_ptr<Event>> Events_;
        std::vector<std::byte> Batch_;
        std::vector<std::byte> ControlBatch_;
        std::vector<std::byte> Inflight_;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Wake_;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> Idle_;
        bool Closed_{false};
        bool WriterStarted_{false};
        std::atomic_bool Retired_{false};
        bool FailureNotified_{false};
        Prism::Fault::Failure FirstFailure_{};
    };

} // namespace Prism::Http2::Detail
