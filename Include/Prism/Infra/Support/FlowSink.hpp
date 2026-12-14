/**
 * @file FlowSink.hpp
 * @brief 流量与 recognition admission 耗时的数值观察接口
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <variant>

namespace Prism::Foundation
{

    /** @brief 字节增量和一次终结观察分开计数；增量不得重复计入终结事件。 */
    enum class TrafficEventKind : std::uint8_t
    {
        /** @brief 成功传输的字节增量。 */
        Bytes,
        /** @brief 业务终态。 */
        Completed,
        /** @brief 入站识别耗时样本。 */
        RecognitionLatency,
        /** @brief 会话与协议身份关联。 */
        ProtocolAssociated,
        /** @brief 网络操作耗时样本。 */
        NetworkLatency,
    };

    /** @brief 物理入口归属；未发布归属的路径保持 Unknown，不能推断为 TCP。 */
    enum class TrafficTransport : std::uint8_t
    {
        /** @brief 入口承载尚未归属。 */
        Unknown,
        /** @brief TCP 入口承载。 */
        Tcp,
        /** @brief UDP 入口承载。 */
        Udp,
        /** @brief QUIC 入口承载。 */
        Quic
    };
    /** @brief 逻辑计量层级；Mux 子流不得再重复累计根承载字节。 */
    enum class TrafficPayloadLayer : std::uint8_t
    {
        /** @brief 计量层级尚未归属。 */
        Unknown,
        /** @brief 逻辑流数据。 */
        LogicalStream,
        /** @brief 包。 */
        Datagram,
        /** @brief 多路复用子流数据。 */
        MuxStream
    };
    /** @brief 网络耗时对应的操作阶段。 */
    enum class NetworkLatencyStage : std::uint8_t
    {
        /** @brief DNS 解析阶段。 */
        DnsResolution,
        /** @brief TCP 连接阶段。 */
        TcpConnect
    };

    /** @struct TrafficEvent @brief 数值观察事件；普通流量不携带时间，终结不得重复累计已上报的字节。 */
    struct TrafficEvent final
    {
        /** @brief 事件所属代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 事件所属工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 事件所属会话标识。 */
        Prism::SessionId Session{};
        /** @brief 事件所属流标识。 */
        Prism::StreamId Stream{};
        /** @brief 事件所属任务标识。 */
        Prism::TaskId Task{};
        /** @brief 事件所属账户标识。 */
        Prism::AccountId Account{};
        /** @brief 上行字节增量。 */
        std::size_t Up{0};
        /** @brief 下行字节增量。 */
        std::size_t Down{0};
        /** @brief 事件类别。 */
        TrafficEventKind Kind{TrafficEventKind::Completed};
        /** @brief 识别或网络耗时事件的实测微秒数。 */
        std::uint64_t DurationMicroseconds{0};
        /** @brief 协议关联事件使用的 ProtocolType 数值身份。 */
        std::uint64_t Protocol{0};
        /** @brief 真实业务终态，观察丢弃及聚合失败另计，不改写此原因。 */
        Prism::Fault::Failure Failure{};
        /** @brief 本代配置协议下标加一；零表示尚未归属。 */
        std::uint64_t ProtocolInstance{0};
        /** @brief 本代配置入口下标加一；由 Transport 限定身份。 */
        std::uint64_t Ingress{0};
        /** @brief 入口承载归属。 */
        TrafficTransport Transport{TrafficTransport::Unknown};
        /** @brief 字节计量层级。 */
        TrafficPayloadLayer PayloadLayer{TrafficPayloadLayer::Unknown};
        /** @brief 网络耗时事件对应的阶段。 */
        NetworkLatencyStage NetworkStage{NetworkLatencyStage::DnsResolution};
    };

    /** @brief 一次真实入站 recognition admission 耗时；所有字段均为数值身份。 */
    struct RecognitionLatencySample final
    {
        /** @brief 识别所属代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 识别所属工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 识别所属会话标识。 */
        Prism::SessionId Session{};
        /** @brief 实测耗时，单位为微秒。 */
        std::uint64_t DurationMicroseconds{0};
        /** @brief TCP 监听序号，零表示未归属。 */
        std::uint64_t Ingress{0};
    };

    /**
     * @brief 非阻塞、无分配的入站识别耗时观察接口。
     * @details 调用方仅在 sink 已安装时取时钟。
     */
    struct RecognitionLatencySink
    {
        /** @brief 销毁识别耗时观察接口。 */
        virtual ~RecognitionLatencySink() = default;

        /**
         * @brief 提交实际耗时；观察失败不得改变识别结果。
         * @param Sample 按值提交的耗时及数值身份；实现的有界队列拥有样本。
         */
        virtual auto ReportRecognitionLatency(RecognitionLatencySample Sample) noexcept
            -> void = 0;
    };

    /** @brief Session 动态统计 scope 的唯一最终关闭 owner。 */
    struct SessionTrafficOwner final
    {
        /** @brief 会话所属工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 待退休的会话标识。 */
        Prism::SessionId Session{};
    };

    /** @brief Stream 动态统计 scope 的唯一最终关闭 owner；wire ID 受父 Session 限定。 */
    struct StreamTrafficOwner final
    {
        /** @brief 流所属工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 流所属父会话标识。 */
        Prism::SessionId ParentSession{};
        /** @brief 待退休的流标识。 */
        Prism::StreamId Stream{};
    };

    /** @brief Task 动态统计 scope 的真实 completion owner。 */
    struct TaskTrafficOwner final
    {
        /** @brief 任务所属工作线程标识。 */
        Prism::WorkerId Worker{};
        /** @brief 待退休的任务标识。 */
        Prism::TaskId Task{};
    };

    /** @brief 唯一允许退休的动态流量 scope；Process/Worker/Account 为累积事实。 */
    using TrafficRetirement = std::variant<SessionTrafficOwner, StreamTrafficOwner, TaskTrafficOwner>;

    /**
     * @struct FlowSink
     * @brief 流量统计回调接口。
     * @details 实现不得拥有调用方数据面。
     */
    struct FlowSink
    {
        /** @brief 销毁流量统计回调接口。 */
        virtual ~FlowSink() = default;

        /**
         * @brief 上报数值流量事件；观察失败或丢弃不得改变业务结果。
         * @param Event 按值提交的流量统计事件。
         */
        virtual auto Report(TrafficEvent Event) noexcept
            -> void = 0;

        /**
         * @brief 尝试提交一次合并的双向字节进度。
         * @param Event 仅包含增量的 Bytes 事件，接收者不借用调用方状态。
         * @return 队列暂满且未计入丢弃时返回 false，调用方保留增量。其余情况返回 true。
         */
        [[nodiscard]] virtual auto TryProgress(TrafficEvent Event) noexcept
            -> bool
        {
            Report(Event);
            return true;
        }

        /**
         * @brief 在应用控制 executor 刷新此前接收的报告并退休精确动态 scope。
         * @param Owner 按值移交的数值身份；调用者须先完成业务关闭和 producer drain。
         * @return 成功表示控制执行器已刷新并退休该 scope；开始前取消、执行器不可运行、
         *         scope 无效或聚合失败时返回 Failure，不声称已退休。
         * @details 受理后屏蔽取消；本方法不关闭网络。
         */
        virtual auto Retire(TrafficRetirement Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };

    /**
     * @brief 持有统计 sink 至退休回执，并将异步异常转成显式失败。
     * @param Sink 要调用的 sink；空指针返回 Blocked。
     * @param Owner 按值移交的退休身份；调用者仍负责相关业务资源的关闭。
     * @return 等待 sink 的退休结果；异常映射为 Failure。
     */
    [[nodiscard]] auto RetireTraffic(std::shared_ptr<FlowSink> Sink, TrafficRetirement Owner)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    /**
     * @brief 单个数据面的 owning 观察快照；只持 L1 sink 和数值身份，不保活业务 session。
     * @details 不负责取消或半关闭。
     */
    struct TrafficObservation final
    {
        /** @brief 可空的统计观察接口。 */
        std::shared_ptr<FlowSink> Sink;
        /** @brief 报告事件时复制的数值身份和归属。 */
        TrafficEvent Owner{};

        /** @brief 成功传输字节的方向。 */
        enum class Direction : std::uint8_t
        {
            /** @brief 上行字节。 */
            Upload,
            /** @brief 下行字节。 */
            Download
        };

        /**
         * @brief 在实际 I/O 执行器上报告成功写入的字节，不等待。
         * @param Count 成功写入的字节数；为零或 Sink 为空时不报告。
         * @param Way 流量方向。
         */
        auto Transfer(std::size_t Count, Direction Way) const noexcept
            -> void;

        /**
         * @brief 在中继执行域批量提交两方向尚未报告的字节数。
         * @param[in,out] Pending 顺序为上行和下行，仅在观察端接手后清零。
         */
        auto PublishProgress(std::array<std::size_t, 2>& Pending) const noexcept
            -> void;

        /**
         * @brief 最终业务 owner 排空后调用一次，报告业务终态。
         * @param Failure 业务结果，不受观察失败影响；Sink 为空时不报告。
         */
        auto Complete(Prism::Fault::Failure Failure = {}) const noexcept
            -> void;
    };

} // namespace Prism::Foundation
