/** @file Association.hpp @brief 可复用 UDP 出站 association 的类型化契约。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Net/Target.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Contract
{
    /** @brief 每个地址族有独立 socket 和独立的收发预约。 */
    enum class DatagramAddressFamily
    {
        Ipv4,
        Ipv6
    };

    /** @brief Contacted 按已提交的目标 IP 和端口过滤；Any 接受任意源；两者均不认证来源。 */
    enum class DatagramSourcePolicy
    {
        Contacted,
        Any
    };

    /**
     * @brief 单个 association 的硬限额；不拥有配置、executor 或 I/O。
     * @details MaxPayloadBytes 的范围为 1..65527；MaxPeers 的范围为 1..4096。
     *          Contacted 目标表只在 association 关闭时释放；Any 不建立目标表。
     */
    struct DatagramAssociationLimits final
    {
        static constexpr std::size_t MaximumPayloadBytes = 65527;
        std::size_t MaxPayloadBytes{MaximumPayloadBytes};
        std::size_t MaxPeers{256};
        DatagramSourcePolicy Sources{DatagramSourcePolicy::Contacted};
    };

    /** @brief 一次实际 UDP 发送的字节数和独立失败。 */
    struct DatagramSendResult final
    {
        std::size_t Bytes{0};
        Prism::Fault::Failure Failure{};
    };

    /** @brief 一次通过来源过滤的 UDP 接收字节数、源 endpoint 和独立失败。 */
    struct DatagramReceiveResult final
    {
        std::size_t Bytes{0};
        boost::asio::ip::udp::endpoint Source;
        Prism::Fault::Failure Failure{};
    };

    /** @brief 一次通过来源过滤且拥有载荷副本的 UDP 接收结果。 */
    struct DatagramPacketResult final
    {
        std::vector<std::uint8_t> Payload;
        boost::asio::ip::udp::endpoint Source;
        Prism::Fault::Failure Failure{};
    };

    /**
     * @brief 会话独占的持久 UDP 出站 owner。
     * @details 会话在固定的串行 executor 上创建、调用和销毁本对象，executor 的 context 必须保持运行直至
     *          Close、Drain 和会话自身的任务 join 完成。接口不自行切换 executor，不允许跨线程并发调用。
     *          操作取消信号也必须在该执行域发出；协程帧分配失败可抛出异常。
     *          每个地址族允许一个发送和一个接收同时在途；额外操作返回 WouldBlock，不在内部排队。
     *          接收与发送相互独立，支持任意顺序和多个回复；UDP 没有半关闭。调用者持有唯一 owner，
     *          停止产生新操作后调用 Close、等待 Drain，再 join 外层任务并释放 owner；未启动的操作
     *          awaitable 也必须在此执行域销毁。Drain 只覆盖本对象已预约的 Send/Receive，不覆盖解析
     *          或协议自身的任务。没有内部 payload 队列；内核接收队列满时 UDP 包可能丢失。
     *          操作没有内置超时，截止时间与超时后的取消、join 由会话负责。
     */
    class DatagramAssociation
    {
    public:
        static constexpr std::size_t ReceiveBufferBytes = 65535;
        virtual ~DatagramAssociation() = default;

        /** @brief 返回创建时指定的串行 executor；context 不由本对象保活。 */
        [[nodiscard]] virtual auto Executor() const -> boost::asio::any_io_executor = 0;

        /**
         * @brief 在所属串行 executor 上尝试立即发送已解析的 UDP 包。
         * @details Payload 仅借用到返回，不保留 I/O 或缓冲。WouldBlock 表示零字节提交，
         *          调用方可用 Send 等待可写。其他结果沿用 Send 的字节数、限额、来源登记与失败语义。
         *          没有半关闭。关闭封止新发送，最终关闭及 drain 仍由 association owner 执行。
         */
        [[nodiscard]] virtual auto TrySend(const boost::asio::ip::udp::endpoint&,
            std::span<const std::uint8_t>) -> DatagramSendResult
        {
            return {0, {Prism::Fault::Code::WouldBlock}};
        }

        /**
         * @brief 向已解析的数值 endpoint 发送一个数据报，不等待回复。
         * @details Target 按值接管；Payload 借用至已启动操作真实完成，期间调用者不得修改载荷。
         *          未启动 awaitable 可直接销毁。
         *          调用时立即预约对应地址族的发送槽，
         *          返回的 awaitable 即使尚未启动也占用该槽；调用者取消只取消本操作，结果保留实际字节和失败。
         *          Contacted 策略在提交 socket I/O 前登记目标，即使之后发送失败也保留至 association 关闭；
         *          新目标超过 MaxPeers 返回 ResourceUnavailable。空载荷是有效数据报。
         */
        [[nodiscard]] virtual auto Send(boost::asio::ip::udp::endpoint Target,
            std::span<const std::uint8_t> Payload) -> boost::asio::awaitable<DatagramSendResult> = 0;

        /**
         * @brief 接收一个指定地址族的数据报并返回实际源地址。
         * @details Buffer 独占借用至已启动操作真实完成，未启动 awaitable 可直接销毁；
         *          容量必须至少为 ReceiveBufferBytes；
         *          允许每个地址族各持有一个复用缓冲。调用时立即预约接收槽。未授权源被丢弃并继续等待；
         *          超过 MaxPayloadBytes 的包返回 OversizedMsg，调用方不得转发该包；超出接收缓冲的包
         *          返回的 Bytes 可能只是已截取长度，不是原始长度。接口不支持 IPv6 jumbogram。
         *          零长度成功是有效数据报。调用者取消只取消本次接收。
         */
        [[nodiscard]] virtual auto Receive(DatagramAddressFamily Family, std::span<std::uint8_t> Buffer)
            -> boost::asio::awaitable<DatagramReceiveResult> = 0;

        /**
         * @brief 接收一个数据报并返回独立拥有载荷的复制结果。
         * @details Scratch 容量必须至少为 ReceiveBufferBytes，同一 strand 上可被多个未完成接收共享。
         *          实现只能在所属串行 executor 上的非阻塞同步 receive/copy 区间访问 Scratch，
         *          不得让访问跨越任何 co_await；未就绪时异步等待，并限制连续直读以保证公平。
         *          本方法与 Receive 共用地址族接收预约、来源过滤、取消和关闭语义，未授权源被丢弃后继续等待。
         *          成功时 Payload 是完整拥有副本，零长度 UDP 仍是成功结果。超过 MaxPayloadBytes 返回
         *          OversizedMsg，调用方不得转发该载荷。
         */
        [[nodiscard]] virtual auto ReceivePacket(DatagramAddressFamily Family,
            std::span<std::uint8_t> Scratch) -> boost::asio::awaitable<DatagramPacketResult> = 0;

        /**
         * @brief 封止新预约并取消两个 socket 的在途 I/O；可重复调用以重试取消失败。
         * @return 取消提交的结果；失败时不能视为已关闭或已 drain。
         */
        [[nodiscard]] virtual auto Close() noexcept -> std::expected<void, Prism::Fault::Failure> = 0;

        /**
         * @brief 等待全部已预约操作真实退出，再由本 owner 最终关闭 socket。
         * @return 未调用 Close 返回 Blocked；并发 Drain 返回 WouldBlock；取消或关闭失败原样返回，
         *         只有成功才表示 socket 已确认关闭且本对象的收发预约均已释放。
         * @note 未启动的 awaitable 也占用预约；调用方必须启动或销毁它们。失败后须保留 owner；
         *       可重试的失败应重试，无法确认关闭时不得报告退休成功。
         */
        [[nodiscard]] virtual auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };

    /**
     * @brief 创建 association 和解析目标的独立类型化服务。
     * @details Resolve 拥有 Target，使用调用者的取消状态；会话负责其 timeout、取消与 join。
     *          解析不属于任何 association 的 Drain，结果 endpoint 可跨多次发送复用；DNS 只取首个地址。
     *          Open 不进行网络 I/O；executor 必须是调用者确保串行的执行域。
     */
    class DatagramAssociationFactory
    {
    public:
        virtual ~DatagramAssociationFactory() = default;

        [[nodiscard]] virtual auto Open(boost::asio::any_io_executor Executor,
            DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<DatagramAssociation>, Prism::Fault::Failure> = 0;

        [[nodiscard]] virtual auto Resolve(Prism::Network::Target Target) -> boost::asio::awaitable<
            std::expected<boost::asio::ip::udp::endpoint, Prism::Fault::Failure>> = 0;
    };
} // namespace Prism::Contract
