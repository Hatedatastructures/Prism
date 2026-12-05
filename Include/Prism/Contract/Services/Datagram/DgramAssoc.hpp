/** @file DgramAssoc.hpp @brief 可复用 UDP 出站 association 的类型化契约。 */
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
        /** @brief IPv4 数据报。 */
        Ipv4,
        /** @brief IPv6 数据报。 */
        Ipv6
    };

    /** @brief Contacted 按已提交的目标 IP 和端口过滤；Any 接受任意源；两者均不认证来源。 */
    enum class DatagramSourcePolicy
    {
        /** @brief 仅接受已登记目标的回复。 */
        Contacted,
        /** @brief 接受任意来源。 */
        Any
    };

    /** @brief 单个 association 的硬限额；不拥有配置、executor 或 I/O。 */
    struct DatagramAssociationLimits final
    {
        /** @brief 支持配置的数据报载荷上限，单位为字节。 */
        static constexpr std::size_t MaximumPayloadBytes = 65527;
        /** @brief 允许的载荷上限，范围为 1..65527 字节。 */
        std::size_t MaxPayloadBytes{MaximumPayloadBytes};
        /** @brief Contacted 目标表上限，范围为 1..4096。 */
        std::size_t MaxPeers{256};
        /** @brief 来源过滤策略；Contacted 的目标表在关闭时释放，Any 不建表。 */
        DatagramSourcePolicy Sources{DatagramSourcePolicy::Contacted};
    };

    /** @brief 一次实际 UDP 发送的字节数和独立失败。 */
    struct DatagramSendResult final
    {
        /** @brief 已发送的字节数。 */
        std::size_t Bytes{0};
        /** @brief 发送失败原因；未失败时为成功值。 */
        Prism::Fault::Failure Failure{};
    };

    /** @brief 一次通过来源过滤的 UDP 接收字节数、源 endpoint 和独立失败。 */
    struct DatagramReceiveResult final
    {
        /** @brief 接收的字节数；截断时可能不是原包长度。 */
        std::size_t Bytes{0};
        /** @brief 接收数据报的来源。 */
        boost::asio::ip::udp::endpoint Source;
        /** @brief 接收失败原因；未失败时为成功值。 */
        Prism::Fault::Failure Failure{};
    };

    /** @brief 一次通过来源过滤且拥有载荷副本的 UDP 接收结果。 */
    struct DatagramPacketResult final
    {
        /** @brief 独立拥有的接收载荷。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 接收数据报的来源。 */
        boost::asio::ip::udp::endpoint Source;
        /** @brief 接收失败原因；未失败时为成功值。 */
        Prism::Fault::Failure Failure{};
    };

    /**
     * @brief 会话独占的持久 UDP 出站 owner。
     * @details 每个地址族各有一个收、发预约槽。
     * @note 创建、调用、取消和销毁须在固定串行 executor 上进行，不能跨线程并发调用；
     *       context 须运行至 Close、Drain 和外层任务 join 完成。未启动的 awaitable 也须在此域销毁。
     *       槽已占用时额外操作返回 WouldBlock，不排队。接口不设超时或内部载荷队列；
     *       会话负责超时、取消和 join，内核队列满时可能丢包。
     *       收发相互独立，可有多个回复；UDP 无半关闭。协程帧分配失败可抛出异常。
     */
    class DgramAssoc
    {
    public:
        /** @brief 接收缓冲所需的最小字节数。 */
        static constexpr std::size_t ReceiveBufferBytes = 65535;
        /** @brief 销毁出站 association。 */
        virtual ~DgramAssoc() = default;

        /**
         * @brief 取得创建时指定的串行 executor。
         * @return executor 的副本；context 不由本对象保活。
         */
        [[nodiscard]] virtual auto Executor() const
            -> boost::asio::any_io_executor = 0;

        /**
         * @brief 在所属串行 executor 上尝试立即发送已解析的 UDP 包。
         * @param 1 已解析的目标 endpoint。
         * @param 2 借用至返回的载荷；本调用不保留 I/O 或缓冲。
         * @return 已发送字节数和失败值；WouldBlock 表示提交零字节，可用 Send 等待可写。
         * @note 其他结果沿用 Send 的限额、来源登记与失败语义；关闭后不接纳新发送。
         */
        [[nodiscard]] virtual auto TrySend(const boost::asio::ip::udp::endpoint&,
                                           std::span<const std::uint8_t>)
            -> DatagramSendResult
        {
            return {0, {Prism::Fault::Code::WouldBlock}};
        }

        /**
         * @brief 向已解析的数值 endpoint 发送一个数据报，不等待回复。
         * @param Target 按值接管的目标 endpoint。
         * @param Payload 借用至已启动操作真实完成的载荷；期间不得修改，空载荷有效。
         * @return 等待发送结束后返回实际字节数与失败值；新目标超过 MaxPeers 返回 ResourceUnavailable。
         * @note 调用时即预约对应地址族的槽；未启动的 awaitable 可销毁以归还预约。取消只影响本操作。
         *       Contacted 在提交 socket I/O 前登记目标，即使发送失败也保留至 association 关闭。
         */
        [[nodiscard]] virtual auto Send(boost::asio::ip::udp::endpoint Target,
                                        std::span<const std::uint8_t> Payload)
            -> boost::asio::awaitable<DatagramSendResult> = 0;

        /**
         * @brief 接收一个指定地址族的数据报并返回实际源地址。
         * @param Family 待接收的地址族。
         * @param Buffer 独占借用至已启动操作完成的缓冲，容量至少为 ReceiveBufferBytes。
         * @return 等待接收结束后返回字节数、来源和失败值；零长度可成功，超限返回 OversizedMsg，
         *         调用方不得转发超限包。截断时 Bytes 可能不是原包长度。
         * @note 调用时预约接收槽；未启动的 awaitable 可销毁。未授权源被丢弃并继续等待，取消只影响本次接收。
         *       每个地址族可各用一个复用缓冲；不支持 IPv6 jumbogram。
         */
        [[nodiscard]] virtual auto Receive(DatagramAddressFamily Family, std::span<std::uint8_t> Buffer)
            -> boost::asio::awaitable<DatagramReceiveResult> = 0;

        /**
         * @brief 接收一个数据报并返回独立拥有载荷的复制结果。
         * @param Family 待接收的地址族。
         * @param Scratch 保持有效至操作完成的暂存区，容量至少为 ReceiveBufferBytes；同一 strand 可共享。
         * @return 等待接收结束后返回拥有的载荷、来源和失败值；零长度可成功，超限返回 OversizedMsg，
         *         调用方不得转发超限载荷。
         * @note 与 Receive 共用预约、来源过滤、取消和关闭语义。实现只在串行 executor 的同步接收和复制区间
         *       访问 Scratch，不跨 co_await；未就绪时异步等待，并限制连续直读以保证公平。
         */
        [[nodiscard]] virtual auto ReceivePacket(DatagramAddressFamily Family,
                                                 std::span<std::uint8_t> Scratch)
            -> boost::asio::awaitable<DatagramPacketResult> = 0;

        /**
         * @brief 封止新预约并取消两个 socket 的在途 I/O；可重复调用以重试取消失败。
         * @return 取消提交的结果；失败时不能视为已关闭或已 drain。
         */
        [[nodiscard]] virtual auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> = 0;

        /**
         * @brief 等待全部已预约操作真实退出，再由本 owner 最终关闭 socket。
         * @return 未调用 Close 返回 Blocked；并发 Drain 返回 WouldBlock；取消或关闭失败原样返回，
         *         只有成功才表示 socket 已确认关闭且本对象的收发预约均已释放。
         * @note 只等待本对象的收发预约，不涵盖解析或协议任务。未启动的 awaitable 必须启动或销毁；
         *       失败后须保留 owner 并重试可重试的失败，确认关闭后再 join 外层任务并释放 owner。
         */
        [[nodiscard]] virtual auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };

    /** @brief 创建 association 和解析目标的独立类型化服务。 */
    class DatagramAssociationFactory
    {
    public:
        /** @brief 销毁 association 工厂。 */
        virtual ~DatagramAssociationFactory() = default;

        /**
         * @brief 创建 association，不进行网络 I/O。
         * @param Executor 调用者确保串行的执行域。
         * @param Limits 按值接收的载荷、目标数和来源限额。
         * @return 成功返回独占的 association；参数无效或资源分配失败时返回错误。
         */
        [[nodiscard]] virtual auto Open(boost::asio::any_io_executor Executor,
                                        DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<DgramAssoc>, Prism::Fault::Failure> = 0;

        /**
         * @brief 解析数据报目标，可将结果用于多次发送。
         * @param Target 按值接管的目标。
         * @return 等待解析结束后返回 endpoint；解析失败或取消时返回错误。DNS 只取首个地址。
         * @note 使用调用者的取消状态；会话负责超时、取消和 join，解析不属于 association 的 Drain。
         */
        [[nodiscard]] virtual auto Resolve(Prism::Network::Target Target)
            -> boost::asio::awaitable<
            std::expected<boost::asio::ip::udp::endpoint, Prism::Fault::Failure>> = 0;
    };
} // namespace Prism::Contract
