/**
 * @file Stream.hpp
 * @brief 通用拨号和双向流中继的资源接口。
 */
#pragma once

#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Contracts/Ingress/Protocol.hpp>
#include <Prism/Contracts/Plane/RequestMetadata.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <string>

namespace Prism::Contract
{
    /** @brief 建立出站流载体的接口。 */
    class StreamEgress
    {
    public:
        /** @brief 释放出站接口。 */
        virtual ~StreamEgress() = default;

        /**
         * @brief 连接指定目标并交付出站载体。
         * @param Target 按值接管的目标地址。
         * @return 等待拨号结束；成功返回载体，失败返回错误且不交付载体。
         * @note 取消传递给拨号操作；成功后由调用方负责半关闭和最终关闭。
         * @note 拨号失败时由拨号所有者关闭失败侧 socket。
         */
        [[nodiscard]] virtual auto Connect(Prism::Network::Target Target)
            -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> = 0;
    };

    /**
     * @brief 保存子流拨号、中继配置和流量观察所需的资源。
     * @note 本结构不查找运行时或注册表。
     */
    struct StreamServices final
    {
        /** @brief 子流共享持有的出站拨号接口。 */
        std::shared_ptr<StreamEgress> Egress;
        /** @brief 子流共享持有的流量观察对象。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic;
        /** @brief 中继的空闲超时。 */
        std::chrono::milliseconds IdleTimeout{0};
        /** @brief 中继缓冲的字节预算。 */
        std::size_t BufferSize{16 * 1024};
        /** @brief 网络所有者提供的共享字节块池，供子流分段缓冲。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
    };

    /** @brief 按值移交给流中继的载体、租约和观察信息。 */
    struct StreamRelayRequest final
    {
        /** @brief 入站方向的共享载体。 */
        Prism::SharedIoTransport Inbound;
        /** @brief 出站方向的共享载体。 */
        Prism::SharedIoTransport Outbound;
        /** @brief 子流的目标地址。 */
        Prism::Network::Target Target;
        /** @brief 子流所属账户的标识。 */
        Prism::AccountId AccountId;
        /** @brief 子流关联的身份标识。 */
        std::string Identity;
        /** @brief 移交给中继持有的子流租约。 */
        Prism::Account::StreamLease Lease;
        /** @brief 准入时生成的请求观察信息。 */
        Prism::Contract::RequestMetadata Metadata{};
        /** @brief 协议准备期间已成功写入的上传字节数。 */
        std::size_t InitialUploadBytes{0};
        /** @brief QUIC 子流完成认证后的实际协议类型。 */
        ProtocolType Protocol{ProtocolType::Unknown};
    };

    /** @brief 接管两端流载体并执行双向中继的接口。 */
    class StreamRelay
    {
    public:
        /** @brief 释放中继接口。 */
        virtual ~StreamRelay() = default;

        /**
         * @brief 接管两端载体和子流租约并执行双向中继。
         * @param Request 按值移交的载体、租约和观察信息。
         * @return 等待中继结束；成功无值，失败时返回中继错误。
         * @note 中继负责半关闭和最终关闭，租约随协程退栈归还。
         */
        [[nodiscard]] virtual auto Run(StreamRelayRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> = 0;
    };
} // namespace Prism::Contract

namespace Prism::Contract::Services
{
    /** @brief 接收中继方向首次写出非零字节的通知。 */
    class FirstTransfer
    {
    public:
        /** @brief 销毁首次转发观察者。 */
        virtual ~FirstTransfer() = default;

        /**
         * @brief 通知一个方向首次写出字节。
         * @param Direction 0 表示入站到出站，1 表示出站到入站。
         * @details 每个方向最多通知一次。
         */
        virtual auto OnFirstTransfer(std::size_t Direction) noexcept
            -> void = 0;
    };
} // namespace Prism::Contract::Services
