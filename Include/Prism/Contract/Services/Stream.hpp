/**
 * @file Stream.hpp
 * @brief 通用拨号和双向流中继的资源接口。
 */
#pragma once

#include <Prism/Account/Lease.hpp>
#include <Prism/Contract/Ingress/ReqMeta.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Transport/IoCarrier.hpp>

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
            -> boost::asio::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>> = 0;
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
        Prism::SharedIoCarrier Inbound;
        /** @brief 出站方向的共享载体。 */
        Prism::SharedIoCarrier Outbound;
        /** @brief 子流的目标地址。 */
        Prism::Network::Target Target;
        /** @brief 子流所属账户的标识。 */
        Prism::AccountId AccountId;
        /** @brief 子流关联的身份标识。 */
        std::string Identity;
        /** @brief 移交给中继持有的子流租约。 */
        Prism::Account::StreamLease Lease;
        /** @brief 准入时生成的请求观察信息。 */
        Prism::Contract::ReqMeta Metadata{};
        /** @brief 协议准备期间已成功写入的上传字节数。 */
        std::size_t InitialUploadBytes{0};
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
}
