/**
 * @file StreamFactory.hpp
 * @brief 唯一协议接入工厂与请求元数据。
 */
#pragma once

#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Contracts/Plane/RequestMetadata.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>

#include <boost/asio/awaitable.hpp>

#include <memory>
#include <string_view>

namespace Prism::Contract
{
    /** @brief 候选交接的单连接只读状态，以动态类型限制协议消费。 */
    struct PreparedIngress
    {
        /** @brief 销毁候选交接状态。 */
        virtual ~PreparedIngress() = default;
    };

    /** @brief 按值交给协议工厂的单连接接入输入。 */
    struct StreamAcceptInput final
    {
        /** @brief 已接管的入站传输共享句柄。 */
        Prism::SharedIoTransport Inbound{};
        /** @brief 按值持有的身份、来源和诊断上下文快照。 */
        RequestMetadata Metadata{};
        /** @brief 接入处理使用的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes{};
        /** @brief 连接所属配置代际的使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> GenerationUseState;
        /** @brief 候选阶段准备的只读状态，可以为空。 */
        std::shared_ptr<const PreparedIngress> PreparedState{};
    };

    /** @brief 持有认证和协议服务，处理入站连接。 */
    class StreamFactory
    {
    public:
        /** @brief 销毁协议接入工厂。 */
        virtual ~StreamFactory() = default;

        /**
         * @brief 接收一条入站连接并创建协议数据面。
         * @param Input 按值移交的传输、元数据、字节池和代际状态；移交后不再使用原值。
         * @return 等待接入结束；成功交付数据面及其可能持有的租约，失败返回错误。
         * @note 接入在入站执行器运行，取消传播到握手 I/O。
         * @note 失败时协议负责关闭或保留待退休资源，并处理租约。
         * @note 流支持半关闭，最终关闭由数据面执行者负责。
         * @note 包最终关闭由协议会话负责。
         */
        [[nodiscard]] virtual auto Accept(StreamAcceptInput Input)
            -> boost::asio::awaitable<AcceptOutcome> = 0;

        /**
         * @brief 查询协议名称。
         * @return 协议名称视图，调用方应在工厂存活期间读取。
         */
        [[nodiscard]] virtual auto Name() const
            -> std::string_view = 0;
    };
} // namespace Prism::Contract
