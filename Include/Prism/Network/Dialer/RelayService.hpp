/**
 * @file RelayService.hpp
 * @brief StreamRelay 端口的拥有型 Net 中继实现。
 */
#pragma once
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Relay.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Network
{
    /** @brief 流中继使用的资源和配置快照。 */
    struct StreamRelayOptions final
    {
        /** @brief 用于记录流量的共享观察对象。 */
        std::shared_ptr<Prism::Foundation::FlowSink> Traffic;
        /** @brief 中继方向的缓冲字节预算。 */
        std::size_t BufferSize{16 * 1024};
        /** @brief 中继的空闲超时。 */
        std::chrono::milliseconds IdleTimeout{0};
        /** @brief 中继使用的共享字节块池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
    };

    /**
     * @class RelayService
     * @brief 使用网络中继实现 StreamRelay 服务。
     * @details 每次调用独立持有资源和配置快照。
     */
    class RelayService final : public Prism::Contract::StreamRelay
    {
    public:
        /**
         * @brief 保存中继资源和配置。
         * @param Options 按值接管的中继配置。
         */
        explicit RelayService(StreamRelayOptions Options);

        /**
         * @brief 接管两端载体及流租约并执行双向中继。
         * @param Request 按值接管的 IoTransport、租约及流量观察信息；中继负责半关闭和最终关闭。
         * @return 等待中继结束；成功时为空结果，失败时返回中继错误，租约随协程退栈释放。
         * @details 返回等待体后可以释放本服务对象。
         * @note 中继前尝试上报初始上传字节；中继返回后上报完成结果。
         */
        [[nodiscard]] auto Run(Prism::Contract::StreamRelayRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override;

    private:
        /**
         * @brief 持有配置和请求直至本次中继结束。
         * @param Options 本次中继使用的配置副本。
         * @param Request 按值接管的中继请求。
         * @return 等待中继结束；成功时为空结果，失败时返回中继错误。
         */
        [[nodiscard]] static auto RunOwned(StreamRelayOptions Options,
            Prism::Contract::StreamRelayRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;
        /** @brief 创建服务时保存的配置。 */
        StreamRelayOptions Options_;
    };
} // namespace Prism::Network
