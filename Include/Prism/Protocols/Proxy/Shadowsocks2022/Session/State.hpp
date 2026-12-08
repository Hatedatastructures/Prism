/**
 * @file State.hpp
 * @brief Shadowsocks 2022 连接会话状态与资源所有者。
 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Parser.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Shadowsocks2022
{

    /** @brief Shadowsocks 2022 连接所需的认证和执行配置。 */
    struct ConnOpts final
    {
        /** @brief 未绑定上游时使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 连接使用的 16 字节预共享密钥。 */
        std::array<std::uint8_t, 16> Psk{};
        /** @brief 握手时间戳允许的误差（秒），超过 30 秒时按 30 秒核验。 */
        std::uint64_t TimeWindow{MaxTimestampSkewSeconds};
        /** @brief 连接持有的共享认证器句柄。 */
        Prism::SharedAuthenticator AuthenticatorOwner;
    };

} // namespace Prism::Shadowsocks2022

namespace Prism::Shadowsocks2022::detail
{

    namespace Net = boost::asio;

    /**
     * @brief SS2022 Conn 的会话级资源和协议状态。
     * @tparam Memory 会话内存策略
     * @details 协议操作借用本对象的会话资源。
     */
    template <Prism::Memory::Restrict Memory>
    struct ConnSess final
    {
        using Buffer = typename Memory::template Buffer<std::uint8_t>;

        /**
         * @brief 保存执行器和认证配置。
         * @param Options 会话执行器、PSK 和认证配置。
         */
        explicit ConnSess(ConnOpts Options)
            : Executor_(std::move(Options.Executor)), Psk_(Options.Psk), TimeWindow_(Options.TimeWindow),
              AuthOwner_(std::move(Options.AuthenticatorOwner)), PlainRx_(std::pmr::new_delete_resource()),
              UdpRx_(std::pmr::new_delete_resource()), UdpBuf_(std::pmr::new_delete_resource())
        {
            // 可增长缓冲逐块归还；不能把扩容后的旧块留在单调会话竞技场。
        }

        /**
         * @brief 禁止复制会话资源。
         * @param 1 不可复制的会话。
         */
        ConnSess(const ConnSess&) = delete;

        /**
         * @brief 禁止复制赋值会话资源。
         * @param 1 不可复制的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const ConnSess&) -> ConnSess& = delete;

        /**
         * @brief 获取底层执行器。
         * @return 底层载体执行器；没有载体时返回会话配置的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            if (NextLayer_)
            {
                return NextLayer_->Executor();
            }
            return Executor_;
        }

        /**
         * @brief 设置底层载体。
         * @param Upstream 共享持有的载体。
         */
        auto SetUpstream(Prism::SharedIoTransport Upstream)
            -> void
        {
            NextLayer_ = std::move(Upstream);
        }

        /**
         * @brief 请求关闭底层载体。
         * @return 底层关闭结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoTransport::ControlResult
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 请求取消底层挂起操作。
         * @return 底层取消结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoTransport::ControlResult
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /** @brief 未绑定载体时使用的会话执行器。 */
        const Net::any_io_executor Executor_;
        /** @brief 共享持有的底层载体。 */
        Prism::SharedIoTransport NextLayer_{};
        /** @brief 用于会话密钥派生和认证的预共享密钥。 */
        std::array<std::uint8_t, 16> Psk_{};
        /** @brief 请求时间戳允许的绝对误差，单位为秒。 */
        std::uint64_t TimeWindow_;
        /** @brief 共享持有的可选认证器。 */
        Prism::SharedAuthenticator AuthOwner_{};

        /** @brief 认证成功后持有的账户租约。 */
        Prism::Account::AccountLease AuthLease_{};
        /** @brief 认证成功后保存的账户标识。 */
        Prism::AccountId AccountId_{};
        /** @brief 认证成功后保存的身份文本。 */
        std::string Identity_{};
        /** @brief 当前会话派生出的密钥。 */
        std::array<std::uint8_t, 16> SessionKey_{};
        /** @brief 客户端请求使用的 salt。 */
        std::array<std::uint8_t, 16> ClientSalt_{};
        /** @brief 最近一次握手解析出的请求。 */
        Message Parsed_{};
        /** @brief 会话内存策略实例。 */
        Memory Mem_{};
        /** @brief 已解密、等待读取的明文缓冲。 */
        Buffer PlainRx_;
        /** @brief 明文缓冲已交付的字节数。 */
        std::size_t PlainOff_{0};
        /** @brief 接收中的 UDP 构建报文缓冲。 */
        Buffer UdpRx_;
        /** @brief 发送 UDP 报文时递增的包标识。 */
        std::uint64_t UdpPktId_{0};
        /** @brief 从底层流读取后尚待消费的 UDP 字节。 */
        Buffer UdpBuf_;
        /** @brief UDP 读缓存中尚待消费的字节数。 */
        std::size_t UdpUsed_{0};
        /** @brief 当前会话是否已完成握手。 */
        bool Handshaken_{false};
        /** @brief 读取记录时是否已观察到流结束。 */
        bool Eof_{false};
    };

} // namespace Prism::Shadowsocks2022::detail
