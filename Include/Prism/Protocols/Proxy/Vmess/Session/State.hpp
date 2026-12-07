/**
 * @file State.hpp
 * @brief VMess 连接会话状态与资源 owner。
 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Types.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Request.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Vmess::detail
{

    namespace Net = boost::asio;

    /**
     * @brief VMess Conn 的会话级所有权和状态。
     * @tparam Memory 会话内存策略
     * @details 协议操作通过 Conn 借用会话资源。
     */
    template <Prism::Memory::Restrict Memory>
    struct ConnSess final
    {
        /**
         * @brief 保存会话凭据、随机源和认证器。
         * @param Uuid 会话 UUID。
         * @param Source 可选随机源。
         * @param AuthOwner 可选的共享认证器。
         */
        explicit ConnSess(std::array<std::uint8_t, 16> Uuid, RandomSource Source,
            Prism::SharedAuthenticator AuthOwner)
            : Uuid_(Uuid), Random_(std::move(Source)), AuthOwner_(std::move(AuthOwner))
        {
        }

        /**
         * @brief 借用会话认证器。
         * @return 认证器指针；未设置时为空，有效期不超过会话。
         */
        [[nodiscard]] auto Authenticator() const noexcept
            -> const Prism::AuthPort*
        {
            return AuthOwner_.get();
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
         * @brief 绑定底层载体并清除上一轮握手和认证状态。
         * @param Upstream 共享持有的新载体。
         * @param ServerSide 是否按服务端处理会话。
         */
        auto Reset(Prism::SharedIoTransport Upstream, bool ServerSide)
            -> void
        {
            NextLayer_ = std::move(Upstream);
            Handshaken_ = false;
            ServerSide_ = ServerSide;
            AuthId_.fill(0);
            AuthLease_.Release();
            AccountId_ = {};
            Identity_.clear();
            Parsed_ = Message{};
        }

        /**
         * @brief 请求关闭底层载体。
         * @return 底层关闭结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Close() noexcept
            -> Prism::IoTransport::ControlResult
        {
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 请求取消底层 I/O。
         * @return 底层取消结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Cancel() noexcept
            -> Prism::IoTransport::ControlResult
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /**
         * @brief 移出底层载体句柄。
         * @return 原共享载体句柄；没有载体时为空。
         */
        [[nodiscard]] auto Release() noexcept
            -> Prism::SharedIoTransport
        {
            return std::move(NextLayer_);
        }

        /**
         * @brief 查询握手状态。
         * @return 已握手时为 true，否则为 false。
         */
        [[nodiscard]] auto IsHandshaken() const noexcept
            -> bool
        {
            return Handshaken_;
        }

        /**
         * @brief 获取会话内存策略的资源指针。
         * @return 内存策略提供的资源指针。
         */
        [[nodiscard]] auto Arena() noexcept
            -> Prism::Memory::ResourcePointer
        {
            return Mem_.Arena();
        }

        /** @brief 共享持有的底层载体。 */
        Prism::SharedIoTransport NextLayer_{};
        /** @brief 已识别的 AuthID。 */
        std::array<std::uint8_t, 16> AuthId_{};
        /** @brief 已解析的请求。 */
        Message Parsed_{};
        /** @brief 会话 UUID。 */
        std::array<std::uint8_t, 16> Uuid_{};
        /** @brief 握手使用的随机源。 */
        RandomSource Random_{};
        /** @brief 共享持有的认证器。 */
        Prism::SharedAuthenticator AuthOwner_{};
        /** @brief 已取得的账户租约。 */
        Prism::Account::AccountLease AuthLease_{};
        /** @brief 已认证账户标识。 */
        Prism::AccountId AccountId_{};
        /** @brief 已认证账户身份文本。 */
        std::string Identity_{};
        /** @brief 会话内存策略。 */
        Memory Mem_{};
        /** @brief 握手是否完成。 */
        bool Handshaken_{false};
        /** @brief 是否按服务端处理。 */
        bool ServerSide_{false};
    };

} // namespace Prism::Vmess::detail
