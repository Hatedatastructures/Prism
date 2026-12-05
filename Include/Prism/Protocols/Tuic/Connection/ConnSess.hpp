/**
 * @file ConnSess.hpp
 * @brief TUIC 连接级资源与状态 owner。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include <Prism/Account/Lease.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Tuic/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Tuic::detail
{

    namespace Net = boost::asio;

    /**
     * @class ConnSess
     * @brief TUIC 连接级共享状态和资源 owner。
     * @tparam Memory 会话内存策略
     * @note 实例非线程安全；所有状态转换由上层连接 executor 串行执行。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnSess final
    {
    public:
        /**
         * @brief 持有底层载体和认证材料。
         * @param Upstream 共享持有的底层载体。
         * @param Uuid 会话 UUID。
         * @param AuthenticatorOwner 可选的共享认证器。
         */
        explicit ConnSess(
            SharedIoCarrier Upstream,
            std::array<std::uint8_t, UuidLen> Uuid,
            Prism::SharedAuthenticator AuthenticatorOwner = {})
            : NextLayer_(std::move(Upstream)),
              Uuid_(Uuid),
              AuthOwner_(std::move(AuthenticatorOwner))
        {
        }

        /**
         * @brief 禁止复制该会话组件。
         * @param 1 被禁止复制的组件。
         */
        ConnSess(const ConnSess &) = delete;

        /**
         * @brief 禁止复制赋值该会话组件。
         * @param 1 被禁止复制的组件。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const ConnSess &)
            -> ConnSess & = delete;

        /**
         * @brief 获取底层载体执行器。
         * @return 底层执行器；没有载体时返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            if (NextLayer_)
            {
                return NextLayer_->Executor();
            }
            return Net::any_io_executor{};
        }

        /**
         * @brief 获取底层载体的共享句柄。
         * @return 载体句柄；没有载体时为空。
         */
        [[nodiscard]] auto Underlying() const noexcept
            -> SharedIoCarrier
        {
            return NextLayer_;
        }

        /**
         * @brief 借用底层载体。
         * @return 载体指针；释放载体或销毁会话后不得继续使用。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier *
        {
            return NextLayer_.get();
        }

        /**
         * @brief 借用只读底层载体。
         * @return 载体指针；释放载体或销毁会话后不得继续使用。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier *
        {
            return NextLayer_.get();
        }

        /**
         * @brief 清除认证状态并请求底层载体关闭。
         * @return 返回底层关闭结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoCarrier::ControlResult
        {
            ResetConnectionState();
            if (NextLayer_)
            {
                return NextLayer_->Close();
            }
            return {};
        }

        /**
         * @brief 请求取消底层挂起操作，保留认证状态。
         * @return 返回底层取消结果；没有载体时返回成功。
         */
        [[nodiscard]] auto Cancel()
            -> Prism::IoCarrier::ControlResult
        {
            if (NextLayer_)
            {
                return NextLayer_->Cancel();
            }
            return {};
        }

        /**
         * @brief 清除连接状态并移出底层载体句柄。
         * @return 原共享载体句柄；没有载体时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier
        {
            ResetConnectionState();
            return std::move(NextLayer_);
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

        /**
         * @brief 借用会话 UUID。
         * @return 指向会话内 UUID 的引用，有效期不超过会话。
         */
        [[nodiscard]] auto Uuid() const noexcept
            -> const std::array<std::uint8_t, UuidLen> &
        {
            return Uuid_;
        }

        /**
         * @brief 借用会话认证器。
         * @return 认证器指针；没有认证器时为空，有效期不超过会话。
         */
        [[nodiscard]] auto Authenticator() const noexcept
            -> const Prism::AuthPort *
        {
            return AuthOwner_.get();
        }

        /**
         * @brief 查询会话保存的认证标志。
         * @return 已标记认证时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsAuthenticated() const noexcept
            -> bool
        {
            return Authenticated_;
        }

        /**
         * @brief 设置会话认证标志。
         * @param Value 新的标志值。
         */
        auto SetAuthenticated(const bool Value) noexcept
            -> void
        {
            Authenticated_ = Value;
        }

        /**
         * @brief 查询会话保存的握手标志。
         * @return 已标记握手完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsHandshaken() const noexcept
            -> bool
        {
            return Handshaken_;
        }

        /**
         * @brief 设置会话握手标志。
         * @param Value 新的标志值。
         */
        auto SetHandshaken(const bool Value) noexcept
            -> void
        {
            Handshaken_ = Value;
        }

        /** @brief 开始服务端认证，清除上一次认证产生的连接租约和身份。 */
        auto BeginAuthentication() noexcept
            -> void
        {
            Authenticated_ = false;
            Handshaken_ = false;
            AuthLease_.Release();
            AccountId_ = {};
            Identity_.clear();
        }

        /** @brief 客户端重新发送认证帧时只重置阶段标志，保持原有租约语义。 */
        auto BeginClientAuthentication() noexcept
            -> void
        {
            Authenticated_ = false;
            Handshaken_ = false;
        }

        /**
         * @brief 移出当前账户租约。
         * @return 会话中保存的租约；没有租约时为空租约。
         * @note 移出后账户标识和身份文本仍保留在会话中。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return std::move(AuthLease_);
        }

        /**
         * @brief 获取会话保存的账户标识。
         * @return 已保存的标识；未保存时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return AccountId_;
        }

        /**
         * @brief 借用当前账户身份文本。
         * @return 指向会话内文本的视图；认证状态重置或身份改变后失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Identity_;
        }

        /**
         * @brief 保存账户身份和租约，并标记会话已认证。
         * @param AccountId 账户标识。
         * @param Lease 移交给会话的账户租约。
         * @param Identity 移交给会话的身份文本。
         */
        auto SetAuthenticationResult(
            Prism::AccountId AccountId,
            Prism::Account::AccountLease Lease,
            std::string Identity)
            -> void
        {
            Authenticated_ = true;
            AccountId_ = AccountId;
            AuthLease_ = std::move(Lease);
            Identity_ = std::move(Identity);
        }

        /**
         * @brief 借用最近一次解析的消息。
         * @return 会话内消息引用；会话存活期间有效，后续解析可更新内容。
         */
        [[nodiscard]] auto Parsed() const noexcept
            -> const Message &
        {
            return Parsed_;
        }

        /**
         * @brief 替换会话保存的已解析消息。
         * @param Value 移交的新消息。
         */
        auto SetParsed(Message Value)
            -> void
        {
            Parsed_ = std::move(Value);
        }

        /**
         * @brief 保存目标地址副本。
         * @param Value 目标地址。
         */
        auto SetTarget(const Address &Value)
            -> void
        {
            Target_ = Value;
        }

        /**
         * @brief 查询当前包标识。
         * @return 会话保存的 16 位包标识。
         */
        [[nodiscard]] auto PacketId() const noexcept
            -> std::uint16_t
        {
            return PacketId_;
        }

        /** @brief 推进会话保存的包标识。 */
        auto AdvancePacketId() noexcept
            -> void
        {
            ++PacketId_;
        }

    private:
        /** @brief 清除握手、认证、账户租约和身份状态。 */
        auto ResetConnectionState() noexcept
            -> void
        {
            Handshaken_ = false;
            Authenticated_ = false;
            AuthLease_.Release();
            AccountId_ = {};
            Identity_.clear();
        }

        /** @brief 共享持有的底层载体。 */
        SharedIoCarrier NextLayer_{};
        /** @brief 会话认证使用的 UUID。 */
        std::array<std::uint8_t, UuidLen> Uuid_{};
        /** @brief 可选的共享认证器。 */
        Prism::SharedAuthenticator AuthOwner_{};
        /** @brief 会话持有的账户租约。 */
        Prism::Account::AccountLease AuthLease_{};
        /** @brief 当前保存的账户标识。 */
        Prism::AccountId AccountId_{};
        /** @brief 当前保存的账户身份文本。 */
        std::string Identity_{};
        /** @brief 当前保存的目标地址。 */
        Address Target_{};
        /** @brief 最近保存的已解析消息。 */
        Message Parsed_{};
        /** @brief 当前包标识。 */
        std::uint16_t PacketId_{0};
        /** @brief 是否已标记握手完成。 */
        bool Handshaken_{false};
        /** @brief 是否已标记认证完成。 */
        bool Authenticated_{false};
        /** @brief 会话内存策略。 */
        Memory Mem_{};
    };

} // namespace Prism::Tuic::detail
