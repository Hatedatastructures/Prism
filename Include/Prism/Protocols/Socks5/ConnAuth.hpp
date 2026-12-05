/**
 * @file ConnAuth.hpp
 * @brief SOCKS5 RFC 1929 用户名和密码认证状态。
 * @details 认证后的账户租约可转移给调用方。
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

#include <Prism/Account/Credential.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Account/AuthRetry.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Socks5/ConnIo.hpp>

namespace Prism::Socks5
{

    /**
     * @class ConnAuth
     * @brief 保存 SOCKS5 用户名和密码认证结果。
     * @tparam Memory 会话使用的内存策略。
     */
    template <Prism::Memory::Restrict Memory>
    class ConnAuth final
    {
    public:
        /**
         * @brief 读取 RFC 1929 凭据并执行认证。
         * @param Transport 借用的传输对象，保持有效至协程完成。
         * @param Auth 借用的认证器共享句柄，保持有效至协程完成；为空时认证失败。
         * @return 等待操作结束；成功表示认证通过且应答已写入，失败返回认证或传输错误。
         * @note 读取失败或版本无效时可能在发送应答前返回。
         */
        [[nodiscard]] auto UserpassAuth(ConnIo& Transport, const Prism::SharedAuthenticator& Auth)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            std::array<std::uint8_t, 2> Head{};
            const auto HeadRead = co_await Transport.ReadExact(std::span<std::uint8_t>(Head));
            if (HeadRead.Failure.Failed())
            {
                co_return std::unexpected(HeadRead.Failure);
            }
            if (Head[0] != 0x01)
            {
                co_return std::unexpected(Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth));
            }

            std::vector<std::uint8_t> UserBytes(Head[1]);
            const auto UserRead = co_await Transport.ReadExact(UserBytes);
            if (UserRead.Failure.Failed())
            {
                co_return std::unexpected(UserRead.Failure);
            }
            std::array<std::uint8_t, 1> PasswordLength{};
            const auto PasswordLengthRead =
                co_await Transport.ReadExact(std::span<std::uint8_t>(PasswordLength));
            if (PasswordLengthRead.Failure.Failed())
            {
                co_return std::unexpected(PasswordLengthRead.Failure);
            }
            std::vector<std::uint8_t> PasswordBytes(PasswordLength[0]);
            const auto PasswordRead = co_await Transport.ReadExact(PasswordBytes);
            if (PasswordRead.Failure.Failed())
            {
                co_return std::unexpected(PasswordRead.Failure);
            }

            const std::string UserValue(UserBytes.begin(), UserBytes.end());
            const std::string PasswordValue(PasswordBytes.begin(), PasswordBytes.end());
            bool Authenticated = !UserValue.empty() && !PasswordValue.empty();
            Prism::Fault::Failure AuthenticationFailure;
            if (!Authenticated)
            {
                AuthenticationFailure = Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth);
            }
            if (Authenticated && Auth)
            {
                auto AuthenticationResult = Auth->Authenticate(Prism::AuthenticationRequest{
                    .AccountId = {},
                    .Identity = UserValue,
                    .Credential = Prism::Account::CredentialView::Password(PasswordValue),
                    .Rate = {}});
                if (!AuthenticationResult &&
                    Prism::Account::IsAuthenticationBusy(AuthenticationResult.error()))
                {
                    auto Retry = [Owner = Auth, User = UserValue,
                                  Password = PasswordValue]() -> Prism::AuthenticationResult
                    {
                        return Owner->Authenticate(Prism::AuthenticationRequest{
                            .AccountId = {},
                            .Identity = User,
                            .Credential = Prism::Account::CredentialView::Password(Password),
                            .Rate = {}});
                    };
                    AuthenticationResult = co_await Prism::Account::RetryAuthentication(
                        std::move(Retry), AuthenticationResult.error());
                }
                Authenticated = static_cast<bool>(AuthenticationResult);
                if (Authenticated)
                {
                    AuthLease_ = std::move(*AuthenticationResult);
                    AccountId_ = AuthLease_.AccountId();
                    Identity_ = std::string(AuthLease_.Identity());
                    DisplayIdentity_ = std::string(AuthLease_.DisplayIdentity());
                }
                else
                {
                    AuthenticationFailure = AuthenticationResult.error();
                    if (AuthenticationFailure.Code != Prism::Fault::Code::AuthFailed &&
                        !AuthenticationFailure.Native)
                    {
                        AuthenticationFailure =
                            Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth);
                    }
                }
            }
            else
            {
                Authenticated = false;
                AuthenticationFailure = Prism::Protocol::Common::FailureFromProtocolError(Error::BadAuth);
            }

            std::uint8_t Status{0x01};
            if (Authenticated)
            {
                Status = 0x00;
            }
            const std::array<std::uint8_t, 2> Response{0x01, Status};
            const auto ResponseWrite = co_await Transport.SendBytes(Response);
            if (ResponseWrite.Failure.Failed())
            {
                if (AuthenticationFailure.Failed())
                    co_return std::unexpected(AuthenticationFailure);
                co_return std::unexpected(ResponseWrite.Failure);
            }
            if (!Authenticated)
            {
                co_return std::unexpected(AuthenticationFailure);
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 移交认证取得的账户租约。
         * @return 已保存的租约；没有租约时返回空租约。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return std::move(AuthLease_);
        }

        /**
         * @brief 获取已保存的账户标识。
         * @return 账户标识；尚未成功认证时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return AccountId_;
        }

        /**
         * @brief 获取已保存的身份文本。
         * @return 借用视图；更新身份或销毁对象时失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Identity_;
        }

        /**
         * @brief 获取已保存的展示身份文本。
         * @return 借用视图；更新身份或销毁对象时失效。
         */
        [[nodiscard]] auto DisplayIdentity() const noexcept
            -> std::string_view
        {
            return DisplayIdentity_;
        }

    private:
        /** @brief 尚未移交的账户租约。 */
        Prism::Account::AccountLease AuthLease_{};
        /** @brief 已认证账户的标识。 */
        Prism::AccountId AccountId_{};
        /** @brief 已认证账户的身份文本。 */
        std::string Identity_{};
        /** @brief 已认证账户的展示身份文本。 */
        std::string DisplayIdentity_{};
    };

} // namespace Prism::Socks5
