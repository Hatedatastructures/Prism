/**
 * @file Auth.hpp
 * @brief TUIC exporter、credential 和 authenticator 认证 owner。
 * @details 认证帧携带 UUID 和导出 token。
 * @note 静态凭据供认证器使用；认证租约由会话持有并可移交。
 */
#pragma once

#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Proxy/Tuic/Session/Io.hpp>
#include <Prism/Protocols/Proxy/Tuic/Wire.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Tuic::detail
{

    namespace Net = boost::asio;

    /** @brief Auth 帧校验状态与独立 uni stream terminal 的组合结果。 */
    struct AuthenticationReadResult final
    {
        /** @brief 认证帧的解析和验证结果。 */
        Error Status{Error::None};
        /** @brief 读取帧时同时观察到的传输终态。 */
        std::optional<Prism::Fault::Failure> Terminal{};
        /** @brief 完整合法帧中的凭据是否被明确拒绝。 */
        bool CredentialRejected{false};

        /**
         * @brief 将读取终态并入认证状态。
         * @return 非 EOF 终态映射为协议错误；否则返回帧认证状态。
         */
        [[nodiscard]] auto EffectiveStatus() const noexcept
            -> Error
        {
            if (Terminal && Terminal->Code != Prism::Fault::Code::Eof)
            {
                switch (Terminal->Code)
                {
                case Prism::Fault::Code::Canceled:
                    return Error::Canceled;
                case Prism::Fault::Code::Timeout:
                    return Error::Timeout;
                default:
                    return Error::IoError;
                }
            }
            return Status;
        }
    };

    /**
     * @struct ServerAuthenticationMaterial
     * @brief 服务端 TUIC uni stream 认证所需的会话材料。
     * @details 凭据跨认证挂起点共享持有。
     * @note wire token 只用于当前 TLS exporter 校验。
     */
    struct ServerAuthenticationMaterial final
    {
        /** @brief 为本连接导出认证 token 的函数。 */
        KeyingMaterialExporter Exporter{};
        /** @brief 导出 token 使用的上下文。 */
        std::string ExporterContext{};
        /** @brief 供账户认证器使用的共享凭据。 */
        std::shared_ptr<const Prism::Account::Credential> Credential{};
    };

    /**
     * @class ConnAuth
     * @brief TUIC 连接认证和 admission 身份 owner。
     * @tparam Memory 会话内存策略
     */
    template <Prism::Memory::Restrict Memory>
    class ConnAuth final
    {
    public:
        /**
         * @brief 借用连接会话。
         * @param Session 会话状态，须在本对象存活期间保持有效。
         */
        explicit ConnAuth(ConnSess<Memory>& Session) noexcept : Session_(Session)
        {
        }

        /**
         * @brief 禁止复制该会话组件。
         * @param 1 被禁止复制的组件。
         */
        ConnAuth(const ConnAuth&) = delete;

        /**
         * @brief 禁止复制赋值该会话组件。
         * @param 1 被禁止复制的组件。
         * @return 操作已删除，无法调用。
         */
        auto operator=(const ConnAuth&) -> ConnAuth& = delete;

        /**
         * @brief 在独立 uni stream 发送 TUIC v5 认证帧。
         * @param AuthStream 共享持有的已打开 uni stream。
         * @param Exporter 借用的 TLS 会话 exporter，须保持有效至协程结束。
         * @param Password 借用的 exporter 上下文，须保持有效至协程结束。
         * @return 等待认证帧写入和半关闭请求结束；成功返回 None，否则返回协议错误。
         * @note 半关闭结果被忽略，成功不表示对端已验证认证帧。
         */
        [[nodiscard]] auto WriteAuthentication(SharedIoTransport AuthStream,
            const KeyingMaterialExporter& Exporter, std::string_view Password)
            -> Net::awaitable<Error>
        {
            Session_.BeginClientAuthentication();
            if (!AuthStream || !Exporter)
            {
                co_return Error::Unsupported;
            }
            std::array<std::uint8_t, TokenLen> Token{};
            if (!Exporter(std::span<std::uint8_t>(Token), std::span<const std::uint8_t>(Session_.Uuid()),
                    Password))
            {
                co_return Error::KdfError;
            }
            const auto Wire = BuildAuthenticate(Session_.Uuid(), Token);
            if (co_await ConnIo<Memory>::SendBytes(AuthStream, std::span<const std::uint8_t>(Wire)))
            {
                co_return Error::IoError;
            }
            (void)co_await AuthStream->WriteShutdown();
            Session_.SetAuthenticated(true);
            co_return Error::None;
        }

        /**
         * @brief 从独立 uni stream 校验 TUIC v5 认证帧。
         * @param AuthStream 共享持有的认证 uni stream。
         * @param Material 按值持有的 TLS exporter 和账户凭据。
         * @return 等待认证结束后返回认证状态及读取时观察到的终态。
         * @note 用 EffectiveStatus 合并非 EOF 终态。
         */
        [[nodiscard]] auto ReadAuthentication(SharedIoTransport AuthStream,
            ServerAuthenticationMaterial Material)
            -> Net::awaitable<AuthenticationReadResult>
        {
            Session_.BeginAuthentication();
            if (!AuthStream || !Material.Exporter)
            {
                co_return AuthenticationReadResult{Error::Unsupported, {}};
            }
            std::array<std::uint8_t, AuthenticateFrameLen> Wire{};
            const auto ReadResult =
                co_await ConnIo<Memory>::ReadExactFrom(AuthStream, std::span<std::uint8_t>(Wire));
            std::optional<Prism::Fault::Failure> Terminal;
            if (ReadResult.Failure.Failed())
            {
                Terminal.emplace(ReadResult.Failure);
            }
            if (ReadResult.Bytes != Wire.size())
            {
                auto ReadError = Error::IoError;
                if (ReadResult.Failure.Code == Prism::Fault::Code::Eof)
                {
                    ReadError = Error::UnexpectedEof;
                }
                co_return AuthenticationReadResult{ReadError, std::move(Terminal)};
            }
            AuthenticateFrame Frame{};
            std::size_t Consumed = 0;
            const auto ParseErr = ParseAuthenticate(Wire, Frame, Consumed);
            const std::string_view GotUuid(reinterpret_cast<const char*>(Frame.Uuid.data()),
                Frame.Uuid.size());
            const std::string_view ExpectedUuid(reinterpret_cast<const char*>(Session_.Uuid().data()),
                Session_.Uuid().size());
            const auto UuidMatches = Prism::ConstantTimeEqual(GotUuid, ExpectedUuid);
            if (ParseErr != Error::None || Consumed != Wire.size())
            {
                co_return AuthenticationReadResult{Error::BadAuth, std::move(Terminal)};
            }
            if (!UuidMatches)
            {
                co_return AuthenticationReadResult{Error::BadAuth, std::move(Terminal), true};
            }

            const std::string_view GotToken(reinterpret_cast<const char*>(Frame.Token.data()),
                Frame.Token.size());
            std::array<std::uint8_t, TokenLen> Expected{};
            if (!Material.Exporter(std::span<std::uint8_t>(Expected),
                    std::span<const std::uint8_t>(Session_.Uuid()), Material.ExporterContext))
            {
                co_return AuthenticationReadResult{Error::KdfError, std::move(Terminal)};
            }
            const std::string_view ExpectedToken(reinterpret_cast<const char*>(Expected.data()),
                Expected.size());
            if (!Prism::ConstantTimeEqual(GotToken, ExpectedToken))
            {
                co_return AuthenticationReadResult{Error::BadAuth, std::move(Terminal), true};
            }

            if (const auto* Authenticator = Session_.Authenticator())
            {
                if (!Material.Credential || !Material.Credential->IsValid())
                {
                    co_return AuthenticationReadResult{Error::BadAuth, std::move(Terminal)};
                }
                auto AuthenticationResult =
                    Authenticator->Authenticate(Prism::AuthenticationRequest{.AccountId = {},
                        .Identity = {},
                        .Credential = Material.Credential->View(),
                        .Rate = {}});
                if (!AuthenticationResult || !AuthenticationResult->AccountId())
                {
                    co_return AuthenticationReadResult{Error::BadAuth, std::move(Terminal)};
                }
                auto Lease = std::move(*AuthenticationResult);
                const auto AccountId = Lease.AccountId();
                auto Identity = std::string(Lease.Identity());
                Session_.SetAuthenticationResult(AccountId, std::move(Lease), std::move(Identity));
            }
            else
            {
                Session_.SetAuthenticated(true);
            }
            co_return AuthenticationReadResult{Error::None, std::move(Terminal)};
        }

        /**
         * @brief 移出会话保存的账户租约。
         * @return 已保存的租约；没有租约时返回空租约。
         */
        [[nodiscard]] auto TakeAuthLease()
            -> Prism::Account::AccountLease
        {
            return Session_.TakeAuthLease();
        }

        /**
         * @brief 获取会话保存的账户标识。
         * @return 账户标识；没有账户时为默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return Session_.AccountId();
        }

        /**
         * @brief 获取会话保存的认证身份。
         * @return 借用视图；身份变更或会话销毁后失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            return Session_.Identity();
        }

        /**
         * @brief 将连接级认证结果写入流会话。
         * @param AccountId 已认证的账户标识。
         * @param Lease 移交给会话的账户租约。
         * @param Identity 移交给会话的身份文本。
         */
        auto MarkAuthenticated(Prism::AccountId AccountId = {}, Prism::Account::AccountLease Lease = {},
            std::string Identity = {})
            -> void
        {
            Session_.SetAuthenticationResult(AccountId, std::move(Lease), std::move(Identity));
        }

    private:
        /** @brief 借用的会话状态。 */
        ConnSess<Memory>& Session_;
    };

} // namespace Prism::Tuic::detail

namespace Prism::Tuic
{

    using AuthenticationReadResult = detail::AuthenticationReadResult;
    using ServerAuthenticationMaterial = detail::ServerAuthenticationMaterial;

} // namespace Prism::Tuic
