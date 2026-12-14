/**
 * @file Http3Auth.hpp
 * @brief Hysteria2 的 HTTP/3 认证报文与会话接口。
 */

#pragma once

#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Protocols/Http/V3/Auth.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <variant>

namespace Prism::Hysteria2
{

    /** @brief 认证使用的 HTTP/3 HEADERS 帧类型。 */
    inline constexpr std::uint64_t AuthFrameHeaders = 0x01;

    /** @brief 从认证头块复制出的请求字段。 */
    struct WireAuthRequest final
    {
        /** @brief 请求方法。 */
        std::string Method;
        /** @brief 请求 authority。 */
        std::string Authority;
        /** @brief 请求路径。 */
        std::string Path;
        /** @brief 认证凭据文本。 */
        std::string Credential;
        /** @brief 通告的接收速率数值；未提供时为零。 */
        std::uint64_t ReceiveRate{0};
    };

    /**
     * @brief 在指定偏移处写入认证帧的变长整数。
     * @param[in,out] Output 写入整数的缓冲。
     * @param[in,out] Offset 成功时前移写入的字节数。
     * @param Value 要构建的整数。
     * @return 写入成功返回 true；数值超限、偏移越界或容量不足时返回 false，且不写入。
     */
    [[nodiscard]] auto WriteAuthFrameVarint(std::span<std::byte> Output, std::size_t& Offset,
        std::uint64_t Value)
        -> bool;

    /**
     * @brief 解析并校验认证请求头块。
     * @param Data 调用期间借用的 QPACK 头块。
     * @param[out] Output 接收复制的字段；开始时清空，失败时可能部分更新。
     * @param Resource 解析期间借用的非空内存资源。
     * @return 必需字段和格式有效时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ParseAuthRequestWire(std::span<const std::uint8_t> Data, WireAuthRequest& Output,
        Prism::Memory::ResourcePointer Resource)
        -> bool;

    /** @brief HTTP/3 认证请求或响应的失败原因。 */
    enum class AuthError : std::uint8_t
    {
        /** @brief 请求字段或来源无效。 */
        InvalidRequest,
        /** @brief 未提供认证器。 */
        AuthenticatorUnavailable,
        /** @brief 认证失败或尚未认证。 */
        Unauthorized,
        /** @brief 连接已经认证。 */
        AlreadyAuthenticated,
        /** @brief 无法取得子流租约。 */
        StreamQuota,
        /** @brief 账户并发、速率或流量额度已达上限。 */
        AccountQuota,
        /** @brief 认证会话已经关闭。 */
        Closed,
        /** @brief 认证响应的状态或字段无效。 */
        InvalidResponse,
    };

    /** @brief 构造客户端认证请求所需的字段。 */
    struct ClientAuthOptions final
    {
        /** @brief 请求的 authority。 */
        std::string Authority{"hysteria"};
        /** @brief 认证凭据。 */
        std::string Password;
        /** @brief 通告的接收速率数值。 */
        std::uint64_t ReceiveRate{0};
        /** @brief 可选的填充字段。 */
        std::string Padding;
    };

    /** @brief 服务端要求客户端自行拥塞控制；不得折叠为数值接收速率。 */
    struct AutomaticReceiveRate final
    {
    };

    /** @brief 从认证响应提取的协商结果。 */
    struct AuthResponse final
    {
        /** @brief 服务端是否启用 UDP。 */
        bool UdpEnabled{false};
        /** @brief 数值速率或 typed auto 标记，响应 padding 不属于业务结果。 */
        std::variant<std::uint64_t, AutomaticReceiveRate> ReceiveRate{std::uint64_t{0}};
    };

    /**
     * @brief 构造客户端 HTTP/3 认证请求。
     * @param Options 按值接管认证材料；空 Padding 不写可选 header。
     * @return 拥有 header arena 的请求；无网络 I/O、取消或关闭动作。
     * @note 调用方负责后续 HTTP/3 stream 的 executor、半关闭和最终关闭。
     */
    [[nodiscard]] auto BuildAuthRequest(ClientAuthOptions Options)
        -> Prism::Http3::RequestHead;

    /**
     * @brief 构造认证失败响应。
     * @param StreamId 响应所属的流编号。
     * @param Error 认证失败原因。
     * @return 拥有头字段的结束响应；InvalidResponse 或未知原因使用状态码零。
     */
    [[nodiscard]] auto BuildAuthFailureResponse(std::int64_t StreamId, AuthError Error)
        -> Prism::Http3::ResponseHead;

    /**
     * @brief 解析 status 233 的认证响应。
     * @param Response 按值接管响应 header owner；padding 内容只校验重复，不保存。
     * @return typed UDP/rate 结果或 InvalidResponse；无网络 I/O、取消或关闭动作。
     * @note 调用方负责认证后连接的 executor、半关闭和最终关闭。
     */
    [[nodiscard]] auto ParseAuthResponse(Prism::Http3::ResponseHead Response)
        -> std::expected<AuthResponse, AuthError>;

    /** @brief 认证会话持有的执行器与认证器。 */
    struct Http3AuthSessionOptions final
    {
        /** @brief 随会话保存的执行器。 */
        boost::asio::any_io_executor Executor{};
        /** @brief 共享持有的认证器，可为空。 */
        Prism::SharedAuthenticator Authenticator{};
    };

    /**
     * @brief 持有一个 Hysteria2 连接的认证结果和账户租约。
     * @details Close 释放账户租约。
     * @note 处理请求、取得流租约和关闭须在首次操作的线程执行。
     */
    class Http3Auth final
    {
    public:
        /**
         * @brief 创建认证会话。
         * @param Options 执行器和认证器的共享配置。
         */
        explicit Http3Auth(Http3AuthSessionOptions Options);

        /** @brief 销毁会话；关闭后可在其他线程销毁。 */
        ~Http3Auth() noexcept;

        /**
         * @brief 禁止复制 HTTP/3 认证会话。
         * @param 1 不可复制的会话。
         */
        Http3Auth(const Http3Auth&) = delete;

        /**
         * @brief 禁止复制赋值 HTTP/3 认证会话。
         * @param 1 不可复制的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const Http3Auth&) -> Http3Auth& = delete;

        /**
         * @brief 校验认证请求并保留成功的账户租约。
         * @param Request 按值移交的请求事件。
         * @return 成功时返回认证响应；请求无效、已关闭或认证失败时返回相应错误。
         */
        [[nodiscard]] auto HandleRequest(Prism::Http3::RequestEvent Request)
            -> std::expected<Prism::Http3::ResponseHead, AuthError>;

        /** @brief 在首次操作的线程上调用，幂等释放连接租约。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询认证账户标识。
         * @return 已持有的账户标识；没有有效租约时返回默认值。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            if (!Result_)
            {
                return {};
            }
            return Result_->AccountId();
        }

        /**
         * @brief 借用认证身份文本。
         * @return 身份视图；没有有效租约时为空，关闭或更新租约后可能失效。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> std::string_view
        {
            if (!Result_)
            {
                return {};
            }
            return Result_->Identity();
        }

        /**
         * @brief 查询是否持有有效认证租约。
         * @return 持有有效租约返回 true，否则返回 false。
         */
        [[nodiscard]] auto Authenticated() const noexcept
            -> bool
        {
            return static_cast<bool>(Result_) && static_cast<bool>(*Result_);
        }

        /**
         * @brief 为已认证账户取得流租约。
         * @return 成功时返回租约；已关闭、未认证或超过配额时返回相应错误。
         */
        [[nodiscard]] auto AcquireStream()
            -> std::expected<Prism::Account::StreamLease, AuthError>;

        /**
         * @brief 查询认证会话是否已关闭。
         * @return 已关闭返回 true，否则返回 false。
         */
        [[nodiscard]] auto Closed() const noexcept
            -> bool
        {
            return Closed_;
        }

    private:
        /** @brief 首次操作绑定当前线程，后续操作断言仍在同一线程。 */
        auto BindOwnerThread() noexcept
            -> void;

        /** @brief 会话持有的执行器和认证器配置。 */
        Http3AuthSessionOptions Options_;
        /** @brief 最近保存的认证结果及账户租约。 */
        Prism::AuthenticationResult Result_{};
        /** @brief 认证会话是否已关闭。 */
        bool Closed_{false};
        /** @brief 首次操作绑定的线程标识。 */
        std::thread::id OwnerThread_{};
    };

} // namespace Prism::Hysteria2
