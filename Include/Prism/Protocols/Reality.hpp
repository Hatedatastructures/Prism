/**
 * @file Reality.hpp
 * @brief Reality 协议认证材料、准备入口与预读握手公开接口。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Reality
{

    /** @brief X25519 密钥长度，单位为字节。 */
    inline constexpr std::size_t KeyLen = 32;

    /** @brief 加密 SessionId 的长度，包含认证标签，单位为字节。 */
    inline constexpr std::size_t SessionIdAuthLen = 32;

    /** @brief 认证密钥派生使用的 HKDF 信息。 */
    inline constexpr char RealityInfo[] = "REALITY";

    /** @brief 短 ID 的最大长度，单位为字节。 */
    inline constexpr std::size_t MaxShortIdLen = 8;

    /** @brief Reality 服务端握手的 owning 冷材料。 */
    struct PreparedConfig final
    {
        /** @brief X25519 私钥。 */
        std::array<std::uint8_t, KeyLen> PrivateKey{};
        /** @brief 允许的短 ID，不足长度的文本输入在末尾补零。 */
        std::vector<std::array<std::uint8_t, MaxShortIdLen>> ShortIds;
        /** @brief 允许的服务端名称；空列表不限制名称。 */
        std::vector<std::string> ServerNames;
        /** @brief 允许的客户端时间戳最大偏差秒数；0 表示不限制。 */
        std::uint64_t MaxTimeDiffSeconds{120U};
    };

    /** @brief 预读 ClientHello 后交给协议的请求；视图须保持有效至握手完成。 */
    struct PreparedRequest final
    {
        /** @brief 参与握手的入站载体共享句柄。 */
        Prism::SharedIoTransport Inbound;
        /** @brief 按值持有的服务端认证材料。 */
        PreparedConfig Config;
        /** @brief ClientHello 的 32 字节随机数视图。 */
        std::span<const std::uint8_t> Random;
        /** @brief ClientHello 的加密 SessionId 视图。 */
        std::span<const std::uint8_t> SessionId;
        /** @brief ClientHello 的 X25519 公钥视图。 */
        std::span<const std::uint8_t> X25519Key;
        /** @brief 原始 ClientHello 握手消息视图。 */
        std::span<const std::uint8_t> RawMessage;
        /** @brief ClientHello 中的服务端名称视图。 */
        std::string_view ServerName;
    };

    /** @brief 表示服务端认证材料准备失败的原因。 */
    enum class PrepError : std::uint8_t
    {
        /** @brief 未提供私钥。 */
        MissingPrivateKey,
        /** @brief 私钥无法解析为 32 字节。 */
        InvalidPrivateKey,
        /** @brief 未提供短 ID 列表。 */
        MissingShortIds,
        /** @brief 短 ID 不是有效的十六进制表示。 */
        InvalidShortId,
    };

    /** @brief 借用服务端认证配置的文本输入。 */
    struct PrepRequest final
    {
        /** @brief Base64url 构建的 X25519 私钥。 */
        std::string_view PrivateKey;
        /** @brief 十六进制短 ID 列表，每项最多 8 字节。 */
        std::span<const std::string> ShortIds;
        /** @brief 允许的服务端名称列表，空列表不限制名称。 */
        std::span<const std::string> ServerNames;
    };

    /**
     * @brief 校验并复制 Reality 服务端认证材料。
     * @param Request 借用的文本配置，调用期间保持有效。
     * @return 成功返回拥有材料的配置，失败返回对应的准备错误。
     */
    [[nodiscard]] auto Prepare(PrepRequest Request)
        -> std::expected<PreparedConfig, PrepError>;

    /** @brief 认证通过的 Reality 客户端握手材料，可移交给服务端握手复用。 */
    struct VerifiedClient final
    {
        /** @brief 派生得到的认证密钥。 */
        std::array<std::uint8_t, 32> AuthKey{};
        /** @brief 后续服务端握手回显的客户端 SessionId。 */
        std::array<std::uint8_t, 32> SessionId{};
    };

    /**
     * @brief 仅验证预读 ClientHello 的 Reality ShortId 与签名，不消费或关闭入站载体。
     * @param Request 同步借用的握手材料；其中视图须在调用期间有效。
     * @return 验证通过返回已认证材料，未通过返回 AuthFailed 等领域错误。
     */
    [[nodiscard]] auto VerifyPrepared(const PreparedRequest& Request)
        -> std::expected<VerifiedClient, Prism::Fault::Failure>;

    /**
     * @brief 认证预读的 ClientHello 并完成服务端握手。
     * @param Request 按值传入的握手材料；其中视图须保持有效至操作完成。
     * @param Verified 可选的预认证材料；非空时直接复用而不再重复执行客户端认证。
     * @return 等待握手完成；成功返回记录层载体，失败返回准入或握手错误。
     */
    [[nodiscard]] auto AcceptPrepared(PreparedRequest Request,
        std::optional<VerifiedClient> Verified = std::nullopt)
        -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>;
} // namespace Prism::Reality
