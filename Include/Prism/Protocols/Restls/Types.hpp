/**
 * @file Types.hpp
 * @brief Restls 协议基础类型。
 * @details 包含错误结果、记录常量和服务端配置。
 * @note 参考 restls-Client-go 协议规范。
 */

#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <array>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <boost/asio/awaitable.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <system_error>
#include <string_view>
#include <vector>

namespace Prism::Restls
{
    namespace Net = boost::asio;

    /**
     * @brief 保存 Restls 错误分类、原生原因和字节进度。
     */
    struct Failure final
    {
        /** @brief Restls 协议或传输错误分类。 */
        Prism::Error Code{Prism::Error::None};
        /** @brief 原生 I/O 错误原因，可为空。 */
        std::error_code Native{};
        /** @brief 失败前由底层传输完成的字节数。 */
        std::size_t Bytes{0};

        /**
         * @brief 检查结果是否成功。
         * @return 协议码为 None 且没有原生错误时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Succeeded() const noexcept
            -> bool;

        /**
         * @brief 检查结果是否包含错误。
         * @return 协议码非 None 或存在原生错误时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Failed() const noexcept
            -> bool;
    };

    /**
     * @brief 表示 Restls 操作的结果。
     * @tparam Value 操作成功时的结果类型。
     */
    template <class Value>
    using Result = std::expected<Value, Failure>;

    /**
     * @brief 将 Restls 错误转换为通用传输错误。
     * @param Value 要转换的错误及进度。
     * @return 映射后的错误分类和原生原因；返回值不包含字节进度。
     */
    [[nodiscard]] auto ToFaultFailure(const Failure& Value) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 根据协议码构造结果。
     * @param Code 协议错误分类。
     * @return 包含协议码、空原生原因和零字节进度的结果。
     */
    [[nodiscard]] auto ProtocolFailure(Prism::Error Code) noexcept
        -> Failure;

    /**
     * @brief 选择主操作和清理过程中的首个失败。
     * @param Primary 主操作结果。
     * @param Cleanup 清理过程结果。
     * @return 主操作失败时返回 Primary，否则返回 Cleanup。
     */
    [[nodiscard]] auto PreserveFirstFailure(Failure Primary, Failure Cleanup) noexcept
        -> Failure;

    /** @brief 握手掩码长度（字节）。 */
    inline constexpr std::size_t HsMaclen = 16;

    /** @brief 应用数据认证码长度（字节）。 */
    inline constexpr std::size_t AppdataMaclen = 8;

    /** @brief XOR 掩码长度（字节）。 */
    inline constexpr std::size_t MaskLen = 4;

    /** @brief 认证码和 XOR 掩码的总长度（字节）。 */
    inline constexpr std::size_t AuthHdrlen = AppdataMaclen + MaskLen;

    /** @brief TLS 记录头长度（字节）。 */
    inline constexpr std::size_t TlsHdrlen = 5;

    /** @brief TLS 应用数据记录的类型值。 */
    inline constexpr std::uint8_t TlsApplicationData = 0x17;

    /** @brief 单个 Restls 记录的明文长度上限（字节，不含认证头）。 */
    inline constexpr std::size_t MaxDataLength = 16 * 1024;

    /** @brief 单个 Restls TLS 记录的负载长度上限（字节）。 */
    inline constexpr std::size_t MaxRecordPayload = AuthHdrlen + MaxDataLength;

    /** @brief 无操作命令的编码值。 */
    inline constexpr std::uint8_t CmdTypeNoop = 0x00;

    /** @brief 响应命令的编码值。 */
    inline constexpr std::uint8_t CmdTypeResponse = 0x01;

    /** @brief 识别随机响应数据的固定标记。 */
    inline constexpr std::string_view RandomResponseMagic = "restls-random-response";

    /** @brief 服务端到客户端的方向标签。 */
    inline constexpr std::string_view DirToclient = "server-to-client";
    /** @brief 客户端到服务端的方向标签。 */
    inline constexpr std::string_view DirToserver = "client-to-server";

    /** @brief BLAKE3 密钥派生使用的固定上下文。 */
    inline constexpr std::string_view SecretCtx = "restls-traffic-key";

    /** @brief 表示记录认证所使用的数据流方向。 */
    enum class FlowDirection : std::uint8_t
    {
        /** @brief 服务端到客户端。 */
        ToClient,
        /** @brief 客户端到服务端。 */
        ToServer,
    };

    /**
     * @struct Handover
     * @brief 保存 Restls 握手阶段使用的记录数据。
     */
    struct Handover final
    {
        /** @brief TLS ServerHello 随机数。 */
        std::array<std::uint8_t, 32> ServerRandom{};
        /** @brief 首个客户端加密记录。 */
        std::vector<std::uint8_t> ClientFinished;
        /** @brief 首个服务端加密记录。 */
        std::vector<std::uint8_t> FirstEncrypted;
    };

    /** @brief Restls 服务端握手配置，由冷路径按值拥有。 */
    struct ServerConfig final
    {
        /** @brief 服务端认证使用的密码。 */
        std::string password;
        /** @brief 是否启用 TLS 1.3 加密关闭记录的结束判定。 */
        bool Tls13{false};
    };

    /**
     * @brief 根据客户端 ClientHello 异步建立目标连接。
     * @note 输入字节借用至返回的协程完成；成功返回载体，失败返回错误。
     */
    using DialTargetFn = std::function<Net::awaitable<std::expected<SharedIoCarrier, Prism::Fault::Failure>>(
        std::span<const std::uint8_t>)>;

    /** @brief 供 Restls 服务端会话持有的类型化回调。 */
    struct ServerOptions final
    {
        /** @brief 目标连接拨号回调。 */
        DialTargetFn DialTarget;
    };

    /** @brief Restls 对外字节流句柄；协议状态由 Detail 私有 owner 持有。 */
    using SharedConn = std::shared_ptr<Prism::IoCarrier>;
} // namespace Prism::Restls
