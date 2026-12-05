/**
 * @file Types.hpp
 * @brief ShadowTLS v3 正式错误与结果类型。
 * @details 保存错误分类、原生原因和字节进度。
 */
#pragma once

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <boost/asio/awaitable.hpp>
#include <functional>
#include <memory>
#include <span>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <system_error>

namespace Prism::Shadowtls
{
    namespace Net = boost::asio;

    /** @brief 一次 ShadowTLS 操作失败及其 wire 进度。 */
    struct Failure final
    {
        /** @brief 操作的领域错误分类。 */
        Prism::Fault::Code Code{Prism::Fault::Code::Success};
        /** @brief 原生错误原因。 */
        std::error_code Native{};
        /** @brief 操作已处理的协议字节数。 */
        std::size_t Bytes{0};

        /**
         * @brief 检查结果是否包含错误。
         * @return 领域码非成功或存在原生错误时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Failed() const noexcept
            -> bool
        {
            return Code != Prism::Fault::Code::Success || static_cast<bool>(Native);
        }
    };

    /**
     * @brief 表示 ShadowTLS 操作的结果。
     * @tparam Value 操作成功时的结果类型。
     */
    template <class Value>
    using Result = std::expected<Value, Failure>;

    /**
     * @brief 将协议错误转换为 ShadowTLS 错误结果。
     * @param ErrorCode 要转换的协议错误码。
     * @param Bytes 已处理的协议字节数。
     * @return 映射后的错误分类、原生错误码和字节进度。
     */
    [[nodiscard]] auto FailureFromError(const Prism::Error ErrorCode, const std::size_t Bytes = 0) noexcept
        -> Failure;

    /**
     * @brief 为传输错误附上协议字节进度。
     * @param Value 原错误分类和原生原因。
     * @param Bytes 已处理的协议字节数。
     * @return 保留原错误并附带字节进度的结果。
     */
    [[nodiscard]] auto FailureFromFault(const Prism::Fault::Failure& Value,
                                        const std::size_t Bytes = 0) noexcept
        -> Failure;

    /**
     * @brief 将 ShadowTLS 错误转换为通用传输错误。
     * @param Value 要转换的错误及进度。
     * @return 原错误分类和原生原因；字节进度不包含在返回值中。
     */
    [[nodiscard]] auto ToFaultFailure(const Failure& Value) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 将领域错误分类转换为协议错误码。
     * @param Code 要转换的领域错误分类。
     * @return 对应的协议错误码；没有专门映射的分类返回 IoError。
     */
    [[nodiscard]] auto ToProtocolError(Prism::Fault::Code Code) noexcept
        -> Prism::Error;

    /** @brief ShadowTLS 客户端认证配置。 */
    struct ClientConfig
    {
        /** @brief 客户端认证使用的密码。 */
        std::string Password;
    };

    /** @brief ShadowTLS 服务端认证配置。 */
    struct ServerConfig
    {
        /** @brief 服务端认证使用的密码。 */
        std::string Password;
    };

    /** @brief TLS 记录头长度（字节）。 */
    inline constexpr std::size_t TlsHdrsize = 5;
    /** @brief TLS ClientHello 握手类型值。 */
    inline constexpr std::uint8_t HsTypeClienthello = 1;
    /** @brief TLS 随机数长度（字节）。 */
    inline constexpr std::size_t TlsRndSize = 32;
    /** @brief 使用的 TLS 会话 ID 长度（字节）。 */
    inline constexpr std::size_t TlsSessionIdSz = 32;
    /** @brief 记录认证码长度（字节）。 */
    inline constexpr std::size_t HmacSize = 4;
    /** @brief TLS 应用数据记录的内容类型。 */
    inline constexpr std::uint8_t TlsContentApplicationData = 23;
    /** @brief TLS 记录版本主版本号。 */
    inline constexpr std::uint8_t TlsRecordVersionMajor = 3;
    /** @brief TLS 记录版本次版本号。 */
    inline constexpr std::uint8_t TlsRecordVersionMinor = 3;
    /** @brief TLS 明文记录的长度上限（字节）。 */
    inline constexpr std::size_t MaxTlsPlaintext = 16 * 1024;
    /** @brief 会话 ID 相对 ClientHello 握手消息的起始偏移（字节）。 */
    inline constexpr std::size_t SessionIdStart = 1 + 3 + 2 + TlsRndSize + 1;
    /** @brief 客户端方向的记录标签。 */
    inline constexpr char TagClient = 'C';
    /** @brief 服务端方向的记录标签。 */
    inline constexpr char TagServer = 'S';

    /** @brief 一端 ShadowTLS application-data 的方向标签。 */
    struct RecordDirections final
    {
        /** @brief 写入记录使用的方向标签。 */
        char Write{TagClient};
        /** @brief 读取记录使用的方向标签。 */
        char Read{TagServer};
    };

    /** @brief 表示初始化记录认证链时使用的输入。 */
    enum class RecordSeed : std::uint8_t
    {
        /** @brief 链种子包含服务端随机数和方向标签。 */
        Directional,
        /** @brief 链种子包含服务端随机数，不加入方向标签。 */
        ServerRandomOnly,
    };

    /** @brief ShadowTLS 服务端目标拨号能力，由一个会话按值拥有。 */
    struct ServerOptions final
    {
        /**
         * @brief 根据客户端 ClientHello 异步建立目标连接。
         * @note 输入字节借用至返回的协程完成；成功返回载体，失败返回错误。
         */
        std::function<Net::awaitable<Result<SharedIoCarrier>>(std::span<const std::uint8_t>)> DialTarget;
    };

    /** @brief ShadowTLS 对外字节流句柄；协议状态保留在 Detail owner。 */
    using SharedConn = std::shared_ptr<Prism::IoCarrier>;
}
