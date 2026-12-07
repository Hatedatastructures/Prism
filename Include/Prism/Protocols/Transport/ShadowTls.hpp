/**
 * @file ShadowTls.hpp
 * @brief ShadowTLS v3 协议类型、客户端工厂与服务端会话入口。
 * @details 定义错误、配置与客户端和服务端握手接口。
 */
#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <vector>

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
        std::function<Net::awaitable<Result<SharedIoTransport>>(std::span<const std::uint8_t>)> DialTarget;
    };

    /** @brief ShadowTLS 对外字节流句柄；协议状态保留在 Detail owner。 */
    using SharedConn = std::shared_ptr<Prism::IoTransport>;

    /** @brief 保存标准服务端握手后的首包和连接。 */
    struct ServerHandover final
    {
        /** @brief 已认证的原始 ClientHello record。 */
        std::vector<std::uint8_t> ClientHelloWire;
        /** @brief 已握手连接的共享 owner。 */
        SharedConn Connection;
    };

    /** @brief 简化客户端握手所需的载体和借用输入。 */
    struct ConnectParameters final
    {
        /** @brief 底层载体共享 owner。 */
        SharedIoTransport Upstream;
        /** @brief 客户端配置，须保持有效至接入协程结束。 */
        const ClientConfig& Config;
        /** @brief 服务端随机数，须保持有效至接入协程结束。 */
        std::span<const std::uint8_t> ServerRandom;
        /** @brief 客户端随机数，须保持有效至接入协程结束。 */
        std::span<const std::uint8_t> ClientRandom;
    };

    /** @brief 标准客户端握手所需的载体和借用输入。 */
    struct StandardConnectParameters final
    {
        /** @brief 底层载体共享 owner。 */
        SharedIoTransport Upstream;
        /** @brief 客户端配置，须保持有效至接入协程结束。 */
        const ClientConfig& Config;
        /** @brief 原始 ClientHello record，须保持有效至协程复制。 */
        std::span<const std::uint8_t> ClientHelloWire;
    };

    /** @brief 保存标准客户端握手发出的首包和连接。 */
    struct StandardConnectResult final
    {
        /** @brief 实际发送的 ClientHello record。 */
        std::vector<std::uint8_t> ClientHelloWire;
        /** @brief 已握手连接的共享 owner。 */
        SharedConn Connection;
    };

    namespace Detail
    {
        class SrvSession;
    }

    /** @brief 管理一次服务端认证中继及握手移交。 */
    class ServerSession final
    {
    public:
        /**
         * @brief 创建服务端会话。
         * @param Options 按值接收的服务端选项。
         */
        explicit ServerSession(ServerOptions Options);

        /** @brief 销毁服务端会话状态所有者。 */
        ~ServerSession() noexcept;

        /**
         * @brief 禁止复制服务端会话。
         * @param 1 不可复制的会话。
         */
        ServerSession(const ServerSession&) = delete;

        /**
         * @brief 禁止复制赋值服务端会话。
         * @param 1 不可复制的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const ServerSession&) -> ServerSession& = delete;

        /**
         * @brief 禁止移动构造服务端会话。
         * @param 1 不可移动的会话。
         */
        ServerSession(ServerSession&&) = delete;

        /**
         * @brief 禁止移动赋值服务端会话。
         * @param 1 不可赋值的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(ServerSession&&) -> ServerSession& = delete;

        /**
         * @brief 执行认证中继并移交客户端连接。
         * @param Inbound 按值接收的客户端载体共享 owner。
         * @param Config 按值接收的服务端认证配置。
         * @return 等待握手和移交结束，成功返回连接，失败返回错误。
         * @details 调用方须保持本对象有效至协程结束。
         */
        [[nodiscard]] auto Run(SharedIoTransport Inbound, ServerConfig Config)
            -> Net::awaitable<Result<SharedConn>>;

    private:
        /** @brief 独占持有的服务端认证中继状态。 */
        std::unique_ptr<Detail::SrvSession> Owner_;
    };

    /**
     * @brief 发送简化客户端握手并取得连接。
     * @param Params 按值接收载体并借用配置和随机数。
     * @return 等待握手结束；成功返回连接，失败返回错误并尝试排空载体。
     */
    [[nodiscard]] auto Connect(ConnectParameters Params)
        -> Net::awaitable<Result<SharedConn>>;

    /**
     * @brief 认证并发送标准 ClientHello。
     * @param Params 按值接收载体并借用配置和 ClientHello。
     * @return 等待发送结束；成功返回首包和连接，失败返回错误并尝试排空载体。
     */
    [[nodiscard]] auto ConnectStandard(StandardConnectParameters Params)
        -> Net::awaitable<Result<StandardConnectResult>>;

    /**
     * @brief 接收并认证简化客户端握手。
     * @param Upstream 按值接收的底层载体共享 owner。
     * @param Config 借用的服务端配置，须保持有效至协程结束。
     * @return 等待握手结束；成功返回连接，失败返回错误并尝试排空载体。
     */
    [[nodiscard]] auto Accept(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<Result<SharedConn>>;

    /**
     * @brief 接收并认证标准 ClientHello。
     * @param Upstream 按值接收的底层载体共享 owner。
     * @param Config 借用的服务端配置，须保持有效至协程结束。
     * @return 等待握手结束；成功返回首包和连接，失败返回错误并尝试排空载体。
     */
    [[nodiscard]] auto AcceptStandard(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<Result<ServerHandover>>;
} // namespace Prism::Shadowtls
