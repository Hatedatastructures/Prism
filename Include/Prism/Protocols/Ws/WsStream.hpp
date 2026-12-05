/**
 * @file WsStream.hpp
 * @brief WebSocket 的类型化建连与接收接口。
 * @details 成功时返回连接的共享句柄。
 */
#pragma once

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <variant>

namespace Prism::Transport
{
    class Encrypted;
}

namespace Prism::Ws
{
    namespace Net = boost::asio;

    /** @brief 客户端 Upgrade 请求字段。 */
    struct ClientOptions final
    {
        /** @brief 请求的 Host 字段值。 */
        std::string Host;
        /** @brief 请求的 Sec-WebSocket-Key 字段值。 */
        std::string Key{"dGhlIHNhbXBsZSBub25jZQ=="};
    };

    /** @brief 服务端 Upgrade 请求校验条件。 */
    struct ServerOptions final
    {
        /** @brief 非空时要求匹配的请求路径。 */
        std::string Path{"/"};
        /** @brief 非空时要求匹配的 Host 字段值。 */
        std::string Host;
    };

    /** @brief 移交普通载体或握手完成的原生 TLS 载体。 */
    using Carrier = std::variant<SharedIoCarrier, std::shared_ptr<Prism::Transport::Encrypted>>;

    /** @brief 客户端握手的载体、字节池和请求字段。 */
    struct ConnectOptions final
    {
        /** @brief 普通载体或已握手的 TLS 载体。 */
        Carrier Transport;
        /** @brief 连接使用的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        /** @brief 客户端请求字段。 */
        ClientOptions Client;
    };

    /** @brief 服务端握手的载体、字节池和校验条件。 */
    struct AcceptOptions final
    {
        /** @brief 普通载体或已握手的 TLS 载体。 */
        Carrier Transport;
        /** @brief 连接使用的共享字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        /** @brief 服务端请求校验条件。 */
        ServerOptions Server;
    };

    class WsStream;

    /** @brief 客户端 Upgrade 成功后的结果。 */
    struct ConnectResult final
    {
        /** @brief 已验证的 Sec-WebSocket-Accept 值。 */
        std::string Accept;
        /** @brief 已完成握手的连接共享句柄。 */
        std::shared_ptr<WsStream> Connection;
    };

    /** @brief 服务端 Upgrade 成功后的结果。 */
    struct AcceptResult final
    {
        /** @brief 客户端的 Sec-WebSocket-Key 值。 */
        std::string Key;
        /** @brief 已完成握手的连接共享句柄。 */
        std::shared_ptr<WsStream> Connection;
    };

    /**
     * @brief 已完成 Upgrade 的 WebSocket 流传输 owner。
     * @details 关闭后通过 Activity 等待活动排空。
     */
    class WsStream final : public Prism::IoCarrier
    {
    public:
        /** @brief 不透明实现类型；定义仅在编译单元内，公开名称仅供数据面借用适配。 */
        struct Impl;

        /** @brief 销毁 WebSocket 对象及其私有协议状态。 */
        ~WsStream() override;

        /**
         * @brief 读取底层传输的 executor。
         * @return 底层传输的 executor；底层已移交时返回空 executor。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 读取组合活动回执。
         * @return 包含本连接和底层载体活动的共享回执。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override;

        /**
         * @brief 借用下一层传输。
         * @return 底层载体指针；已移交时为空。指针不能超出连接持有该载体的期限。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override;

        /**
         * @brief 借用下一层传输的常量视图。
         * @return 底层载体指针；已移交时为空。指针不能超出连接持有该载体的期限。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override;

        /**
         * @brief 活动退休后移交底层传输。
         * @return 底层载体共享句柄；活动尚未退休或载体已移交时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override;

    private:
        /**
         * @brief 在 Upgrade 完成后接入 TLS 数据面。
         * @param Carrier 已握手的 TLS 载体共享句柄。
         * @return 等待接入完成；成功无值，失败返回状态或激活错误。
         */
        [[nodiscard]] auto ActivateTls(std::shared_ptr<Prism::Transport::Encrypted> Carrier)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 保活 WebSocket 连接，在所属域完成数据面交接。
         * @param Owner 连接共享句柄。
         * @param Carrier 已握手的 TLS 载体共享句柄。
         * @return 等待交接完成；成功无值，失败返回激活或调度错误。
         */
        [[nodiscard]] static auto ActivateOwned(std::shared_ptr<WsStream> Owner,
                                                std::shared_ptr<Prism::Transport::Encrypted> Carrier)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 初始化 WebSocket 连接。
         * @param Transport 底层传输共享句柄。
         * @param Bytes 连接使用的共享字节池。
         * @param Client 为 true 时按客户端角色发送帧。
         */
        explicit WsStream(SharedIoCarrier Transport, std::shared_ptr<Prism::Memory::BytePool> Bytes,
                                 bool Client);

        /**
         * @brief 在客户端 Upgrade 握手中发送请求并校验服务端响应。
         * @param Key 请求密钥，保持有效至操作完成。
         * @param Host 请求的 Host 字段值，保持有效至操作完成。
         * @return 等待握手完成；成功无值，失败返回协议或传输错误。
         */
        [[nodiscard]] auto WriteHandshake(std::string_view Key, std::string_view Host)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 在服务端 Upgrade 握手中读取请求并发送响应。
         * @param[out] Key 接收客户端密钥，保持有效至操作完成；失败时也可能被写入。
         * @param ExpectedPath 非空时要求匹配的路径，保持有效至操作完成。
         * @param ExpectedHost 非空时要求匹配的 Host，保持有效至操作完成。
         * @return 等待握手完成；成功无值，失败返回协议或传输错误。
         */
        [[nodiscard]] auto ReadHandshake(std::string& Key, std::string_view ExpectedPath,
                                         std::string_view ExpectedHost)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取握手生成的 Sec-WebSocket-Accept。
         * @return 借用的字段值；不能超出连接状态的生存期。
         */
        [[nodiscard]] auto Accept() const noexcept
            -> const std::string&;

        /**
         * @brief 启动基类已预约的消息读取操作。
         * @param Buffer 接收消息内容的借用缓冲。
         * @param Handler 接收读取结果的完成回调。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 启动基类已预约的 binary 帧写入操作。
         * @param Buffer 待写入的借用缓冲。
         * @param Handler 接收写入结果的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override;

        /**
         * @brief 将半关闭操作交给本连接的写 owner。
         * @param Handler 接收半关闭结果的完成回调。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override;

        /**
         * @brief 为稳态转发创建直通帧层的流。
         * @return 成功返回持有本连接的流；连接不可用或创建失败时为空。
         * @details 转发方须在排空前归还该流。
         */
        [[nodiscard]] auto AcquireRelayStream()
            -> std::unique_ptr<Prism::Transport::ByteStream> override;

        /**
         * @brief 将最终关闭交给本连接的底层 owner。
         * @return 底层关闭命令的结果，成功只表示命令已接管。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override;

        /**
         * @brief 将取消交给本连接的底层 owner。
         * @return 底层取消命令的结果，成功只表示命令已接管。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override;

        /** @brief 持有不暴露到公共头的 WebSocket 内部实现。 */
        std::unique_ptr<Impl> Impl_;

        /**
         * @brief 创建客户端 WebSocket 连接。
         * @param Options 按值接收的客户端握手选项。
         * @return 等待握手尝试结束；成功返回连接和结果，失败返回错误。
         */
        friend auto Connect(ConnectOptions Options)
            -> Net::awaitable<std::expected<ConnectResult, Prism::Fault::Failure>>;

        /**
         * @brief 接入服务端 WebSocket 连接。
         * @param Options 按值接收的服务端握手选项。
         * @return 等待接入结束；成功返回连接和结果，失败返回错误。
         */
        friend auto Accept(AcceptOptions Options)
            -> Net::awaitable<std::expected<AcceptResult, Prism::Fault::Failure>>;
    };

    /**
     * @brief 接管底层传输与 byte pool，执行客户端 Upgrade 握手。
     * @param Options 含被接管的底层传输、连接 byte pool 和客户端握手字段。
     * @return 等待连接尝试结束；成功表示 Upgrade 和必要激活完成，并返回 Accept 值与 WebSocket owner；
     *         失败返回握手或退休结果。
     * @details 失败时尝试退休载体；成功后须关闭并排空。
     */
    [[nodiscard]] auto Connect(ConnectOptions Options)
        -> Net::awaitable<std::expected<ConnectResult, Prism::Fault::Failure>>;

    /**
     * @brief 接管底层传输与 byte pool，读取并校验服务端 Upgrade 请求。
     * @param Options 含被接管的底层传输、连接 byte pool 和服务端路径/主机约束。
     * @return 等待接收尝试结束；成功表示 Upgrade 和必要激活完成，并返回客户端 key 与 WebSocket owner；
     *         失败返回握手或退休结果。
     * @details 失败时尝试退休载体；成功后须关闭并排空。
     */
    [[nodiscard]] auto Accept(AcceptOptions Options)
        -> Net::awaitable<std::expected<AcceptResult, Prism::Fault::Failure>>;
} // namespace Prism::Ws
