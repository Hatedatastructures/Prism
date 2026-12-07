/**
 * @file Server.hpp
 * @brief 通用 HTTP/3 服务端会话与构造能力。
 * @details 会话不拥有 QUIC 连接或监听器。
 */
#pragma once

#include <Prism/Protocols/Http/V3/Session.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Http3
{
    /** @brief HTTP/3 服务端会话的构造选项。 */
    struct ServerOptions final
    {
        /**
         * @brief 非拥有的内存资源；为空时使用默认资源。
         * @details 资源须活到会话及分配对象析构。
         */
        Prism::Memory::ResourcePointer MemoryResource{nullptr};
    };

    /**
     * @brief 管理 HTTP/3 服务端帧会话。
     * @details 会话操作须由调用方串行驱动。
     */
    class Server final
    {
    public:
        /**
         * @brief 创建服务端帧会话。
         * @param Options 会话的内存资源选项。
         */
        explicit Server(ServerOptions Options);

        /**
         * @brief 禁止复制服务端会话。
         * @param 1 不可复制的会话。
         */
        Server(const Server&) = delete;

        /**
         * @brief 禁止复制赋值服务端会话。
         * @param 1 不可复制的会话。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const Server&) -> Server& = delete;

        /**
         * @brief 初始化服务端会话并绑定单向控制流。
         * @param OpenUniStream 创建单向流并返回流 ID 的回调，仅在调用期间使用，最多调用三次。
         * @return 已初始化或初始化成功返回 true；未初始化且回调为空、创建或绑定失败返回 false。
         * @note 即使初始化失败，已创建的 QUIC 流也由调用方关闭。
         */
        [[nodiscard]] auto Init(std::function<std::int64_t()> OpenUniStream)
            -> bool;

        /**
         * @brief 接收指定流的 HTTP/3 字节。
         * @param StreamId 输入数据所属的流 ID。
         * @param Data 待处理字节，调用期间保持有效。
         * @param Fin 是否同时通知该流输入结束。
         * @return 处理成功返回 Success，会话未初始化或解析失败返回 ProtocolError。
         */
        [[nodiscard]] auto Feed(std::int64_t StreamId, std::span<const std::byte> Data, bool Fin)
            -> Fault::Code;

        /**
         * @brief 移交指定流的 HTTP/3 字节。
         * @param StreamId 输入数据所属的流 ID。
         * @param Data 移交给会话处理的字节。
         * @param Fin 是否同时通知该流输入结束。
         * @return 处理成功返回 Success，会话未初始化或解析失败返回 ProtocolError。
         */
        [[nodiscard]] auto Feed(std::int64_t StreamId, std::vector<std::byte>&& Data, bool Fin)
            -> Fault::Code;

        /**
         * @brief 取出一个待处理的服务端事件。
         * @return 有事件时移交拥有型事件，队列为空时返回空值。
         */
        [[nodiscard]] auto TakeEvent()
            -> std::optional<ServerEvent>;

        /**
         * @brief 提取待发送的 HTTP/3 输出。
         * @param[in,out] Output 接收输出数据，每次至多追加一项，保留已有内容。
         * @return 处理正常返回 true，可能没有新输出；会话不可用或生成失败返回 false。
         * @note 上次输出尚未确认时不会生成下一帧。
         */
        [[nodiscard]] auto PumpOutput(std::vector<OutPacket>& Output)
            -> bool;

        /**
         * @brief 确认输出帧中已写入的字节数。
         * @param StreamId 待确认输出所属的流 ID。
         * @param Written 本次写入的字节数。
         * @note 流不匹配或字节数超过待确认量时不更新状态。
         */
        auto AddWriteOffset(std::int64_t StreamId, std::size_t Written)
            -> void;

        /**
         * @brief 向帧会话提交响应头。
         * @param Response 按值移交的响应头和流信息。
         * @return 提交成功返回 Success，参数无效或提交失败返回相应错误。
         */
        [[nodiscard]] auto SubmitResponse(ResponseHead Response)
            -> Fault::Code;

        /** @brief 清理帧会话状态；QUIC 连接和监听器由外层关闭。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询帧会话是否处于打开状态。
         * @return 会话已初始化且未关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const noexcept
            -> bool;

    private:
        /** @brief 持有的 HTTP/3 帧会话。 */
        Session Session_;
    };

    /** @brief 共享持有的 HTTP/3 服务端会话。 */
    using SharedServer = std::shared_ptr<Server>;

    /** @brief 创建 HTTP/3 服务端会话。 */
    class ServerFactory final
    {
    public:
        /**
         * @brief 创建服务端会话。
         * @param Options 会话构造选项。
         * @return 新建会话的共享所有权。
         */
        [[nodiscard]] auto Create(ServerOptions Options) const
            -> SharedServer;
    };

    /**
     * @brief 创建服务端会话。
     * @param Options 会话构造选项。
     * @return 新建会话的共享所有权。
     */
    [[nodiscard]] auto MakeServer(const ServerOptions& Options)
        -> SharedServer;
} // namespace Prism::Http3
