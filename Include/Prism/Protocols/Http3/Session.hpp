/**
 * @file Session.hpp
 * @brief HTTP/3 请求、数据、响应和输出确认的正式会话能力。
 * @details 调用方负责关闭 QUIC 流。
 */
#pragma once

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Http3/Auth.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Http3
{
    /** @brief 一次输出的流编号、拥有型数据和结束标记。 */
    struct OutPacket final
    {
        /** @brief 输出所属的流编号。 */
        std::int64_t StreamId{0};
        /** @brief 等待调用方写入的字节。 */
        Prism::Memory::Vector<std::byte> Data;
        /** @brief 此次输出是否结束流的写入方向。 */
        bool Fin{false};

        /**
         * @brief 为输出数据选择分配资源。
         * @param Resource 借用的内存资源；为空时使用默认资源。
         * @note 非空资源须存活至数据销毁。
         */
        explicit OutPacket(Prism::Memory::ResourcePointer Resource)
            : Data(Prism::Memory::EffectiveMr(Resource))
        {
        }
    };

    namespace Detail
    {
        class Session;
    }

    /**
     * @class Session
     * @brief 无传输绑定的 HTTP/3 请求/响应帧会话。
     * @details 会话操作由调用方串行驱动。
     */
    class Session final
    {
    public:
        /**
         * @brief 创建 HTTP/3 帧会话。
         * @param Resource 借用的内存资源；为空时使用默认资源。
         * @note 非空资源须存活至会话和分配对象销毁。
         */
        explicit Session(Prism::Memory::ResourcePointer Resource = nullptr);

        /** @brief 释放会话状态。 */
        ~Session() noexcept;

        /**
         * @brief 禁止复制帧会话。
         * @param 1 不可复制的会话。
         */
        Session(const Session&) = delete;

        /**
         * @brief 禁止复制赋值帧会话。
         * @param 1 不可复制的会话。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(const Session&)
            -> Session& = delete;

        /**
         * @brief 禁止移动帧会话。
         * @param 1 不可移动的会话。
         */
        Session(Session&&) = delete;

        /**
         * @brief 禁止移动赋值帧会话。
         * @param 1 不可移动的会话。
         * @return 此操作已禁用，不会返回。
         */
        auto operator=(Session&&)
            -> Session& = delete;

        /**
         * @brief 初始化会话并绑定单向控制流。
         * @param OpenUniStream 创建单向流并返回流编号的回调，仅在调用期间使用，最多调用三次。
         * @return 已初始化或初始化成功返回 true，否则返回 false。
         * @note 即使初始化失败，已创建的 QUIC 流也由调用方关闭。
         */
        [[nodiscard]] auto Init(std::function<std::int64_t()> OpenUniStream)
            -> bool;

        /**
         * @brief 接收指定流的 HTTP/3 字节。
         * @param StreamId 输入所属的流编号。
         * @param Data 待解析字节，调用期间保持有效。
         * @param Fin 是否同时通知该流输入结束。
         * @return 处理成功返回 Success，会话未初始化或解析失败返回 ProtocolError。
         */
        [[nodiscard]] auto Feed(
            std::int64_t StreamId,
            std::span<const std::byte> Data,
            bool Fin)
            -> Fault::Code;

        /**
         * @brief 移交指定流的 HTTP/3 字节。
         * @param StreamId 输入所属的流编号。
         * @param Data 按值移交给会话处理的字节。
         * @param Fin 是否同时通知该流输入结束。
         * @return 处理成功返回 Success，会话未初始化或解析失败返回 ProtocolError。
         */
        [[nodiscard]] auto Feed(
            std::int64_t StreamId,
            std::vector<std::byte> Data,
            bool Fin)
            -> Fault::Code;

        /**
         * @brief 取出一个待处理的服务端事件。
         * @return 有事件时移交拥有型事件；队列为空时返回空值。
         */
        [[nodiscard]] auto TakeEvent()
            -> std::optional<ServerEvent>;

        /**
         * @brief 提取待发送的 HTTP/3 输出。
         * @param[in,out] Output 接收拥有型输出数据，每次至多追加一项，保留已有内容。
         * @return 处理正常返回 true，可能没有新输出；会话不可用或生成失败返回 false。
         * @note 上次输出尚未确认时不会生成下一帧。
         */
        [[nodiscard]] auto PumpOutput(std::vector<OutPacket>& Output)
            -> bool;

        /**
         * @brief 按实际写入量确认输出。
         * @param StreamId 待确认输出所属的流编号。
         * @param Written 本次写入的字节数。
         * @note 流不匹配或字节数超过待确认量时不更新状态。
         */
        auto AddWriteOffset(std::int64_t StreamId, std::size_t Written)
            -> void;

        /**
         * @brief 提交响应头。
         * @param Response 按值移交的响应头和流信息。
         * @return 提交成功返回 Success，参数无效或提交失败返回相应错误。
         */
        [[nodiscard]] auto SubmitResponse(ResponseHead Response)
            -> Fault::Code;

        /** @brief 清理帧会话状态；调用方负责关闭 QUIC 流。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询帧会话是否打开。
         * @return 已初始化且未关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const noexcept
            -> bool;

        /**
         * @brief 查询帧会话是否打开，与 IsOpen 一致。
         * @return 已初始化且未关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Native() const noexcept
            -> bool;

    private:
        /** @brief 拥有的 HTTP/3 帧引擎。 */
        std::unique_ptr<Detail::Session> Engine_;
    };
}
