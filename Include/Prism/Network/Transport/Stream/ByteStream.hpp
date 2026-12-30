/**
 * @file ByteStream.hpp
 * @brief 连接数据面使用的有序字节流契约。
 */
#pragma once

#include <Prism/Contracts/Io/Result.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <optional>
#include <span>

namespace Prism::Transport
{
    namespace Net = boost::asio;

    /**
     * @brief 由唯一连接 owner 持有的数据流；每个方向最多一项 I/O。
     * @details 成员在绑定的执行域串行发起。
     * @note 连接生命周期通过协程的取消槽传递取消。
     */
    class ByteStream
    {
    public:
        /** @brief 写方向关闭操作的结果。 */
        using ControlResult = std::expected<void, Prism::Fault::Failure>;

        /** @brief owner 在双向泵及实际 I/O 排空后销毁流并最终关闭底层资源。 */
        virtual ~ByteStream() = default;

        /**
         * @brief 读取一批字节。
         * @param Buffer 调用者持有的可写缓冲，保持有效至操作完成。
         * @return 等待实际读取退出；结果同时保留已读字节数与失败原因。
         * @details 取消后仍须等待实际 I/O 退出。
         * @note 完成后实现不得继续持有缓冲。
         */
        [[nodiscard]] virtual auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> = 0;

        /**
         * @brief 写入一批字节。
         * @param Buffer 调用者持有的只读缓冲，保持有效且不变至操作完成。
         * @return 等待实际写入退出；结果同时保留已处理字节数与失败原因。
         * @details 取消后仍须等待实际 I/O 退出。
         * @note 完成后实现不得继续持有缓冲。
         */
        [[nodiscard]] virtual auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> = 0;

        /**
         * @brief 半关闭写方向，保留读取能力。
         * @return 等待操作结束；成功无值，失败时返回原因。
         */
        [[nodiscard]] virtual auto ShutdownWrite()
            -> Net::awaitable<ControlResult> = 0;

        /**
         * @brief 获取连接绑定的执行域。
         * @return 发起该流成员操作的执行器。
         */
        [[nodiscard]] virtual auto Executor() const
            -> Net::any_io_executor = 0;

        /**
         * @brief 尝试同步非阻塞读取一批字节，免去就绪路径的协程帧分配。
         * @param[out] Buffer 借用的可写缓冲。
         * @return 同步取得数据、EOF 或错误时返回结果；需异步等待时返回 std::nullopt。
         */
        [[nodiscard]] virtual auto TryReadSomeSync(std::span<std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>
        {
            static_cast<void>(Buffer);
            return std::nullopt;
        }

        /**
         * @brief 尝试同步非阻塞写入一批字节，免去就绪路径的协程帧分配。
         * @param Buffer 借用的只读缓冲。
         * @return 同步取得写入进度或错误时返回结果；需异步等待时返回 std::nullopt。
         */
        [[nodiscard]] virtual auto TryWriteSomeSync(std::span<const std::byte> Buffer) noexcept
            -> std::optional<Prism::IoResult>
        {
            static_cast<void>(Buffer);
            return std::nullopt;
        }
    };
} // namespace Prism::Transport
