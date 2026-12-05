/** @file IoAdapter.hpp @brief 明确选定普通 IoCarrier 的有主字节流。 */
#pragma once

#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <memory>

namespace Prism::Transport
{
    /**
     * @brief 将选定的普通载体提供为字节流。
     * @details 适配器共享持有载体。
     * @note 成员在载体 executor 的串行域上调用；调用方保持适配器至操作结束。
     *       创建者在操作退栈后负责关闭并排空载体。
     */
    class IoAdapter final : public ByteStream
    {
    public:
        /**
         * @brief 使用非空载体创建适配器。
         * @param Owner 共享持有的载体；为空时抛出参数异常。
         */
        explicit IoAdapter(SharedIoCarrier Owner);

        /**
         * @brief 从载体读取部分字节。
         * @param Buffer 借用的接收缓冲；保持有效至等待结束。
         * @return 等待读取结果，交付已读字节数及可能同时出现的错误。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 向载体写入部分字节。
         * @param Buffer 借用的输入缓冲；保持有效且不变至等待结束。
         * @return 等待写入结果，交付已写字节数及可能同时出现的错误。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 请求载体的写半关闭，保留反向读取。
         * @return 等待半关闭结果；成功表示写半关闭完成，失败时返回错误。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override;

        /**
         * @brief 查询载体的执行器。
         * @return 载体执行器的副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

    private:
        /** @brief 共享持有的底层载体。 */
        SharedIoCarrier Owner_;
    };
} // namespace Prism::Transport
