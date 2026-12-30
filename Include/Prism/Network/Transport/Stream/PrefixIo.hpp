/**
 * @file PrefixIo.hpp
 * @brief 已建立连接的有序预读与数据面组合。
 */
#pragma once

#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>

#include <memory>
#include <vector>

namespace Prism::Transport
{
    /**
     * @brief 组合已选定的数据面和按层排序的预读快照。
     * @details 每方向至多一项 I/O，底层操作在流的执行域运行。
     * @note 读先交付预读并锁存终态。取消由调用方传入，写半关闭保留读向。
     *       连接 owner 等双向退栈后释放本对象并关闭载体。
     */
    class PrefixIo final : public ByteStream
    {
    public:
        /**
         * @brief 持有已激活端点并接管有序预读快照。
         * @param Stream 已选定的数据流；为空时抛出参数异常。
         * @param Segments 按值接管的预读字节、终态和交付时机。
         */
        PrefixIo(std::shared_ptr<ByteStream> Stream, std::vector<TcpReadSegment> Segments);

        /**
         * @brief 按顺序读取预读字节或底层流。
         * @param Buffer 借用的接收缓冲，须保持有效至协程完成。
         * @return 等待读取完成；结果包含实际字节数及可能同时交付的终态。
         * @details 预读耗尽前不读取底层流。
         */
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 向底层流写入部分字节。
         * @param Buffer 借用的输入缓冲，须保持有效且不变至协程完成。
         * @return 等待写入完成，返回实际字节数和失败原因。
         */
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;

        /**
         * @brief 半关闭底层流的写方向。
         * @return 等待半关闭完成；失败时返回原因。
         */
        [[nodiscard]] auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override;

        /**
         * @brief 获取底层流的执行域。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override;

        /**
         * @brief 预读与终态均已清空时返回底层流，供同执行域热路径跳过外层协程转发。
         * @return 尚有待交付预读或终态时返回空指针，否则返回借用的底层流指针。
         */
        [[nodiscard]] auto DirectStreamIfDrained() const noexcept
            -> ByteStream*
        {
            for (auto Index = SegmentIndex_; Index < Segments_.size(); ++Index)
            {
                const auto& Segment = Segments_[Index];
                std::size_t Offset = 0U;
                if (Index == SegmentIndex_)
                {
                    Offset = PrefixOffset_;
                }
                if (Offset < Segment.Bytes.size() || Segment.Terminal.Failed())
                    return nullptr;
            }
            return Stream_.get();
        }

        /**
         * @brief 返回底层流指针供写路径同执行域直接转发。
         * @return 借用的底层流指针。
         */
        [[nodiscard]] auto DirectWriteStream() const noexcept
            -> ByteStream*
        {
            return Stream_.get();
        }

    private:
        /** @brief 共享持有的底层数据流。 */
        std::shared_ptr<ByteStream> Stream_;
        /** @brief 尚待交付或保留终态的有序片段。 */
        std::vector<TcpReadSegment> Segments_;
        /** @brief 当前预读片段的位置。 */
        std::size_t SegmentIndex_{0};
        /** @brief 当前片段内已交付的字节数。 */
        std::size_t PrefixOffset_{0};
    };
} // namespace Prism::Transport
