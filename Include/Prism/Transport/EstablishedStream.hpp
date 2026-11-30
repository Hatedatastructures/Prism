/** @file EstablishedStream.hpp @brief 已建立连接的有序预读与数据面组合。 */
#pragma once

#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <memory>
#include <vector>

namespace Prism::Transport
{
    /**
     * @brief 组合已选定的数据面和按层排序的预读快照。
     * @details 构造转移流与快照的所有权；流必须非空，并由调用方在构造前完成独占移交。
     *          ReadSome 先按层交付预读，终态保持粘滞；每方向最多一项操作，buffer 借用到完成。
     *          取消由调用协程传递，写半关闭只委托底层且不影响读。流析构不代表异步操作已退栈，
     *          唯一连接 owner 必须先等待读写 drain，再销毁本对象并执行底层最终关闭。
     *          全部成员在底层流的 executor 串行域调用，本类不建立新的 strand。
     */
    class EstablishedStream final : public IByteStream
    {
    public:
        EstablishedStream(std::unique_ptr<IByteStream> Stream, std::vector<TcpReadSegment> Segments);
        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override;
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override;

    private:
        std::unique_ptr<IByteStream> Stream_;
        std::vector<TcpReadSegment> Segments_;
        std::size_t SegmentIndex_{0};
        std::size_t PrefixOffset_{0};
    };
}
