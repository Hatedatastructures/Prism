/** @file IByteStream.hpp @brief 连接数据面使用的有序字节流契约。 */
#pragma once

#include <Prism/Contract/Io/IoResult.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <span>

namespace Prism::Transport
{
    namespace Net = boost::asio;

    /**
     * @brief 由唯一连接 owner 持有的数据流；每个方向最多一项 I/O。
     * @details ReadSome 和 WriteSome 的 span 由调用者拥有，借用到对应 awaitable 完成；
     *          实现不得在完成后保存 span，也不得在真实底层操作退出前返回。IoResult 同时保留
     *          已完成字节和 Failure；EOF、Canceled 与 Native cause 各自保留。
     *          取消源由连接生命周期提供，操作在其 coroutine 的 cancellation slot 上接收取消，
     *          取消后仍需等待真实 I/O 退栈。ShutdownWrite 只关闭写方向，读方向继续。
     *          流的唯一 owner 在两方向泵与实际 I/O drain 后销毁流并最终关闭底层资源。
     *          Executor 在连接建立时绑定到一个 worker；所有成员在该执行域串行发起，
     *          不因数据块跨线程派发。
     */
    class IByteStream
    {
    public:
        using ControlResult = std::expected<void, Prism::Fault::Failure>;

        virtual ~IByteStream() = default;
        [[nodiscard]] virtual auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> = 0;
        [[nodiscard]] virtual auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> = 0;
        [[nodiscard]] virtual auto ShutdownWrite() -> Net::awaitable<ControlResult> = 0;
        [[nodiscard]] virtual auto Executor() const -> Net::any_io_executor = 0;
    };
} // namespace Prism::Transport
