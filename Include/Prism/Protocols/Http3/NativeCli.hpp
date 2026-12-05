/**
 * @file NativeCli.hpp
 * @brief 原生 QUIC 上的 HTTP/3 请求客户端能力。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <cstddef>
#include <expected>
#include <memory>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http3/Auth.hpp>
#include <Prism/Protocols/Quic/Native.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Http3
{
    namespace Net = boost::asio;

    /** @brief 原生 HTTP/3 client 的固定 executor、QUIC owner 和随机源。 */
    struct NativeClientSessionOptions final
    {
        /** @brief 驱动会话操作的执行器。 */
        Net::any_io_executor Executor{};
        /** @brief 共享持有的原生 QUIC 客户端连接。 */
        std::shared_ptr<Prism::Quic::Client> Connection{};
        /** @brief HTTP/3 需要的随机源。 */
        Prism::Quic::RandomSource Random{};
        /** @brief 接纳的并发流数量上限。 */
        std::size_t MaxConcurrentStreams{64};
    };

    namespace Detail
    {
        class CliOwner;
    }

    /**
     * @class NativeCli
     * @brief 拥有 HTTP/3 请求处理、读任务与关联 QUIC 连接的异步客户端 owner。
     * @details 析构只请求关闭，调用方须等待排空。
     * @note 调用方须保持会话对象存活，直到发起的异步操作结束。
     */
    class NativeCli final
    {
    public:
        /**
         * @brief 创建原生 HTTP/3 客户端会话。
         * @param Options 执行器、连接和并发限制等选项。
         */
        explicit NativeCli(NativeClientSessionOptions Options);

        /** @brief 请求 Close；不等待异步任务和 native 资源的物理退役。 */
        ~NativeCli() noexcept;

        /**
         * @brief 禁止复制原生客户端会话。
         * @param 1 不可复制的会话。
         */
        NativeCli(const NativeCli &) = delete;

        /**
         * @brief 禁止复制赋值原生客户端会话。
         * @param 1 不可复制的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const NativeCli &)
            -> NativeCli & = delete;

        /**
         * @brief 禁止移动构造原生客户端会话。
         * @param 1 不可移动的会话。
         */
        NativeCli(NativeCli &&) = delete;

        /**
         * @brief 禁止移动赋值原生客户端会话。
         * @param 1 不可赋值的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(NativeCli &&)
            -> NativeCli & = delete;

        /**
         * @brief 提交一个 HTTP/3 请求并返回响应头。
         * @param Request 按值接收的请求头和 FIN 语义；协程取得其所有权。
         * @return 响应头，或保留 Native 的首个协议/传输失败。
         * @note I/O 固定运行在 Options.Executor；取消或异常关闭本 client，
         *       ResponseFin 标明响应是否随头部结束。
         * @note 请求进行时并发提交返回 ResourceUnavailable；前一响应未结束时，后续请求先等待其结束。
         */
        [[nodiscard]] auto SendRequest(RequestHead Request)
            -> Net::awaitable<std::expected<ResponseHead, Prism::Fault::Failure>>;

        /**
         * @brief 打开并移交一个本端发起的 QUIC 双向 stream。
         * @return 成功时返回流 provider 的共享句柄；失败时返回完整原因。
         * @note 调用前会话须已就绪；I/O 使用本 session executor。取消/异常关闭本 client，最终连接关闭由
         *       Close 请求并由 Drain 等待 QUIC 与所有受管 stream 物理退休。
         * @note 返回的流移交给调用方，不加入此会话的受管流列表。
         */
        [[nodiscard]] auto OpenBidirectionalStream()
            -> Net::awaitable<std::expected<Prism::Quic::SharedStreamProvider,
                                            Prism::Fault::Failure>>;

        /**
         * @brief 请求封止操作并关闭关联 QUIC 连接。
         * @return 成功表示关闭命令已接管，不表示资源已退休。
         */
        [[nodiscard]] auto Close()
            -> Prism::IoCarrier::ControlResult;

        /**
         * @brief 等待任务、流和 QUIC 连接退休，并释放 HTTP/3 资源。
         * @return 退休成功返回空值；失败时返回首个错误，可能尚未退休。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询底层 QUIC 握手状态。
         * @return 连接报告握手就绪时为 true，否则为 false。
         */
        [[nodiscard]] auto HandshakeReady() const noexcept
            -> bool;

        /**
         * @brief 查询 HTTP/3 客户端是否就绪。
         * @return 协议已就绪且未关闭时为 true，否则为 false。
         */
        [[nodiscard]] auto ProtocolReady() const noexcept
            -> bool;

        /**
         * @brief 查询会话资源是否退休。
         * @return 会话已退休或没有 owner 时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

    private:
        /** @brief 共享持有的客户端会话状态。 */
        std::shared_ptr<Detail::CliOwner> Owner_;
    };
}
