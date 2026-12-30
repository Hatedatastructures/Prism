/**
 * @file Server.hpp
 * @brief H2Mux HTTP/2 根 owner、并发准入和流实际退休。
 */
#pragma once
#include <Prism/Protocols/Multiplex/H2Mux/Stream.hpp>

#include <cstddef>
#include <expected>
#include <memory>

namespace Prism::Mux::H2Mux
{
    /**
     * @brief 管理 H2Mux 根连接及其接入流。
     * @note 调用方须保持服务器对象存活，直至成员协程结束。
     */
    class Http2Server final : public std::enable_shared_from_this<Http2Server>
    {
        friend struct Http2ServerTestAccess;

    public:
        /**
         * @brief 创建 H2Mux 服务端根连接。
         * @param Inbound 非空的入站载体，按值接收共享所有权。
         * @param MaxStreams 允许占用配额的最大流数。
         * @param DeferAccept 是否由上层完成准入后再提交成功响应。
         */
        Http2Server(Prism::SharedIoTransport Inbound, std::size_t MaxStreams, bool DeferAccept = false);

        /**
         * @brief 驱动帧循环，结束时请求关闭并尝试排空。
         * @details 零字节读复位单独保留在连接终态中。
         * @return 等待运行和关闭尝试；失败返回原因，无其他失败但尚未退休时返回 Blocked。
         */
        [[nodiscard]] auto Run()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 读取传给子流的首个连接终态，独立于资源排空回执。
         * @return 原始终态及其系统错误，尚未观察到终态时返回成功值。
         */
        [[nodiscard]] auto ConnectionTerminal() const noexcept
            -> Prism::Fault::Failure
        {
            return State_->ConnectionTerminal.Load();
        }

        /**
         * @brief 排空同一连接及其活动流。
         * @return 排空成功返回空结果，失败返回原因；退休状态须另行查询。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /**
         * @brief 查询连接是否已退休。
         * @return 已退休返回 true，否则返回 false；结果独立于历史失败。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool
        {
            return State_ && State_->Retired.load(std::memory_order_acquire);
        }

        /**
         * @brief 设置接入流使用的任务身份。
         * @param Identity 父任务身份。
         */
        auto BindIdentity(Prism::Lifecycle::TaskIdentity Identity)
            -> void
        {
            State_->Identity = Identity;
        }

    private:
        /**
         * @brief 在固定 strand 中读取 HTTP/2 frame 并保留首个传输或协议失败。
         * @return 等待帧处理结束；成功返回空值，失败返回传输或协议错误。
         */
        [[nodiscard]] auto RunLoop()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    public:
        /**
         * @brief 等待并交付下一个排队的入向流。
         * @return 返回排队流；连接关闭且队列为空，或等待失败时返回空指针。
         * @note 延迟准入模式下，上层仍须决定是否接受该流。
         * @note 超限时，延迟准入模式发送应用层拒绝，其他模式重置流。
         */
        [[nodiscard]] auto AcceptStream()
            -> Net::awaitable<std::shared_ptr<Http2Stream>>;

        /** @brief 请求在连接执行器上关闭；不等待资源退休。 */
        auto Close()
            -> void;

        /** @brief 请求关闭连接，与 Close 使用相同路径。 */
        auto Cancel()
            -> void
        {
            Close();
        }

        /**
         * @brief 获取连接的串行执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor;

    private:
        /** @brief 共享持有的 HTTP/2 连接及流管理状态。 */
        std::shared_ptr<H2State> State_;
    };
} // namespace Prism::Mux::H2Mux
