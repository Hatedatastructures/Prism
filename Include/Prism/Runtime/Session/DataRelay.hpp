/**
 * @file DataRelay.hpp
 * @brief typed data-plane、认证、拨号与双向中继 owner
 * @details 接入后按协议交付的类型执行。
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include <Prism/Foundation/Fault/Failure.hpp>

namespace Prism::Runtime
{

    namespace Net = boost::asio;
    struct RunContext;

    /**
     * @class DataRelay
     * @brief Session typed data-plane 执行 owner
     */
    class DataRelay final
    {
    public:
        /**
         * @brief 执行 mux、datagram 或 stream 数据面
         * @param Run 借用的已完成 admission 的会话上下文，须保持至协程结束。
         * @return 数据面执行结束后的 typed failure；code-only 内部服务在本层显式投影。
         * @note 返回不保证所有原执行域资源已物理退休。
         */
        [[nodiscard]] static auto Run(RunContext& Run)
            -> Net::awaitable<Prism::Fault::Failure>;

    private:
        /** @brief 执行已接纳的复用根并请求关闭。
         * @param Run 借用的会话上下文，须保持至协程结束；持有当前会话和复用根。
         * @return 根运行的失败或缺少依赖、会话时的错误；运行结束后已请求根关闭。
         * @note 此处不等待根的物理排空。
         */
        [[nodiscard]] static auto RunMux(RunContext& Run)
            -> Net::awaitable<Prism::Fault::Failure>;

        /** @brief 执行已接纳的数据报会话并请求关闭。
         * @param Run 借用的会话上下文，须保持至协程结束；持有数据报 owner。
         * @return 数据报运行的失败或缺少会话时的错误；运行结束后已请求关闭。
         * @note 此处不等待数据报 owner 的物理排空。
         */
        [[nodiscard]] static auto RunDatagram(RunContext& Run)
            -> Net::awaitable<Prism::Fault::Failure>;

        /**
         * @brief 拨号并移交给 Net 完成回复、转发与关闭。
         * @param Run 借用的会话上下文，须保持至协程结束；持有接入端和会话退休登记。
         * @return 入站或服务缺失时为 BadGateway，退休槽不可用时为 Blocked；否则返回中继交付的首因。
         * @note 中继可能保留尚待退休的原执行域 owner，相关资源须保活至真实回执。
         */
        [[nodiscard]] static auto RunStream(RunContext& Run)
            -> Net::awaitable<Prism::Fault::Failure>;
    };

} // namespace Prism::Runtime
