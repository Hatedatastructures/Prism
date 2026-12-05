/**
 * @file GrpcDriver.hpp
 * @brief gRPC stream HTTP/2 读写驱动的启动与完成所有者。
 * @details 驱动投递前登记，协程退栈后归还计数。
 */
#pragma once

#include <Prism/Contract/Io/IoResult.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Gun/Detail/GrpcPipe.hpp>
#include <Prism/Contract/Ingress/InboundAdm.hpp>

#include <boost/asio/co_spawn.hpp>

#include <exception>
#include <cstddef>
#include <memory>
#include <span>
#include <utility>

namespace Prism::Gun::Grpc::Detail
{
    /** @brief gRPC carrier 一次底层 HTTP/2 读取窗口及其 typed completion。 */
    struct GrpcReadCompletion final
    {
        /** @brief 本次读取使用的借用缓冲。 */
        std::span<const std::byte> Buffer;
        /** @brief 读取的字节数和底层结果。 */
        Prism::IoResult Result{};
    };

    /**
     * @brief 一次 gRPC HTTP/2 输入步骤的继续/终态与关联失败。
     * @details 已交付的字节先于底层终态处理。
     */
    struct GrpcReadStep final
    {
        /** @brief 是否停止读取驱动。 */
        bool Terminal{false};
        /** @brief 驱动停止时的失败原因。 */
        Prism::Fault::Failure Failure{};
        /** @brief 是否由本次底层读取的失败导致终止。 */
        bool LowerTerminal{false};
    };

    /**
     * @brief 处理底层读取结果并判断是否停止驱动。
     * @param Session 接收已读字节的 HTTP/2 会话。
     * @param Completion 本次读取的缓冲和结果，调用期间借用。
     * @return 驱动是否终止及其失败原因。
     */
    [[nodiscard]] auto ProcessGrpcReadCompletion(Prism::Http2::Session& Session,
        const GrpcReadCompletion& Completion)
        -> GrpcReadStep;

    /**
     * @class GrpcDriver
     * @brief 唯一持有并启动 gRPC stream 的双向帧驱动。
     */
    struct GrpcDriver final
    {
        /**
         * @brief 启动唯一读驱动，并登记其真实协程寿命。
         * @param Owner 本次调用借用的非空管道；启动成功后由完成回调保活。
         */
        static auto StartRead(const std::shared_ptr<GrpcPipe> &Owner)
            -> void;

        /**
         * @brief 启动唯一写驱动，并登记其真实协程寿命。
         * @param Owner 本次调用借用的非空管道；启动成功后由完成回调保活。
         */
        static auto StartWrite(const std::shared_ptr<GrpcPipe> &Owner)
            -> void;

    private:
        /**
         * @brief 处理驱动协程异常并归还活动登记。
         * @param Owner 接收失败并持有活动登记的非空管道。
         * @param Exception 驱动异常；正常结束时为空。
         * @param ReadDriver 是否为读驱动；读驱动异常且已就绪、未关闭时终止写入并请求关闭下层。
         */
        static auto Complete(
            const std::shared_ptr<GrpcPipe> &Owner,
            std::exception_ptr Exception, bool ReadDriver) noexcept
            -> void;
    };
} // namespace Prism::Gun::Grpc::Detail
