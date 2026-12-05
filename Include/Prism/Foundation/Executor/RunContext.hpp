/** @file RunContext.hpp @brief 线程/进程入口唯一不可恢复异常收口。 */
#pragma once
#include <boost/asio/io_context.hpp>
#include <exception>

namespace Prism::Executor
{
    /**
     * @brief 在线程或进程入口绑定上下文并驱动 run。
     * @param Context 须由调用者保活至真实资源退出的上下文。
     * @return 首个原始异常；没有异常时返回空 exception_ptr。
     * @details 异常后未退休资源仍由关闭存储保留。
     * @note 绑定异常状态时发生的异常不在 run 的捕获范围内，会直接传播。
     */
    [[nodiscard]] auto RunContext(boost::asio::io_context& Context)
        -> std::exception_ptr;
}
