/** @file IoResult.hpp @brief 流 I/O 已完成字节及独立失败事实。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>

#include <cstddef>

namespace Prism
{
    /**
     * @brief 一次流读写完成时的纯值结果。
     * @details 完成字节数和失败可同时存在。
     * @note 调用方先处理已完成字节，再处理失败；零字节成功不代表 EOF。
     *       缓冲由发起者保留至操作完成；取消、半关闭和最终关闭由载体 owner 负责。
     */
    struct IoResult final
    {
        /** @brief 本次操作实际完成的字节数。 */
        std::size_t Bytes{0};
        /** @brief 同次完成的领域错误及原生错误。 */
        Prism::Fault::Failure Failure{};
    };
} // namespace Prism
