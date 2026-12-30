/**
 * @file Result.hpp
 * @brief 流与包 I/O 传输字节及独立失败结果。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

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

namespace Prism::Contract::Io
{
    /**
     * @brief 协议包的载荷、帧传输字节与失败结果。
     * @details 本值不拥有缓冲区或执行 I/O。
     * @note 空载荷不能用来推断 EOF，应检查 Failure。
     *       取消、半关闭和最终关闭由协议连接 owner 负责。
     */
    struct PacketResult final
    {
        /** @brief 完整交付或消费的载荷字节数；失败时为零。 */
        std::size_t PayloadBytes{0};
        /** @brief 本次帧实际传输的字节数，包括协议帧头和认证字节；失败时也可能非零。 */
        std::size_t WireBytes{0};
        /** @brief 失败的领域类别及原生错误。 */
        Prism::Fault::Failure Failure{};

        /**
         * @brief 检查包操作是否成功。
         * @return 没有领域或原生错误时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Succeeded() const noexcept
            -> bool
        {
            return Failure.Succeeded();
        }

        /**
         * @brief 检查包操作是否失败。
         * @return 存在领域或原生错误时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Failed() const noexcept
            -> bool
        {
            return Failure.Failed();
        }
    };
} // namespace Prism::Contract::Io
