/**
 * @file WireWriter.hpp
 * @brief XHTTP Split 服务端 TLS frame 写入 owner。
 */
#pragma once

#include <Prism/Protocols/Xhttp/Detail/SessShared.hpp>
#include <Prism/Transport/Encrypted.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <system_error>

namespace Prism::Xhttp::Detail
{
    /** @brief 将拆分模式服务端的 HTTP/2 字节写入 TLS 载体。 */
    struct SplitServerWireWriter final
    {
        /** @brief 写入时锁定的 TLS 载体弱引用。 */
        std::weak_ptr<Prism::Transport::Encrypted> Encrypted;

        /**
         * @brief 写入完整的 HTTP/2 字节序列。
         * @param Data 借用的字节序列，保持有效且不变至操作完成。
         * @return 等待写入结束；成功无值，载体失效或写入失败时返回错误。
         */
        [[nodiscard]] auto operator()(std::span<const std::byte> Data) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return Run(Encrypted, Data);
        }

        /**
         * @brief 锁定载体并写入完整的 HTTP/2 字节序列。
         * @param Encrypted 待锁定的 TLS 载体弱引用。
         * @param Data 借用的字节序列，保持有效且不变至操作完成。
         * @return 等待写入结束；成功无值，载体失效或写入失败时返回错误。
         */
        [[nodiscard]] static auto Run(std::weak_ptr<Prism::Transport::Encrypted> Encrypted,
                                      std::span<const std::byte> Data)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };
} // namespace Prism::Xhttp::Detail
