/**
 * @file H2Read.hpp
 * @brief XHTTP HTTP/2 已完成读取的字节消费边界。
 * @details 消费字节后再处理同次读取的终态。
 */

#pragma once

#include <Prism/Contract/Io/IoResult.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http2/Session.hpp>

#include <cstddef>
#include <span>

namespace Prism::Xhttp::Detail
{

    /** @brief HTTP/2 读取字节消费后的结果。 */
    struct Http2ReadStep final
    {
        /** @brief 解析失败或读取终态；继续读取时为成功值。 */
        Prism::Fault::Failure Failure{};
        /** @brief 是否因读取终态或零字节而停止本次读取循环。 */
        bool ReadTerminal{false};
    };

    /**
     * @brief 根据读取终态通知 HTTP/2 输出写失败。
     * @tparam Transport 接收终态或错误通知的传输类型。
     * @param Owner 接收通知的传输。
     * @param Read 同次读取消费后的结果。
     * @param Failure HTTP/2 输出写入失败原因。
     * @details EOF 时保留已接收的数据。
     */
    template <typename Transport>
    auto NotifyHttp2OutputFailure(Transport& Owner, const Http2ReadStep& Read,
                                  const Prism::Fault::Failure Failure)
        -> void
    {
        if (Read.ReadTerminal && Read.Failure.Code == Prism::Fault::Code::Eof)
        {
            Owner.NotifyReadTerminal(Failure);
            return;
        }
        Owner.NotifyError(Prism::Fault::ToNative(Failure));
    }

    /**
     * @brief 消费 HTTP/2 读取完成中的已交付字节并返回终态。
     * @param Session 持有 HTTP/2 解析状态的会话。
     * @param Buffer 与读取结果对应的缓冲区。
     * @param Read 同次读取的已交付字节数和终态。
     * @return 越界或解析错误优先返回；无读取错误且零字节时返回 WouldBlock。
     */
    [[nodiscard]] auto ProcessHttp2ReadCompletion(Prism::Http2::Session& Session,
                                                  std::span<const std::byte> Buffer,
                                                  const Prism::IoResult& Read)
        -> Http2ReadStep;

} // namespace Prism::Xhttp::Detail
