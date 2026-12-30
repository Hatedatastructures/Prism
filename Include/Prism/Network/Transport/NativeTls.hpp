/**
 * @file NativeTls.hpp
 * @brief 原生 TLS 升级请求与结果契约。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <chrono>
#include <memory>

namespace Prism::Transport
{
    /** @brief 原生 TLS 识别和升级的结果。 */
    struct NativeTlsResult final
    {
        /** @brief 操作失败或关闭请求失败的原因；未记录失败时为成功值。 */
        Fault::Failure Failure;
        /** @brief 可继续使用的载体；未取得时为空。 */
        SharedIoTransport Transport;
        /** @brief 是否已进入 TLS 升级分支；置位不保证握手已经下发。 */
        bool Attempted{false};
    };

    /** @brief 原生 TLS 识别和升级的输入。 */
    struct NativeTlsRequest final
    {
        /** @brief 按值持有的入站载体；为空时返回参数错误。 */
        SharedIoTransport Inbound;
        /** @brief 共享的 TLS 上下文；为空时直接返回原载体。 */
        std::shared_ptr<Net::ssl::context> Context;
        /** @brief 前缀读取与握手共用的相对期限；非正值报告超时。 */
        std::chrono::steady_clock::duration Timeout{Encrypted::DefaultHandshakeTimeout};
        /** @brief 预读和加密载体使用的字节池；启用识别时不能为空。 */
        std::shared_ptr<Memory::BytePool> Bytes;
    };

    /**
     * @brief 识别 TLS 前缀并按需执行原生握手。
     * @param Request 按值持有载体、上下文及字节池，直至移交或失败处理。
     * @return 等待识别和握手处理结束，返回载体、失败原因及升级分支状态。
     * @details 前缀读取与握手共享同一绝对期限。
     * @note 识别为非 TLS 时保留预读前缀及其终态；失败路径可能请求关闭载体。
     *       关闭受理不代表底层活动已退休，关闭失败会覆盖原失败原因。
     *       调用方须保活 TLS 上下文至返回的加密载体销毁。
     */
    [[nodiscard]] auto UpgradeNativeTls(NativeTlsRequest Request)
        -> Net::awaitable<NativeTlsResult>;
} // namespace Prism::Transport
