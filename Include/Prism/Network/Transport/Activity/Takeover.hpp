/**
 * @file Takeover.hpp
 * @brief 已认证载体的一次性数据面移交。
 */
#pragma once
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

#include <expected>
#include <memory>

namespace Prism::Transport
{
    /**
     * @brief 在载体原执行域选择已建立连接的数据面。
     * @details TLS 移交保留透明层的有序前缀。
     */
    class Takeover final
    {
    public:
        /**
         * @brief 选择普通载体适配或激活 TLS 数据面。
         * @param Root 按值保活的根载体；为空时返回参数错误。
         * @return 等待选择完成；成功返回字节流，失败时返回原因并请求关闭非空根载体。
         * @details TLS 路径封止透明层并等待旧操作退栈。
         * @note 失败不恢复已封止的 facade；关闭请求不代表资源已退休。
         *       调用方须在双向 I/O 退出后销毁返回的流，并负责关闭、排空 Root。
         */
        [[nodiscard]] static auto Select(SharedIoTransport Root)
            -> Net::awaitable<std::expected<std::shared_ptr<ByteStream>, Fault::Failure>>;

    private:
        /**
         * @brief 在根载体执行域选择普通适配器或移交 TLS 数据面。
         * @param Root 非空的根载体；协程按值保活其共享句柄。
         * @return 等待选择完成；成功返回字节流，移交或激活失败时返回原因。
         */
        [[nodiscard]] static auto SelectOnExecutor(SharedIoTransport Root)
            -> Net::awaitable<std::expected<std::shared_ptr<ByteStream>, Fault::Failure>>;
    };
} // namespace Prism::Transport
