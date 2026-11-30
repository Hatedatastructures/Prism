/** @file EstablishedActivation.hpp @brief 已认证载体的一次性数据面移交。 */
#pragma once
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Transmission.hpp>
#include <expected>
#include <memory>

namespace Prism::Transport
{
    /**
     * @brief 在载体原 executor 选择已建立连接的数据面并保留有序前缀。
     * @details Root 按值保活；TLS 路径封止透明层、等待旧操作退栈并单向激活。
     *          失败关闭 Root，不恢复任何已封止的 facade。调用方拥有返回的流，须在双向
     *          I/O 退出后销毁并关闭、排空 Root；写半关闭及取消由选定数据面交付。
     */
    class EstablishedActivation final
    {
    public:
        [[nodiscard]] static auto Select(SharedTransmission Root)
            -> Net::awaitable<std::expected<std::shared_ptr<IByteStream>, Fault::Failure>>;
    private:
        [[nodiscard]] static auto SelectOnExecutor(SharedTransmission Root)
            -> Net::awaitable<std::expected<std::shared_ptr<IByteStream>, Fault::Failure>>;
    };
}
