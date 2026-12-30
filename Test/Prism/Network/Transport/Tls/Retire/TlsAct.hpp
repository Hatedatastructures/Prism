/**
 * @file TlsAct.hpp
 * @brief 低层 TLS 测试的单向封止入口。
 */
#pragma once
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <memory>
#include <utility>

namespace Prism::Transport::Detail
{
    /** @brief 为测试提供 TLS 数据面的单向激活入口。 */
    struct TlsAct final
    {
        /**
         * @brief 封止相关活动并尝试激活 TLS 字节流数据面。
         * @param Stream 共享持有的 TLS 流；不能为空。
         * @param Leaf 按值接收的可靠载体；为空时激活失败。
         * @return 等待激活结束；成功时返回字节流，预期失败时返回空指针。
         * @note 激活错误转换为空指针，异常由协程传播。
         */
        [[nodiscard]] static auto Activate(std::shared_ptr<TlsStream> Stream, std::shared_ptr<Reliable> Leaf)
            -> boost::asio::awaitable<std::unique_ptr<ByteStream>>
        {
            auto Result = co_await Stream->ActivateSealedDataPlane(std::move(Leaf));
            if (!Result)
                co_return nullptr;
            co_return std::move(*Result);
        }
    };
} // namespace Prism::Transport::Detail
