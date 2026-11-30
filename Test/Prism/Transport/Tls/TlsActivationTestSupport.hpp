/** @file TlsActivationTestSupport.hpp @brief 低层 TLS 测试的单向封止入口。 */
#pragma once
#include <Prism/Transport/TlsStream.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <memory>
#include <utility>

namespace Prism::Transport::Detail
{
    struct TlsActivationTestAccess final
    {
        [[nodiscard]] static auto Activate(std::shared_ptr<TlsStream> Stream, std::shared_ptr<Reliable> Leaf)
            -> boost::asio::awaitable<std::unique_ptr<IByteStream>>
        {
            auto Result = co_await Stream->ActivateSealedDataPlane(std::move(Leaf));
            if (!Result) co_return nullptr;
            co_return std::move(*Result);
        }
    };
}
