/**
 * @file Retirement.hpp
 * @brief XHTTP 集成测试 accepted carrier 的真实关闭与退栈辅助。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/this_coro.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace XhttpTest
{
    namespace Net = boost::asio;

    /**
     * @brief 关闭测试载体并等待活动排空。
     * @param Transport 按值接收的载体共享 owner，可为空。
     * @return 等待排空结束；无载体返回成功，关闭或排空失败返回错误。
     * @details 无其他错误且未退休时返回 Blocked。
     */
    [[nodiscard]] inline auto CloseAndDrainXhttp(Prism::SharedIoTransport Transport)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (!Transport)
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        Prism::Fault::Failure FirstFailure;
        const auto Closed = Transport->Close();
        if (!Closed)
            FirstFailure = Closed.error();
        const auto Activity = Transport->Activity();
        if (!Activity)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto Drained = co_await Activity->Drain();
        if (!Drained && FirstFailure.Succeeded())
            FirstFailure = Drained.error();
        if (!Activity->IsRetired() && FirstFailure.Succeeded())
            FirstFailure = {Prism::Fault::Code::Blocked};
        if (FirstFailure.Failed())
            co_return std::unexpected(FirstFailure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace XhttpTest
