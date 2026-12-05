/** @file TrafficSig.hpp @brief SS2022 网关测试的流量完成通知。 */
#pragma once

#include <gtest/gtest.h>

#include <array>

#include <atomic>

#include <chrono>

#include <cstddef>

#include <cstdint>

#include <deque>

#include <exception>

#include <latch>

#include <memory>

#include <span>

#include <stdexcept>

#include <string>

#include <string_view>

#include <thread>

#include <utility>

#include <vector>

#include <TestSupport/Prism/ProvBind.hpp>

#include <TestSupport/Prism/Account/Admission.hpp>

#include <TestSupport/Fixtures/RunHelp.hpp>

#include <Prism/Boundary/Datagram/Listener.hpp>

#include <Prism/Boundary/Datagram/Classifier.hpp>

#include <Prism/Contract/Services/Datagram/DgramAssoc.hpp>

#include <Prism/Net/Datagram/AssocFact.hpp>

#include <Prism/Net/Dns/Resolver.hpp>

#include <Prism/Protocols/Shadowsocks2022/Detail/AdmitBatch.hpp>

#include <boost/asio/io_context.hpp>

#include <boost/asio/co_spawn.hpp>

#include <boost/asio/experimental/channel.hpp>

#include <boost/asio/steady_timer.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>

#include "GateFix.hpp"


namespace Prism::Testing::Shadowsocks2022Gateway
{
    /** @brief 收到流量完成事件时通知仍存活的测试通道。 */
    class TrafficSig final : public Prism::Testing::TrafficRecorder
    {
    public:
        /** @brief 流量完成事件使用的单槽通知通道。 */
        using CompletionSignal = Net::experimental::channel<void(boost::system::error_code)>;

        /**
         * @brief 登记要接收完成通知的共享通道。
         * @param Signal 接收完成通知的共享通道。
         */
        auto Watch(const std::shared_ptr<CompletionSignal>& Signal) noexcept
            -> void
        {
            Signal_ = Signal;
        }

        /**
         * @brief 记录流量事件并在完成时通知监听通道。
         * @param Event 按值接收的流量事件。
         */
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            Prism::Testing::TrafficRecorder::Report(Event);
            if (Event.Kind != Prism::Foundation::TrafficEventKind::Completed)
            {
                return;
            }
            try
            {
                if (const auto Signal = Signal_.lock())
                {
                    (void)Signal->try_send(boost::system::error_code{});
                }
            }
            catch (...)
            {
            }
        }

    private:
        /** @brief 接收流量完成通知的弱持有通道。 */
        std::weak_ptr<CompletionSignal> Signal_;
    };
} // namespace Prism::Testing::Shadowsocks2022Gateway
