/** @file TrafficErr.hpp @brief QUIC 生命周期测试的 traffic 退休失败替身。 */
#pragma once

#include <Prism/Infra/Support/FlowSink.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <cstddef>
#include <expected>

namespace Prism::Testing::QuicLifecycle
{
    namespace Net = boost::asio;

    /** @brief 记录退休调用并返回超时的测试流量接收器。 */
    class TrafficErr final : public Prism::Foundation::FlowSink
    {
    public:
        /**
         * @brief 忽略测试流量事件。
         * @param 1 不保存的流量事件。
         */
        auto Report(Prism::Foundation::TrafficEvent) noexcept
            -> void override
        {
        }

        /**
         * @brief 记录退休调用并返回超时。
         * @param 1 不保存的退休输入。
         * @return 等待结束后返回 Timeout。
         */
        auto Retire(Prism::Foundation::TrafficRetirement)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            RetireCalls_.fetch_add(1);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
        }

        /**
         * @brief 查询退休调用次数。
         * @return 已执行的退休调用数。
         */
        [[nodiscard]] auto RetireCalls() const noexcept
            -> std::size_t
        {
            return RetireCalls_;
        }

    private:
        /** @brief 退休调用的累计次数。 */
        std::atomic<std::size_t> RetireCalls_{0};
    };
} // namespace Prism::Testing::QuicLifecycle
