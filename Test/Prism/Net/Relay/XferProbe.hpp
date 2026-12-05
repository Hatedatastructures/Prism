/** @file XferProbe.hpp @brief 中继首次下行和流量事件观察器。 */
#pragma once

#include <Prism/Contract/Services/FirstXfer.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstddef>
#include <expected>

namespace
{
    namespace Net = boost::asio;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 通知首次下行传输；借用的通道须存活至观察者不再接收回调。 */
    class FirstDownloadSignal final : public Prism::Contract::Services::FirstXfer
    {
    public:
        /**
         * @brief 绑定接收下行信号的通道。
         * @param Ready 借用的通道；须存活至观察者不再接收回调。
         */
        explicit FirstDownloadSignal(Signal& Ready) noexcept : Ready_(Ready)
        {
        }

        /**
         * @brief 在下行方向收到首次转发通知时尝试发送信号。
         * @param Direction 转发方向；1 表示下行，其他值不发送。
         * @note 通道发送失败不另行报告。
         */
        auto OnFirstTransfer(const std::size_t Direction) noexcept
            -> void override
        {
            if (Direction == 1U)
                (void)Ready_.try_send(boost::system::error_code{});
        }

    private:
        /** @brief 借用的测试信号通道。 */
        Signal& Ready_;
    };
    /** @brief 记录测试流量事件并标记固定容量溢出。 */
    class RecordingTrafficSink final : public Prism::Foundation::FlowSink
    {
    public:
        /**
         * @brief 保存流量事件；容量满时记录溢出。
         * @param Event 按值接收的流量事件。
         */
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override
        {
            if (Count_ < Events_.size())
                Events_[Count_++] = Event;
            else
                Overflowed_ = true;
        }

        /**
         * @brief 为测试提供立即成功的退休回执。
         * @param 1 被忽略的退休请求。
         * @return 等待后立即返回成功值；此夹具不执行额外退休操作。
         */
        auto Retire(Prism::Foundation::TrafficRetirement)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 查询已保存事件数。
         * @return 已保存的事件数量，最多为 16。
         */
        [[nodiscard]] auto Count() const noexcept
            -> std::size_t
        {
            return Count_;
        }

        /**
         * @brief 借用指定槽中的事件。
         * @param Index 从零开始的事件槽位，须小于 Count。
         * @return 指向本观察器内部事件的只读引用；观察器销毁时失效。
         */
        [[nodiscard]] auto Event(const std::size_t Index) const noexcept
            -> const Prism::Foundation::TrafficEvent&
        {
            return Events_[Index];
        }

        /**
         * @brief 检查事件是否超出固定容量。
         * @return 曾在容量已满时收到事件则为 true，否则为 false。
         */
        [[nodiscard]] auto Overflowed() const noexcept
            -> bool
        {
            return Overflowed_;
        }

    private:
        /** @brief 按接收次序保存的固定容量事件槽。 */
        std::array<Prism::Foundation::TrafficEvent, 16> Events_{};
        /** @brief 已保存的事件数。 */
        std::size_t Count_{0};
        /** @brief 是否曾因容量已满而丢弃事件。 */
        bool Overflowed_{false};
    };
} // namespace
