/**
 * @file Relay.hpp
 * @brief Trojan/Vmess 共用的类型化包会话前门。
 */
#pragma once

#include <Prism/Contracts/Packet/Session.hpp>
#include <Prism/Protocols/Common/Packet/Relay/Contract.hpp>
#include <Prism/Protocols/Common/Packet/Retirement/Owner.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Protocols
{
    /**
     * @brief 将协议包 wire 与配置交给会话状态。
     * @tparam Wire 协议包收发适配类型。
     * @details 运行和退休由共享状态持有。
     */
    template <class Wire>
    class DatagramRelay : public Prism::Contract::DatagramSession
    {
    public:
        /** @brief 包服务和观察配置。 */
        using Options = DatagramRelayOptions;

        /**
         * @brief 创建包中继状态。
         * @param Value 按值持有的协议收发适配器。
         * @param Configuration 按值持有的中继配置。
         */
        DatagramRelay(Wire Value, Options Configuration)
            : State_(std::make_shared<DatagramRetire<Wire>>(std::move(Value), std::move(Configuration)))
        {
        }

        /**
         * @brief 禁止复制中继的运行和退休状态。
         * @param 1 不可复制的中继。
         */
        DatagramRelay(const DatagramRelay&) = delete;

        /**
         * @brief 禁止复制赋值中继的运行和退休状态。
         * @param 1 不可复制的中继。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const DatagramRelay&) -> DatagramRelay& = delete;

        /**
         * @brief 启动唯一包运行任务。
         * @return 等待运行结束；成功返回空值，重复运行或失败时返回错误。
         * @details 最终退休通过 Activity 的 Drain 等待。
         */
        [[nodiscard]] auto Run()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return State_->Run();
        }

        /**
         * @brief 获取运行和载体退休的生命周期能力。
         * @return 与中继状态共享的活动对象。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return State_;
        }

        /** @brief 请求取消挂起操作，不等待取消完成。 */
        auto Cancel() noexcept
            -> void override
        {
            State_->Cancel();
        }

        /** @brief 请求最终关闭；实际释放只由 State 的 drain owner 确认。 */
        auto Close() noexcept
            -> void override
        {
            State_->Close();
        }

    private:
        /** @brief 共享持有运行、关闭和退休状态。 */
        std::shared_ptr<DatagramRetire<Wire>> State_;
    };
} // namespace Prism::Protocols
