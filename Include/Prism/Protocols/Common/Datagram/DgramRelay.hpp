/**
 * @file DgramRelay.hpp
 * @brief Trojan/Vmess 共用的类型化数据报会话前门。
 */
#pragma once

#include <Prism/Contract/Ingress/Datagram/DgramSess.hpp>
#include <Prism/Protocols/Common/Datagram/Relay/Contract.hpp>
#include <Prism/Protocols/Common/Datagram/DgramRet.hpp>

#include <memory>
#include <expected>
#include <utility>

namespace Prism::Protocols
{
    /**
     * @brief 将协议数据报 wire 与配置交给会话状态。
     * @tparam Wire 协议数据报收发适配类型。
     * @details 运行和退休由共享状态持有。
     */
    template <class Wire>
    class DgramRelay : public Prism::Contract::DgramSess
    {
    public:
        /** @brief 数据报服务和观察配置。 */
        using Options = DatagramRelayOptions;

        /**
         * @brief 创建数据报中继状态。
         * @param Value 按值持有的协议收发适配器。
         * @param Configuration 按值持有的中继配置。
         */
        DgramRelay(Wire Value, Options Configuration)
            : State_(std::make_shared<DgramRet<Wire>>(
                  std::move(Value), std::move(Configuration)))
        {
        }

        /**
         * @brief 禁止复制中继的运行和退休状态。
         * @param 1 不可复制的中继。
         */
        DgramRelay(const DgramRelay&) = delete;

        /**
         * @brief 禁止复制赋值中继的运行和退休状态。
         * @param 1 不可复制的中继。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const DgramRelay&)
            -> DgramRelay& = delete;

        /**
         * @brief 启动唯一数据报运行任务。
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
            -> std::shared_ptr<Prism::Contract::CarrAct> override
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
        std::shared_ptr<DgramRet<Wire>> State_;
    };
}
