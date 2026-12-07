/**
 * @file StreamSession.hpp
 * @brief 一个 Hysteria2 原始 stream 的子 owner。
 */

#pragma once

#include <Prism/Account/Auth/Lease.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Admission.hpp>
#include <Prism/Protocols/Transport/Quic/StreamLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/cancellation_signal.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace Prism::Hysteria2
{

    /** @brief 处理一个 Hysteria2 原始流的请求、转发和完成通知。 */
    class StreamSess final : public std::enable_shared_from_this<StreamSess>
    {
    public:
        /** @brief 原始流会话所需的资源和完成通知。 */
        struct Options final
        {
            /** @brief 驱动会话任务的执行器。 */
            boost::asio::any_io_executor Executor{};
            /** @brief 父会话分配的子流标识。 */
            std::uint64_t Id{0};
            /** @brief 承载入站原始流的提供者。 */
            Prism::Quic::SharedStreamProvider Provider{};
            /** @brief 认证账户标识。 */
            Prism::AccountId AccountId{};
            /** @brief 传给转发服务的身份标识。 */
            std::string Identity;
            /** @brief 本次流活动的账户租约。 */
            Prism::Account::StreamLease Lease;
            /** @brief 拨号、转发及报告服务。 */
            AdmissionServices Services;
            /** @brief 接收子流标识与结束状态的回调，不得抛出异常。 */
            std::function<void(std::uint64_t, Prism::Fault::Code)> Completed;
            /** @brief 请求来源和跟踪元数据。 */
            Prism::Contract::RequestMetadata Metadata{};
        };

        /**
         * @brief 创建原始流会话。
         * @param OptionsValue 按值移交的执行器、载体、租约和服务。
         * @return 创建成功返回会话；执行器、提供者或租约无效时返回空指针。
         */
        [[nodiscard]] static auto Create(Options OptionsValue)
            -> std::shared_ptr<StreamSess>;

        /** @brief 请求取消并关闭持有的流。 */
        ~StreamSess() noexcept;

        /**
         * @brief 禁止复制原始流会话。
         * @param 1 不可复制的会话。
         */
        StreamSess(const StreamSess&) = delete;

        /**
         * @brief 禁止复制赋值原始流会话。
         * @param 1 不可复制的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const StreamSess&) -> StreamSess& = delete;

        /**
         * @brief 启动请求处理任务；重复调用不会再次启动。
         * @note 成功提交后，任务持有会话直至完成处理。
         * @note 提交抛出异常时仍会标记为已启动。
         */
        auto Start()
            -> void;

        /** @brief 请求取消并关闭入站提供者和出站载体，不等待任务退出。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 获取子流标识。
         * @return 创建时配置的标识。
         */
        [[nodiscard]] auto Id() const noexcept
            -> std::uint64_t
        {
            return Options_.Id;
        }

    private:
        /**
         * @brief 保存原始流会话的资源和服务。
         * @param OptionsValue 按值移交的会话选项。
         */
        explicit StreamSess(Options OptionsValue);

        /**
         * @brief 处理原始流请求和转发并保存执行结果。
         * @return 等待本次请求处理结束；结果保存在会话中交给完成处理。
         */
        [[nodiscard]] auto Run()
            -> boost::asio::awaitable<void>;

        /**
         * @brief 至多一次关闭会话、归还租约并报告结果。
         * @param Status 任务完成状态；成功时使用会话保存的处理结果。
         */
        auto Complete(Prism::Fault::Code Status) noexcept
            -> void;

        /** @brief 按值持有的原始流资源、租约和服务选项。 */
        Options Options_;
        /** @brief 向会话任务传递取消的信号。 */
        std::shared_ptr<boost::asio::cancellation_signal> Cancellation_;
        /** @brief 转发时持有的出站载体。 */
        Prism::SharedIoTransport Outbound_{};
        /** @brief 是否已经执行完成处理。 */
        bool Completed_{false};
        /** @brief 是否已经尝试启动处理任务。 */
        bool Started_{false};
        /** @brief 请求和转发过程保存的结果代码。 */
        Prism::Fault::Code Result_{Prism::Fault::Code::Success};
    };

} // namespace Prism::Hysteria2
