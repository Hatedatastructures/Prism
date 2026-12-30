/**
 * @file StreamCatalog.hpp
 * @brief 注册会话上的 stream catalog 查询和重置 owner。
 */
#pragma once

#include <Prism/Contracts/Plane/StreamCatalog.hpp>
#include <Prism/Runtime/Session/Registry/Storage.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <memory>
#include <utility>

namespace Prism::Runtime::Detail
{
    /**
     * @brief 通过已注册 SessionControl 查询和重置 Mux stream。
     * @details 操作须匹配完整的父任务身份。
     */
    class Catalog final
    {
        /** @brief 共享会话登记状态类型。 */
        using State = SessionRegistryState;
        /** @brief 登记记录访问与发布状态辅助类型。 */
        using Storage = ::Prism::Runtime::Detail::Storage;

    public:
        /**
         * @brief 绑定要查询的会话登记状态。
         * @param StateValue 共享的注册表状态，查询时必须有效。
         */
        explicit Catalog(std::shared_ptr<State> StateValue) : State_(std::move(StateValue))
        {
        }

        /**
         * @brief 按完整父身份复制真实 protocol stream 描述。
         * @param Identity 包含父会话、worker、代次和 stream 的身份。
         * @return 返回 stream 快照及状态；父身份不匹配时为 NotFound，能力不可用时为 CapabilityUnavailable。
         */
        [[nodiscard]] auto Find(const Prism::Contract::Ingress::StreamIdentity& Identity) const noexcept
            -> Prism::Contract::Ingress::StreamCatalogLookup;

        /**
         * @brief 按完整父身份分页枚举该会话的实际活动 stream。
         * @param Request 父身份、游标和分页请求。
         * @return 返回页面及状态；父身份不匹配时为 NotFound，能力不可用时为 CapabilityUnavailable。
         */
        [[nodiscard]] auto List(const Prism::Contract::Ingress::StreamListRequest& Request) const
            -> Prism::Contract::Ingress::StreamCatalogPage;

        /**
         * @brief 校验完整父身份后取消单一 stream 并等待 child retirement。
         * @param Request 按值接收的 stream、子任务和父任务身份重置请求。
         * @return 等待退休成功返回空结果；身份无效、对象不可用或重置失败时返回错误。
         * @note 调用时复制注册表状态的共享句柄，后续等待不借用本 catalog 对象。
         */
        [[nodiscard]] auto ResetAndDrain(Prism::Contract::Ingress::StreamResetRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return RunReset(State_, std::move(Request));
        }

    private:
        /**
         * @brief 保活登记状态并执行单个 stream 的重置与排空。
         * @param StateValue 按值持有至协程结束的非空注册表状态。
         * @param Request 按值接收的完整父子身份重置请求。
         * @return 等待退休成功返回空结果；身份校验或重置失败时返回错误。
         */
        [[nodiscard]] static auto RunReset(std::shared_ptr<State> StateValue,
            Prism::Contract::Ingress::StreamResetRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 与会话注册表共享的状态。 */
        std::shared_ptr<State> State_;
    };
} // namespace Prism::Runtime::Detail
