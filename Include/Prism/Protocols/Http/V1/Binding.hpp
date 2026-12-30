/**
 * @file Binding.hpp
 * @brief HTTP/1 typed factory 的 admission 与真实退休 owner。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Ingress/ProviderFailure.hpp>
#include <Prism/Contracts/Services/Auth.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Protocols/Http/V1/Ingress.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <string>
#include <string_view>

namespace Prism::Http11
{
    /**
     * @brief 从文本创建拥有型密码凭据。
     * @param Value 调用期间有效的密码文本。
     * @return 独立持有密码材料的凭据。
     */
    [[nodiscard]] auto PrepareAccountCredential(std::string_view Value)
        -> Prism::Account::Credential;

    /** @brief 创建 HTTP/1 入站绑定所需的准备材料。 */
    struct PreparedBinding final
    {
        /** @brief provider 实例标识。 */
        std::string Instance;
        /** @brief 共享认证器。 */
        Prism::SharedAuthenticator Authenticator;
        /** @brief 活动排空使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 是否要求认证；生产准备流程保持必需认证。 */
        bool RequireAuth{true};
    };

    /** @brief 唯一 HTTP/1 stream factory 与 in-flight Accept 的物理关闭 owner。 */
    class Binding final : public Prism::Contract::StreamFactory
    {
        /** @brief 保存入站工厂与关闭、排空的共享状态。 */
        struct State final
        {
            /**
             * @brief 用准备材料创建入站工厂和活动屏障。
             * @param Value 按值接收的认证与执行器材料。
             */
            explicit State(PreparedBinding Value);

            /** @brief 共享入站工厂；活动排空后清空。 */
            std::atomic<std::shared_ptr<Ingress>> Factory;
            /** @brief 跟踪在途接入活动的排空屏障。 */
            std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier;
            /** @brief 是否已封止新接入。 */
            std::atomic<bool> Closed{false};
            /** @brief 活动排空后是否已清空工厂并标记退休。 */
            std::atomic<bool> Retired{false};
            /** @brief 保留的首次排空失败。 */
            Prism::Fault::FailState DrainFailure;
        };

        /** @brief 持有一次接入活动并在析构时离开排空屏障。 */
        class AcceptActivity final
        {
        public:
            /**
             * @brief 接管已进入屏障的接入活动。
             * @param Value 按值持有的接入活动屏障。
             */
            explicit AcceptActivity(std::shared_ptr<Prism::Lifecycle::DrainFence> Value);

            /**
             * @brief 禁止复制接入活动预约。
             * @param 1 不可复制的预约。
             */
            AcceptActivity(const AcceptActivity&) = delete;

            /**
             * @brief 禁止复制赋值接入活动预约。
             * @param 1 不可复制的预约。
             * @return 此赋值操作被禁用，不返回结果。
             */
            auto operator=(const AcceptActivity&) -> AcceptActivity& = delete;

            /** @brief 归还本次接入活动的屏障预约。 */
            ~AcceptActivity();

        private:
            /** @brief 接入完成时需要离开的屏障。 */
            std::shared_ptr<Prism::Lifecycle::DrainFence> Barrier_;
        };

    public:
        /**
         * @brief 创建拥有入站工厂的绑定。
         * @param Value 已准备的实例、认证和执行器材料。
         */
        explicit Binding(PreparedBinding Value);

        /** @brief 请求封止新接入。 */
        ~Binding() override;

        /**
         * @brief 接收入站流并等待工厂完成握手。
         * @param Input 按值接收的入站载体和请求元数据。
         * @return 等待后返回接入结果；关闭期间拒绝新接入。
         * @note 已接纳的握手在返回前保持活动预约。
         * @note 调用方须使本对象存活至协程结束。
         */
        [[nodiscard]] auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> boost::asio::awaitable<Prism::Contract::AcceptOutcome> override;

        /**
         * @brief 获取协议工厂名称。
         * @return 静态字符串视图 http。
         */
        [[nodiscard]] auto Name() const
            -> std::string_view override
        {
            return "http";
        }

        /** @brief 封止新 Accept；活动请求和认证材料由 Drain 真实收束。 */
        auto Close() noexcept
            -> void;

        /**
         * @brief 查询工厂和接入活动是否已退休。
         * @return 退休标志已设置、活动为零且工厂已清空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool;

        /**
         * @brief 封止接入并等待活动中的 Accept 退栈。
         * @return 排空成功返回空结果；失败返回记录的首个排空错误。
         * @note 可再次等待同一状态；先前记录的排空错误仍会保留。
         * @note 调用方须使本对象存活至协程结束。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        /**
         * @brief 拒绝关闭后的入站载体并执行接入清理。
         * @param Input 按值接收的入站资源。
         * @return 等待拒绝结束；无效输入或拒绝过程失败时返回错误。
         */
        [[nodiscard]] static auto RejectClosed(Prism::Contract::StreamAcceptInput Input)
            -> boost::asio::awaitable<Prism::Contract::AcceptOutcome>;

        /**
         * @brief 持有绑定状态，封止并等待接入活动排空。
         * @param Value 按值持有至协程完成的绑定状态。
         * @return 等待排空；成功无值，失败返回保留的错误。
         */
        [[nodiscard]] static auto DrainState(std::shared_ptr<State> Value)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 共享持有的入站工厂和活动状态。 */
        std::shared_ptr<State> State_;
    };

    /**
     * @brief 校验认证服务和执行器并准备 HTTP/1 绑定。
     * @param Instance provider 实例标识。
     * @param Authentication 提供认证器、凭据和代际的服务。
     * @param Executor 绑定活动使用的执行器。
     * @return 校验成功返回准备材料，否则返回 provider 错误。
     */
    [[nodiscard]] auto PrepareProviderBinding(std::string Instance,
        Prism::Contract::AuthServices Authentication, boost::asio::any_io_executor Executor)
        -> std::expected<PreparedBinding, Prism::Contract::ProviderFailure>;

    /**
     * @brief 根据准备材料创建 HTTP/1 绑定。
     * @param Prepared 按值移交的准备材料。
     * @return 新建绑定的共享指针。
     */
    [[nodiscard]] auto BindProvider(PreparedBinding Prepared)
        -> std::shared_ptr<Binding>;
} // namespace Prism::Http11
