/** @file StreamFact.hpp @brief 按正式接入合同注入测试行为。 */
#pragma once
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Protocols/Common/ProtocolAction.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <expected>
#include <functional>
#include <memory>
#include <utility>

namespace Prism::Testing
{
    /** @brief 通过回调驱动并跟踪活动的测试 mux 根会话。 */
    class MuxSession final : public Prism::Contract::MuxSession
    {
    public:
        /** @brief 模拟根会话运行并交付结果的异步回调类型。 */
        using RunFn = std::function<boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>(
            Prism::Contract::MuxRootRequest)>;

        /**
         * @brief 创建使用注入回调的 mux 根会话替身。
         * @param Transport 回调期间保持共享所有权的传输载体。
         * @param Function 处理根请求并交付异步结果的回调。
         */
        MuxSession(Prism::SharedIoTransport Transport, RunFn Function)
            : Transport_(std::move(Transport)), Function_(std::move(Function)),
              Activity_(std::make_shared<Prism::Protocols::ProtocolAction>(Transport_->Executor()))
        {
        }

        /**
         * @brief 预约活动并异步运行根会话回调。
         * @param Request 交给注入回调的根会话请求。
         * @return 预约失败时返回活动错误；否则返回回调完成结果。
         * @note 回调异常随协程传播。
         */
        auto Run(Prism::Contract::MuxRootRequest Request)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            auto Reservation = Activity_->TryBegin();
            if (!Reservation)
                co_return std::unexpected(Reservation.error());
            const auto Result = co_await Function_(std::move(Request));
            Reservation->Complete();
            co_return Result;
        }

        /**
         * @brief 取得跟踪本会话运行活动的共享状态。
         * @return 与本会话共用的活动控制对象。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 查询替身报告的退休状态。
         * @return 始终返回 false；该替身不报告根会话退休。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 封存活动并请求取消传输。
         * @note 取消失败或抛异常时阻止活动排空。
         */
        auto Cancel() noexcept
            -> void override
        {
            Activity_->Seal();
            try
            {
                if (!Transport_->Cancel())
                    Activity_->Block();
            }
            catch (...)
            {
                Activity_->Block();
            }
        }

        /**
         * @brief 封存活动并依次请求取消和关闭传输。
         * @note 任一控制失败或抛异常时阻止活动排空。
         */
        auto Close() noexcept
            -> void override
        {
            Activity_->Seal();
            try
            {
                const auto Canceled = Transport_->Cancel();
                const auto Closed = Transport_->Close();
                if (!Canceled || !Closed)
                    Activity_->Block();
            }
            catch (...)
            {
                Activity_->Block();
            }
        }

        /**
         * @brief 等待本会话已预约活动排空。
         * @return 活动排空后的结果；失败时交付对应故障。
         */
        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return Activity_->Drain();
        }

    private:
        /** @brief 由本替身保活并执行 I/O 的传输载体。 */
        Prism::SharedIoTransport Transport_;
        /** @brief 异步处理根会话请求的注入回调。 */
        RunFn Function_;
        /** @brief 由运行、取消、关闭和排空共用的活动状态。 */
        std::shared_ptr<Prism::Protocols::ProtocolAction> Activity_;
    };

    /** @brief 通过注入回调构造测试流出站连接。 */
    class StreamEgress final : public Prism::Contract::StreamEgress
    {
    public:
        /** @brief 接收拨号目标并异步交付传输载体或故障的回调类型。 */
        using ConnectFn = std::function<boost::asio::awaitable<
            std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>(Prism::Network::Target)>;

        /**
         * @brief 创建使用注入回调的流出站替身。
         * @param Function 处理目标并交付拨号结果的回调。
         */
        explicit StreamEgress(ConnectFn Function) : Function_(std::move(Function))
        {
        }

        /**
         * @brief 将拨号目标交给注入回调。
         * @param Target 按值交给回调的主机和端口。
         * @return 回调完成后交付传输载体或连接故障。
         */
        auto Connect(Prism::Network::Target Target)
            -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> override
        {
            return Function_(std::move(Target));
        }

    private:
        /** @brief 为每次拨号生成异步结果的回调。 */
        ConnectFn Function_;
    };

    /** @brief 仅供不运行 root 的认证测试显式注入拒绝拨号能力，生产不依赖此设施。 */
    /**
     * @brief 创建始终拒绝拨号的测试流出站。
     * @return 每次连接均以 NotSupported 结束的出站对象。
     */
    inline auto UnavailableEgress()
        -> std::shared_ptr<Prism::Contract::StreamEgress>
    {
        return std::make_shared<StreamEgress>(
            [](Prism::Network::Target)
                -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
            { co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported}); });
    }

    /** @brief 最多运行一次测试回调的数据报会话替身。 */
    class DatagramSession final : public Prism::Contract::DatagramSession
    {
    public:
        /** @brief 模拟数据报会话运行并交付结果的异步回调类型。 */
        using RunFn = std::function<boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>()>;

        /**
         * @brief 创建使用注入回调的数据报会话替身。
         * @param Transport 回调期间保持共享所有权的传输载体。
         * @param Function 运行数据报会话并交付异步结果的回调。
         */
        DatagramSession(Prism::SharedIoTransport Transport, RunFn Function)
            : Transport_(std::move(Transport)), Function_(std::move(Function)),
              Activity_(std::make_shared<Prism::Protocols::ProtocolAction>(Transport_->Executor()))
        {
        }

        /**
         * @brief 认领运行机会并执行数据报回调。
         * @return 成功认领后交付活动预约失败或回调结果；已被认领时返回 InvalidArgument。
         * @note 活动预约失败也会消耗运行机会；回调异常随协程传播。
         */
        auto Run()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (RunStarted_.exchange(true, std::memory_order_acq_rel))
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            auto Reservation = Activity_->TryBegin();
            if (!Reservation)
                co_return std::unexpected(Reservation.error());
            const auto Result = co_await Function_();
            Reservation->Complete();
            co_return Result;
        }

        /**
         * @brief 取得跟踪会话活动的共享状态。
         * @return 与本会话共用的活动控制对象。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 封存活动并请求取消传输。
         * @note 取消失败或抛异常时阻止活动排空。
         */
        auto Cancel() noexcept
            -> void override
        {
            Activity_->Seal();
            try
            {
                if (!Transport_->Cancel())
                    Activity_->Block();
            }
            catch (...)
            {
                Activity_->Block();
            }
        }

        /**
         * @brief 封存活动并依次请求取消和关闭传输。
         * @note 任一控制失败或抛异常时阻止活动排空。
         */
        auto Close() noexcept
            -> void override
        {
            Activity_->Seal();
            try
            {
                const auto Canceled = Transport_->Cancel();
                const auto Closed = Transport_->Close();
                if (!Canceled || !Closed)
                    Activity_->Block();
            }
            catch (...)
            {
                Activity_->Block();
            }
        }

    private:
        /** @brief 由本替身保活并运行数据报回调的传输载体。 */
        Prism::SharedIoTransport Transport_;
        /** @brief 单次运行时调用的注入回调。 */
        RunFn Function_;
        /** @brief 由运行、取消和关闭共用的活动状态。 */
        std::shared_ptr<Prism::Protocols::ProtocolAction> Activity_;
        /** @brief 是否已由任一次 Run 认领唯一运行机会。 */
        std::atomic<bool> RunStarted_{false};
    };

    /** @brief 通过注入回调构造测试入站数据面。 */
    class StreamFact final : public Prism::Contract::StreamFactory
    {
    public:
        /** @brief 接收流请求并异步交付接受结果的回调类型。 */
        using AcceptFn = std::function<boost::asio::awaitable<Prism::Contract::AcceptOutcome>(
            Prism::Contract::StreamAcceptInput)>;

        /**
         * @brief 创建使用注入回调的测试入站工厂。
         * @param Function 接收流输入并生成接受结果的回调。
         */
        explicit StreamFact(AcceptFn Function) : Function_(std::move(Function))
        {
        }

        /**
         * @brief 将流输入交给注入回调。
         * @param Input 按值交给回调的入站流及其元数据。
         * @return 回调完成后交付的入站接受结果。
         */
        auto Accept(Prism::Contract::StreamAcceptInput Input)
            -> boost::asio::awaitable<Prism::Contract::AcceptOutcome> override
        {
            return Function_(std::move(Input));
        }

        /**
         * @brief 返回此测试工厂的固定名称。
         * @return 指向静态字符串字面量的视图，进程内持续有效。
         */
        auto Name() const
            -> std::string_view override
        {
            return "test";
        }

    private:
        /** @brief 处理每次入站请求的注入回调。 */
        AcceptFn Function_;
    };
} // namespace Prism::Testing
