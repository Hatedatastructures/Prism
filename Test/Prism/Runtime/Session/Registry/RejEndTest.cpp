/** @file RejEndTest.cpp @brief 验证拒绝的数据报准入及活动排空。 */
#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Contracts/Packet/Session.hpp>
#include <Prism/Contracts/Plane/DataPlane.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Protocols/Common/ProtocolAction.hpp>
#include <Prism/Runtime/Control/ConnectionDrain.hpp>
#include <Prism/Runtime/Network/ActiveTransport.hpp>
#include <Prism/Runtime/Network/TransportDomain.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <thread>
#include <utility>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    using Failure = Prism::Fault::Failure;

    /** @brief 测试关闭和完成通知使用的通道类型。 */
    using ByteChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /**
     * @brief 创建单槽通知通道。
     * @param Executor 按值接收的通道执行器。
     * @return 新建通知通道的共享句柄。
     */
    auto MakeReleaseChannel(Net::any_io_executor Executor)
        -> std::shared_ptr<ByteChannel>
    {
        return std::make_shared<ByteChannel>(std::move(Executor), 1);
    }

    /** @brief 仅用于验证 Store 拒绝 Executor 与真实 Activity 不一致的 carrier。 */

    /** @brief 为拒绝的数据报测试协调协议活动和入站载体排空。 */
    class RejectedDatagramActivity final : public Prism::Contract::TransportAction
    {
    public:
        /**
         * @brief 持有入站流及其活动，并创建协议运行活动。
         * @param Inbound 按值接收的非空入站内存流。
         */
        explicit RejectedDatagramActivity(std::shared_ptr<Prism::MemStream> Inbound)
            : Inbound_(std::move(Inbound)),
              RunActivity_(std::make_shared<Prism::Protocols::ProtocolAction>(Inbound_->Executor())),
              InboundActivity_(Inbound_->Activity())
        {
        }

        /**
         * @brief 尝试预约一次协议运行活动。
         * @return 协议活动返回的预约或失败。
         */
        [[nodiscard]] auto TryBegin()
            -> std::expected<Prism::Protocols::ProtocolAction::Reservation, Failure>
        {
            return RunActivity_->TryBegin();
        }

        /** @brief 封止协议运行活动的新预约。 */
        auto Seal() noexcept
            -> void override
        {
            RunActivity_->Seal();
        }

        /**
         * @brief 获取协议运行活动的执行器。
         * @return 协议活动的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return RunActivity_->Executor();
        }

        /**
         * @brief 查询协议活动和入站流是否均已退休。
         * @return 协议活动已退休、入站已关闭且入站活动已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return RunActivity_->IsRetired() && !Inbound_->IsOpen() && InboundActivity_ &&
                InboundActivity_->IsRetired();
        }

        /**
         * @brief 先排空协议活动，再关闭入站流并排空其活动。
         * @return 任一步失败返回对应错误；入站活动未退休返回 Blocked，否则返回成功。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            const auto RunDrained = co_await RunActivity_->Drain();
            if (!RunDrained)
                co_return std::unexpected(RunDrained.error());
            const auto Closed = Inbound_->Close();
            if (!Closed)
                co_return std::unexpected(Closed.error());
            InboundActivity_->Seal();
            const auto CarrierDrained = co_await InboundActivity_->Drain();
            if (!CarrierDrained)
                co_return std::unexpected(CarrierDrained.error());
            if (!InboundActivity_->IsRetired())
                co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
            co_return std::expected<void, Failure>{};
        }

    private:
        /** @brief 共享持有的入站内存流。 */
        std::shared_ptr<Prism::MemStream> Inbound_;
        /** @brief 跟踪协议运行预约的活动对象。 */
        std::shared_ptr<Prism::Protocols::ProtocolAction> RunActivity_;
        /** @brief 入站载体的活动对象。 */
        std::shared_ptr<Prism::Contract::TransportAction> InboundActivity_;
    };

    /** @brief 验证拒绝的数据报根只 Cancel/Close/Drain，不进入 Run。 */
    class RejectedDatagramProbe final : public Prism::Contract::DatagramSession
    {
    public:
        /**
         * @brief 创建拒绝数据报会话的活动和关闭通知。
         * @param Inbound 按值接收的入站内存流。
         * @param Closed 按值持有的关闭通知通道。
         */
        RejectedDatagramProbe(std::shared_ptr<Prism::MemStream> Inbound, std::shared_ptr<ByteChannel> Closed)
            : Activity_(std::make_shared<RejectedDatagramActivity>(std::move(Inbound))),
              Closed_(std::move(Closed))
        {
        }

        /**
         * @brief 记录测试桩被意外运行。
         * @return 设置运行标志后立即返回成功。
         */
        auto Run()
            -> Net::awaitable<std::expected<void, Failure>> override
        {
            RunCalled = true;
            co_return std::expected<void, Failure>{};
        }

        /**
         * @brief 获取测试数据报会话的活动对象。
         * @return 共享持有的组合活动句柄。
         */
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /** @brief 记录取消并封止协议活动预约。 */
        auto Cancel() noexcept
            -> void override
        {
            CancelCalled = true;
            Activity_->Seal();
        }

        /** @brief 记录关闭、封止协议活动并尝试发送关闭通知。 */
        auto Close() noexcept
            -> void override
        {
            CloseCalled = true;
            Activity_->Seal();
            (void)Closed_->try_send(boost::system::error_code{});
        }

        /** @brief Run 是否被调用。 */
        bool RunCalled{false};
        /** @brief Cancel 是否被调用。 */
        bool CancelCalled{false};
        /** @brief Close 是否被调用。 */
        bool CloseCalled{false};

        /**
         * @brief 尝试预约测试会话的协议活动。
         * @return 活动对象返回的预约或失败。
         */
        [[nodiscard]] auto TryBegin()
            -> std::expected<Prism::Protocols::ProtocolAction::Reservation, Failure>
        {
            return Activity_->TryBegin();
        }

        /** @brief 共享持有的协议和入站活动状态。 */
        std::shared_ptr<RejectedDatagramActivity> Activity_;

    private:
        /** @brief 接收关闭通知的共享通道。 */
        std::shared_ptr<ByteChannel> Closed_;
    };

    /** @brief 持有拒绝数据报排空测试的载体、会话和通知状态。 */
    struct RejectedDatagramState final
    {
        /** @brief 客户端内存流。 */
        std::shared_ptr<Prism::MemStream> Client;
        /** @brief 入站内存流。 */
        std::shared_ptr<Prism::MemStream> Inbound;
        /** @brief 被拒绝的数据报会话测试桩。 */
        std::shared_ptr<RejectedDatagramProbe> Datagram;
        /** @brief 接收会话关闭通知的通道。 */
        std::shared_ptr<ByteChannel> Closed;
        /** @brief 接收准入任务结束通知的通道。 */
        std::shared_ptr<ByteChannel> Finished;
        /** @brief 观察活动连接数的账户运行时。 */
        std::shared_ptr<Prism::Account::AccountRuntime> Runtime;
        /** @brief 用于阻塞协议活动排空的预约。 */
        std::optional<Prism::Protocols::ProtocolAction::Reservation> Reservation;
        /** @brief 待准入的数据报数据面。 */
        Prism::Contract::ProtocolDataPlane Plane;
        /** @brief 接纳操作的结果；尚未完成时为空。 */
        std::optional<Prism::Contract::AcceptOutcome> Outcome;
        /** @brief 关闭通知时的活动连接数。 */
        std::uint32_t ActiveDuringDrain{0};
        /** @brief 准入任务结束后的活动连接数。 */
        std::uint32_t ActiveAfterDrain{0};
        /** @brief 是否成功保留协议活动预约。 */
        bool ReservationReady{false};
        /** @brief 关闭通知时入站流是否仍打开。 */
        bool InboundOpenDuringDrain{false};
        /** @brief 准入任务结束后入站流是否仍打开。 */
        bool InboundOpenAfterDrain{true};
        /** @brief 准入调用结束后原数据面是否仍持有账户租约。 */
        bool PlaneLeaseHeldAfterAdmission{false};
        /** @brief 准入调用后是否取得关闭资源 owner。 */
        bool AdmissionOwnerFound{false};
        /** @brief 准入调用后 owner 是否报告退休。 */
        bool AdmissionRetiredAfterDrain{false};
        /** @brief 准入调用后 owner 是否报告执行域不可投递。 */
        bool AdmissionDispatchUnavailableAfterDrain{false};
        /** @brief 准入任务结束后会话活动是否退休。 */
        bool SessionActivityRetiredAfterDrain{false};
        /** @brief 准入任务结束后入站活动是否退休。 */
        bool InboundActivityRetiredAfterDrain{false};
    };

    /**
     * @brief 准备并尝试接纳数据报，记录结果和 owner 状态。
     * @param State 按值持有的共享场景状态。
     * @return 准备失败或接纳结束后尝试发送完成通知。
     */
    auto RunRejectedDatagram(std::shared_ptr<RejectedDatagramState> State)
        -> Net::awaitable<void>
    {
        auto Prepared = co_await Prism::Contract::InboundAdmission::Prepare(State->Inbound);
        if (!Prepared)
        {
            (void)State->Closed->try_send(boost::system::error_code{});
        }
        else
        {
            auto Admission = std::move(*Prepared);
            State->Outcome = co_await Admission.Admit(std::move(State->Plane));
            State->PlaneLeaseHeldAfterAdmission = static_cast<bool>(State->Plane.AccountLease);
            const auto Owner =
                std::dynamic_pointer_cast<Prism::Executor::ClosingResource>(Admission.RootCreateOwner());
            State->AdmissionOwnerFound = static_cast<bool>(Owner);
            State->AdmissionRetiredAfterDrain = Owner && Owner->IsRetired();
            State->AdmissionDispatchUnavailableAfterDrain = Owner && Owner->IsDispatchUnavailable();
        }
        (void)State->Finished->try_send(boost::system::error_code{});
    }

    /**
     * @brief 构造账户租约与阻塞预约，观察拒绝准入前后的排空。
     * @param Io 借用的事件循环，须保持至协程和派发任务结束。
     * @param State 按值持有的共享场景状态。
     * @return 账户准备失败时提前完成；否则等待关闭通知、释放预约并等待准入任务通知。
     */
    auto RunRejectedDatagramAdmission(Net::io_context& Io, std::shared_ptr<RejectedDatagramState> State)
        -> Net::awaitable<void>
    {
        auto [Client, Inbound] = Prism::MakeMemoryPair(Io.get_executor());
        State->Client = std::make_shared<Prism::MemStream>(std::move(Client));
        State->Inbound = std::make_shared<Prism::MemStream>(std::move(Inbound));
        State->Closed = MakeReleaseChannel(Io.get_executor());
        State->Finished = MakeReleaseChannel(Io.get_executor());
        State->Datagram = std::make_shared<RejectedDatagramProbe>(State->Inbound, State->Closed);

        auto Directory =
            Prism::Testing::ProviderAccount(Prism::Account::Credential::Password("rejected-datagram"),
                Prism::AccountId{7112}, {.MaxConnections = 1});
        const auto Record = Directory->Store->FindById(Prism::AccountId{7112});
        if (!Record)
            co_return;
        State->Runtime = Record->Runtime();
        auto AuthResult = Directory->Authenticator->Authenticate(Prism::AuthenticationRequest{.AccountId = {},
            .Identity = {},
            .Credential = Prism::Account::CredentialView::Password("rejected-datagram"),
            .Rate = {}});
        if (!AuthResult || !*AuthResult)
            co_return;

        State->Plane.ProtocolAuthenticated = true;
        State->Plane.AccountLease = std::move(*AuthResult);
        State->Plane.Root = Prism::Contract::DatagramDataPlane{State->Inbound, State->Datagram};
        auto Reservation = State->Datagram->TryBegin();
        if (Reservation)
        {
            State->ReservationReady = true;
            State->Reservation.emplace(std::move(*Reservation));
        }

        Net::co_spawn(Io, RunRejectedDatagram(State), Net::detached);
        boost::system::error_code Error;
        co_await State->Closed->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        State->ActiveDuringDrain = State->Runtime->ActiveConnections();
        State->InboundOpenDuringDrain = State->Inbound->IsOpen();
        if (State->Reservation)
        {
            State->Reservation->Complete();
            State->Reservation.reset();
        }
        Error.clear();
        co_await State->Finished->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        State->ActiveAfterDrain = State->Runtime->ActiveConnections();
        State->InboundOpenAfterDrain = State->Inbound->IsOpen();
        State->SessionActivityRetiredAfterDrain = State->Datagram->Activity_->IsRetired();
        const auto InboundActivity = State->Inbound->Activity();
        State->InboundActivityRetiredAfterDrain = InboundActivity && InboundActivity->IsRetired();
    }

    TEST(ActiveTransports, RejectedDatagramDrainsWithoutRunAndRetainsLease)
    {
        Net::io_context Io;
        auto State = std::make_shared<RejectedDatagramState>();
        Prism::Testing::RunCoro(Io, RunRejectedDatagramAdmission(Io, State));

        ASSERT_TRUE(State->ReservationReady);
        EXPECT_TRUE(State->Datagram->CancelCalled);
        EXPECT_TRUE(State->Datagram->CloseCalled);
        EXPECT_FALSE(State->Datagram->RunCalled);
        EXPECT_EQ(State->ActiveDuringDrain, 1U);
        EXPECT_TRUE(State->InboundOpenDuringDrain);
        ASSERT_TRUE(State->Outcome);
        ASSERT_FALSE(*State->Outcome);
        EXPECT_EQ(State->Outcome->error().Code, Prism::Fault::Code::AuthFailed);
        EXPECT_FALSE(State->Outcome->error().Native);
        EXPECT_FALSE(State->PlaneLeaseHeldAfterAdmission);
        EXPECT_TRUE(State->AdmissionOwnerFound);
        EXPECT_TRUE(State->AdmissionRetiredAfterDrain);
        EXPECT_FALSE(State->AdmissionDispatchUnavailableAfterDrain);
        EXPECT_TRUE(State->SessionActivityRetiredAfterDrain);
        EXPECT_TRUE(State->InboundActivityRetiredAfterDrain);
        EXPECT_EQ(State->ActiveAfterDrain, 0U);
        EXPECT_FALSE(State->InboundOpenAfterDrain);
    }

} // namespace
