/**
 * @file AdmitHelp.hpp
 * @brief TUIC admission 测试共享认证、传输和账户租约 fixture。
 */
#pragma once

#include <Prism/Account/Account.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/IoBridge.hpp>
#include <Prism/Protocols/Proxy/Tuic/Admission.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <TestSupport/Prism/Provider/QuicStreamAct.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "../AdmitClose/ScriptIo.hpp"
#include "AdmitBase.hpp"
#include "AssocHelp.hpp"

namespace
{
    /** @brief 装配 TUIC 准入测试所需的账户和服务。 */
    class AdmissionHarness final
    {
    public:
        /**
         * @brief 创建账户、认证器和测试执行器。
         * @param Io 驱动测试协程且须保持有效的事件循环。
         */
        explicit AdmissionHarness(Net::io_context& Io) : Io_(Io)
        {
            Accounts_ = Prism::Testing::ProviderAccount(Prism::Account::Credential::Password(StaticPassword),
                Prism::AccountId(42), {.MaxConnections = 8, .MaxStreams = 8});
            Record_ = Accounts_->Store->FindById(Prism::AccountId(42));
            EXPECT_TRUE(Record_);
            Authenticator_ = std::make_shared<CountingAuthenticator>(Accounts_->Credentials);
        }

        /**
         * @brief 补齐默认服务并创建 admission owner。
         * @param Services 请求使用的服务；缺失字段使用测试默认值。
         * @param MaxPendingBidiStreams 最大待处理双向流数。
         */
        auto Install(Prism::Tuic::AdmissionServices Services = {}, std::size_t MaxPendingBidiStreams = 8U)
            -> void
        {
            const auto Executor = Io_.get_executor();
            if (!Services.Dial)
            {
                Services.Dial = [Executor](Prism::Tuic::DialRequest)
                    -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
                { co_return Prism::SharedIoTransport{std::make_shared<ScriptIo>(Executor)}; };
            }
            if (!Services.RelayStream)
            {
                Services.RelayStream = [](Prism::Tuic::StreamRelayRequest)
                    -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
                { co_return std::expected<void, Prism::Fault::Failure>{}; };
            }
            if (!Services.Associations)
                Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(
                    std::make_shared<Prism::Testing::TuicAssociation::Probe>());

            auto Options = BaseOptions();
            Options.MaxPendingBidiStreams = MaxPendingBidiStreams;
            auto AdmissionResult = Prism::Tuic::ConnAdmit::Create(std::move(Options), std::move(Services));
            if (!AdmissionResult)
                throw std::system_error(Prism::Fault::ToNative(AdmissionResult.error()));
            Admission_ = std::move(*AdmissionResult);
        }

        /**
         * @brief 构造绑定当前执行器、账户和 metadata 的基础选项。
         * @return 可移交给 Create 的选项。
         */
        [[nodiscard]] auto BaseOptions()
            -> Prism::Tuic::AdmissionOptions
        {
            return Prism::Tuic::AdmissionOptions{.Executor = Io_.get_executor(),
                .Uuid = TestUuid,
                .ExporterContext = std::string(ExporterContext),
                .Credential = std::make_shared<const Prism::Account::Credential>(
                    Prism::Account::Credential::Password(StaticPassword)),
                .AuthenticatorOwner = Authenticator_,
                .MaxPendingBidiStreams = 8U,
                .CloseOwner = [this] { return CloseOwnerReceipt(); },
                .Metadata = Metadata_};
        }

        /**
         * @brief 设置后续创建的 admission metadata。
         * @param Metadata 按值移交的请求元数据。
         */
        auto SetMetadata(Prism::Contract::RequestMetadata Metadata)
            -> void
        {
            Metadata_ = std::move(Metadata);
        }

        /**
         * @brief 执行一次可配置的关闭 owner 回执。
         * @return 按剩余失败计划返回错误，否则返回成功。
         */
        [[nodiscard]] auto CloseOwnerReceipt()
            -> std::expected<void, Prism::Fault::Failure>
        {
            ++CloseOwnerCalls_;
            if (CloseOwnerObserver_)
                CloseOwnerObserver_();
            if (CloseOwnerFailuresRemaining_ != 0U)
            {
                --CloseOwnerFailuresRemaining_;
                return std::unexpected(CloseOwnerFailure_);
            }
            return {};
        }

        /**
         * @brief 让下一次关闭回执失败。
         * @param Failure 要返回的失败。
         */
        auto RejectNextCloseOwner(Prism::Fault::Failure Failure)
            -> void
        {
            RejectCloseOwner(1U, Failure);
        }

        /**
         * @brief 让指定次数的关闭回执失败。
         * @param Attempts 失败次数。
         * @param Failure 每次返回的失败。
         */
        auto RejectCloseOwner(const std::size_t Attempts, Prism::Fault::Failure Failure)
            -> void
        {
            CloseOwnerFailure_ = Failure;
            CloseOwnerFailuresRemaining_ = Attempts;
        }

        /**
         * @brief 设置排空后期望的关闭回执次数。
         * @param Count 期望次数。
         */
        auto SetExpectedCloseOwnerCalls(const std::size_t Count) noexcept
            -> void
        {
            ExpectedCloseOwnerCalls_ = Count;
        }

        /**
         * @brief 设置每次关闭回执执行前调用的观察回调。
         * @param Observer 按值移交的回调。
         */
        auto SetCloseOwnerObserver(std::function<void()> Observer)
            -> void
        {
            CloseOwnerObserver_ = std::move(Observer);
        }

        /**
         * @brief 借用当前 admission owner。
         * @return 共享 owner 的常量引用。
         */
        [[nodiscard]] auto Admission() const
            -> const std::shared_ptr<Prism::Tuic::ConnAdmit>&
        {
            return Admission_;
        }

        /**
         * @brief 提交认证流并核对同步受理结果；不表示事件已处理。
         * @param Provider 按值移交的 provider。
         */
        auto SubmitUnidirectional(Prism::Quic::SharedStreamProvider Provider)
            -> void
        {
            ExpectInputAccepted(Admission_->OnUnidirectional(std::move(Provider)), "authentication stream");
        }

        /**
         * @brief 提交 TLS exporter 并核对同步受理结果；不表示事件已处理。
         * @param Exporter 按值移交的 exporter。
         */
        auto SubmitExporter(Prism::Tuic::KeyingMaterialExporter Exporter)
            -> void
        {
            ExpectInputAccepted(Admission_->OnExporter(std::move(Exporter)), "TLS exporter");
        }

        /**
         * @brief 提交 bidi stream 并核对同步受理结果；不表示事件已处理。
         * @param Provider 按值移交的 provider。
         */
        auto SubmitBidirectional(Prism::Quic::SharedStreamProvider Provider)
            -> void
        {
            ExpectInputAccepted(Admission_->OnBidirectional(std::move(Provider)), "bidi stream");
        }

        /**
         * @brief 提交 datagram provider 并核对同步受理结果；不表示事件已处理。
         * @param Provider 按值移交的 provider。
         */
        auto SubmitDatagram(Prism::Quic::SharedDatagramProvider Provider)
            -> void
        {
            ExpectInputAccepted(Admission_->OnDatagram(std::move(Provider)), "datagram provider");
        }

        /**
         * @brief 借用认证观察器。
         * @return 共享认证器引用的借用视图。
         */
        [[nodiscard]] auto Authenticator() const
            -> const std::shared_ptr<CountingAuthenticator>&
        {
            return Authenticator_;
        }

        /**
         * @brief 借用账户记录。
         * @return 共享账户记录引用的借用视图。
         */
        [[nodiscard]] auto Record() const
            -> const std::shared_ptr<const Prism::Account::AccountBinding>&
        {
            return Record_;
        }

        /**
         * @brief 查询关闭 owner 的回执次数。
         * @return 已执行的回执数。
         */
        [[nodiscard]] auto CloseOwnerCalls() const noexcept
            -> std::size_t
        {
            return CloseOwnerCalls_;
        }

        /**
         * @brief 移出当前 admission owner。
         * @return 调用前的 owner；可为空。
         */
        [[nodiscard]] auto TakeAdmission()
            -> std::shared_ptr<Prism::Tuic::ConnAdmit>
        {
            return std::exchange(Admission_, {});
        }

        /**
         * @brief 通知关闭、驱动回调并等待 admission 与账户资源排空。
         * @note 验证关闭回执次数以及账户连接和流计数归零。
         */
        auto CloseAndDrain()
            -> void
        {
            if (!Admission_)
            {
                return;
            }

            // 驱动关闭通知及已取消的子操作完成回调。
            Io_.restart();
            Admission_->OnClosed();
            Io_.run();
            bool DrainCompleted = !Admission_;
            bool DrainThrew = false;
            std::optional<Prism::Fault::Failure> DrainFailure;
            Io_.restart();
            Net::co_spawn(Io_, Admission_->Drain(),
                [&DrainCompleted, &DrainThrew, &DrainFailure](std::exception_ptr Error,
                    std::expected<void, Prism::Fault::Failure> Result)
                {
                    DrainThrew = static_cast<bool>(Error);
                    if (!Error && !Result)
                        DrainFailure = Result.error();
                    DrainCompleted = !Error;
                });
            Io_.run();
            EXPECT_FALSE(DrainThrew);
            EXPECT_TRUE(DrainCompleted);
            ASSERT_FALSE(DrainFailure) << "Drain code=" << static_cast<int>(DrainFailure->Code)
                                       << " native=" << DrainFailure->Native.value()
                                       << " category=" << DrainFailure->Native.category().name();
            EXPECT_EQ(CloseOwnerCalls_, ExpectedCloseOwnerCalls_);
            EXPECT_EQ(Record_->Runtime()->ActiveConnections(), 0U);
            EXPECT_EQ(Record_->Runtime()->ActiveStreams(), 0U);

            Admission_.reset();
            Io_.restart();
            Io_.run();
        }

    private:
        /**
         * @brief 失败时打印事件提交边界的领域码与原生 cause。
         * @param Result 事件提交结果。
         * @param Operation 用于失败信息的操作名称。
         */
        static auto ExpectInputAccepted(std::expected<void, Prism::Fault::Failure> Result,
            std::string_view Operation)
            -> void
        {
            if (Result)
                return;
            ADD_FAILURE() << Operation << " rejected: code=" << static_cast<int>(Result.error().Code)
                          << " native=" << Result.error().Native.value()
                          << " category=" << Result.error().Native.category().name();
        }

        /** @brief fixture 使用的 borrowed 事件循环。 */
        Net::io_context& Io_;
        /** @brief 被观察的测试账户记录。 */
        std::shared_ptr<const Prism::Account::AccountBinding> Record_{};
        /** @brief 创建测试账户记录的目录 owner。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Accounts_{};
        /** @brief 凭据识别和认证观察器。 */
        std::shared_ptr<CountingAuthenticator> Authenticator_{};
        /** @brief 已执行的关闭 owner 回执次数。 */
        std::size_t CloseOwnerCalls_{0};
        /** @brief 排空后期望的关闭 owner 回执次数。 */
        std::size_t ExpectedCloseOwnerCalls_{1U};
        /** @brief 仍需注入的关闭 owner 失败次数。 */
        std::size_t CloseOwnerFailuresRemaining_{0U};
        /** @brief 关闭 owner 失败使用的领域失败。 */
        Prism::Fault::Failure CloseOwnerFailure_{Prism::Fault::Code::Blocked};
        /** @brief 每次关闭 owner 回执前调用的一次性观察器。 */
        std::function<void()> CloseOwnerObserver_{};
        /** @brief 后续创建 admission 时使用的请求元数据。 */
        Prism::Contract::RequestMetadata Metadata_{};
        /** @brief 当前 admission owner。 */
        std::shared_ptr<Prism::Tuic::ConnAdmit> Admission_{};
    };
} // namespace
