/**
 * @file MuxRoot.cpp
 * @brief 覆盖 provider 票据向 Runtime 交接 mux root session 的契约。
 */
#include <Prism/Protocols/Common/Provider/Root.hpp>

#include <gtest/gtest.h>

namespace Prism::Testing
{
    namespace Net = boost::asio;

    /** @brief 模拟接入测试使用的多路复用会话。 */
    class MuxSessionStub final : public Prism::Contract::MuxSession
    {
    public:
        [[nodiscard]] auto Activity() const
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return {};
        }

        [[nodiscard]] auto Run(Prism::Contract::MuxRootRequest)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        auto Cancel() noexcept
            -> void override
        {
        }

        auto Close() noexcept
            -> void override
        {
        }
    };

    /** @brief 模拟提供者多路复用根的接入和退休状态。 */
    class ProviderMuxRootStateStub final : public Prism::Protocols::ProviderRoot
    {
    public:
        [[nodiscard]] auto SessionAttached() const noexcept
            -> bool
        {
            return SessionAttached_;
        }

    protected:
        auto OnMuxRootSessionAttached() noexcept
            -> void override
        {
            SessionAttached_ = true;
        }

        auto RetainMuxRootTicket() noexcept
            -> void override
        {
        }

    private:
        bool SessionAttached_{false};
    };

    TEST(ProviderMuxRootState, AttachedSessionIsReturnedWithThePendingPlane)
    {
        auto Owner = std::make_shared<ProviderMuxRootStateStub>();
        ASSERT_TRUE(Owner->ClaimMuxRootCreate());

        Prism::Contract::ProtocolDataPlane Pending;
        Pending.Root = Prism::Contract::MuxRootDataPlane{};
        Owner->AttachMuxRootPlane(std::move(Pending));

        const auto Session = std::make_shared<MuxSessionStub>();
        Owner->AttachMuxRootSession(Session);
        const auto Published = Owner->TakeMuxRootPlane();
        const auto* Mux = Published.Mux();

        ASSERT_NE(Mux, nullptr);
        EXPECT_EQ(Mux->Session, Session);
        EXPECT_TRUE(Owner->SessionAttached());
    }
} // namespace Prism::Testing
