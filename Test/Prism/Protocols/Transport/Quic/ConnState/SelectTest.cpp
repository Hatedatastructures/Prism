/** @file SelectTest.cpp @brief QUIC executor 池的统一可用性选择测试。 */

#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Protocols/Common/QuicInput.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <gtest/gtest.h>

#include <memory>

namespace
{
    /** @brief 用于选择测试的不可调度关闭资源。 */
    class UnavailableClosingResource final : public Prism::Executor::ClosingResource
    {
    public:
        /** @brief 接受测试退休请求，不更改状态。 */
        auto RequestRetirement()
            -> void override
        {
        }

        /**
         * @brief 查询测试资源退休状态。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 查询测试资源是否不可调度。
         * @return 始终返回 true。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return true;
        }
    };
} // namespace

TEST(QuicOwnership, ProtocolExecutorSelectionIsStableAndFallsBack)
{
    boost::asio::io_context Io;
    const auto Control = boost::asio::any_io_executor(Io.get_executor());
    const auto First = boost::asio::any_io_executor(boost::asio::make_strand(Io));
    const auto Second = boost::asio::any_io_executor(boost::asio::make_strand(Io));

    Prism::Contract::QuicBindingServices Services;
    Services.Listener.Executor = Control;
    Services.Listener.ProtocolExecutor = Control;
    Services.AssociationExecutors = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, First}, {Prism::WorkerId{2}, Second}});

    const auto FirstPlacement =
        Prism::Protocols::PlaceQuicExecutor(Services.AssociationExecutors, Prism::SessionId{4}, Control);
    ASSERT_TRUE(FirstPlacement);
    EXPECT_EQ(FirstPlacement->Offset, 0U);
    EXPECT_EQ(FirstPlacement->WorkerId, Prism::WorkerId{1});
    EXPECT_EQ(FirstPlacement->Executor, First);

    const auto SecondPlacement =
        Prism::Protocols::PlaceQuicExecutor(Services.AssociationExecutors, Prism::SessionId{5}, Control);
    ASSERT_TRUE(SecondPlacement);
    EXPECT_EQ(SecondPlacement->Offset, 1U);
    EXPECT_EQ(SecondPlacement->WorkerId, Prism::WorkerId{2});
    EXPECT_EQ(SecondPlacement->Executor, Second);
    EXPECT_EQ(Prism::Protocols::PlaceQuicExecutor(Services.AssociationExecutors, Prism::SessionId{4}, Control)
                  ->WorkerId,
        Prism::WorkerId{1});

    Services.AssociationExecutors.reset();
    const auto Fallback =
        Prism::Protocols::PlaceQuicExecutor(Services.AssociationExecutors, Prism::SessionId{5}, Control);
    ASSERT_TRUE(Fallback);
    EXPECT_EQ(Fallback->Offset, 0U);
    EXPECT_FALSE(Fallback->WorkerId);
    EXPECT_EQ(Fallback->Executor, Control);

    Services.AssociationExecutors = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, {}}, {Prism::WorkerId{2}, Second}});
    const auto Skipped =
        Prism::Protocols::PlaceQuicExecutor(Services.AssociationExecutors, Prism::SessionId{4}, Control);
    ASSERT_TRUE(Skipped);
    EXPECT_EQ(Skipped->WorkerId, Prism::WorkerId{2});

    Services.AssociationExecutors = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, {}}, {Prism::WorkerId{2}, {}}});
    EXPECT_FALSE(
        Prism::Protocols::PlaceQuicExecutor(Services.AssociationExecutors, Prism::SessionId{5}, Control));
}

TEST(QuicOwnership, UsableSelectionSkipsStoppedSealedAndUnidentifiedSlots)
{
    boost::asio::io_context ValidIo;
    const auto Valid = boost::asio::any_io_executor(ValidIo.get_executor());

    auto StoppedOwner = Prism::Executor::IoContextOwner::Create();
    const auto Stopped = boost::asio::any_io_executor(StoppedOwner->Io.get_executor());
    StoppedOwner->Io.stop();

    auto SealedStorage = std::make_shared<Prism::Executor::CloseStore>();
    SealedStorage->Retain(std::make_shared<UnavailableClosingResource>());
    auto SealedOwner = Prism::Executor::IoContextOwner::Create(SealedStorage);
    const auto Sealed = boost::asio::any_io_executor(SealedOwner->Io.get_executor());

    const auto Pool = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, Stopped}, {{}, Valid},
            {Prism::WorkerId{3}, Sealed}, {Prism::WorkerId{4}, Valid}});
    const auto Selected = Prism::Protocols::SelectUsableQuicSlot(Pool, 0U);
    ASSERT_TRUE(Selected);
    EXPECT_EQ(Selected->Offset, 3U);
    EXPECT_EQ(Selected->WorkerId, Prism::WorkerId{4});
    EXPECT_EQ(Selected->Executor, Valid);

    const auto AllInvalid = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, Stopped}, {{}, Valid},
            {Prism::WorkerId{3}, Sealed}});
    EXPECT_FALSE(Prism::Protocols::SelectUsableQuicSlot(AllInvalid, 2U));

    const auto EmptyPool = std::make_shared<const Prism::Contract::QuicExecutorPool>();
    EXPECT_FALSE(Prism::Protocols::PlaceQuicExecutor(EmptyPool, Prism::SessionId{1}, Stopped));
    const auto Fallback = Prism::Protocols::PlaceQuicExecutor(EmptyPool, Prism::SessionId{1}, Valid);
    ASSERT_TRUE(Fallback);
    EXPECT_EQ(Fallback->Offset, 0U);
    EXPECT_FALSE(Fallback->WorkerId);
    EXPECT_EQ(Fallback->Executor, Valid);
}

TEST(QuicOwnership, ExternalStoppedWorkerExecutorIsNeverSelectedOrUsedAsFallback)
{
    boost::asio::io_context StoppedIo;
    const auto Bare = boost::asio::any_io_executor(StoppedIo.get_executor());
    const auto Scheduler = boost::asio::any_io_executor(
        boost::asio::make_strand(boost::asio::any_io_executor(StoppedIo.get_executor())));
    StoppedIo.stop();

    EXPECT_FALSE(Prism::Executor::ExecutorReaper::CanDispatch(Bare));
    EXPECT_FALSE(Prism::Executor::ExecutorReaper::CanDispatch(Scheduler));
    EXPECT_FALSE(Prism::Protocols::IsUsableQuicExecutor(Bare));
    EXPECT_FALSE(Prism::Protocols::IsUsableQuicExecutor(Scheduler));

    boost::asio::io_context ValidIo;
    const auto Valid = boost::asio::any_io_executor(ValidIo.get_executor());
    const auto Pool = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, Scheduler}, {Prism::WorkerId{2}, Valid}});
    const auto Selected = Prism::Protocols::SelectUsableQuicSlot(Pool, 0U);
    ASSERT_TRUE(Selected);
    EXPECT_EQ(Selected->WorkerId, Prism::WorkerId{2});
    EXPECT_EQ(Selected->Executor, Valid);

    const auto EmptyPool = std::make_shared<const Prism::Contract::QuicExecutorPool>();
    EXPECT_FALSE(Prism::Protocols::PlaceQuicExecutor(EmptyPool, Prism::SessionId{1}, Scheduler));

    StoppedIo.restart();
    EXPECT_TRUE(Prism::Executor::ExecutorReaper::CanDispatch(Bare));
    EXPECT_TRUE(Prism::Executor::ExecutorReaper::CanDispatch(Scheduler));
    EXPECT_TRUE(Prism::Protocols::IsUsableQuicExecutor(Bare));
    EXPECT_TRUE(Prism::Protocols::IsUsableQuicExecutor(Scheduler));
}
