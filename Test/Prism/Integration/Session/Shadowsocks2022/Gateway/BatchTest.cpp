/** @file BatchTest.cpp @brief 批预约覆盖异常、逐包退出与封止。 */
#include <Prism/Protocols/Proxy/Shadowsocks2022/Detail/AdmissionBatch.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/GateState.hpp>

#include <boost/asio/post.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "GateFix.hpp"

namespace Prism::Testing::Shadowsocks2022Gateway
{
    [[nodiscard]] auto MakeBatchTestState(GateFix& F)
        -> std::shared_ptr<Ss::GateState>
    {
        auto Resolver = std::make_shared<Prism::Network::Dns::Resolver>(F.Io.get_executor());
        auto Value = Ss::Prepare({"batch-test", F.Pin, {.RawUdp = true}},
            {F.Io.get_executor(),
                {F.Pin, F.Credentials, std::make_shared<Prism::DirectoryAuthenticator>(F.Credentials)},
                std::make_shared<Prism::Network::AssocFactory>(std::move(Resolver)),
                std::make_shared<Prism::Boundary::DatagramSender>(F.Listener), {}});
        if (!Value)
            throw std::runtime_error("batch test preparation failed");
        return std::make_shared<Ss::GateState>(std::make_shared<const Ss::Prepared>(std::move(*Value)));
    }

    auto CloseBatchTestState(std::shared_ptr<Ss::GateState> State)
        -> Net::awaitable<void>
    {
        State->Close();
        EXPECT_TRUE(co_await State->Barrier.Drain());
        EXPECT_TRUE(State->IsRetired());
    }

    auto CloseUnusedFixtureBinding(GateFix& F)
        -> Net::awaitable<void>
    {
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    auto RunBatchTask(GateFix& F, Net::awaitable<void> Task)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(F.Io, std::move(Task),
            [&F, &Failure](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                F.Io.stop();
            });
        F.Io.run();
        EXPECT_FALSE(Failure);
        F.Io.restart();
    }

    auto PrepareIsolatedState(GateFix& F)
        -> std::shared_ptr<Ss::GateState>
    {
        auto State = MakeBatchTestState(F);
        RunBatchTask(F, CloseUnusedFixtureBinding(F));
        return State;
    }

    TEST(Ss2022BatchReservation, ExceptionDuringBatchReleasesOwnerAndEveryBudget)
    {
        GateFix F;
        auto State = PrepareIsolatedState(F);
        std::array<Prism::Contract::DatagramPacket, 2> Packets{};
        for (auto& Packet : Packets)
            Packet.Payload.resize(12U);
        try
        {
            auto Batch = State->PrepareBatch();
            ASSERT_TRUE(Batch);
            auto First = State->PreparePacketAdmission(Packets[0], Batch);
            auto Second = State->PreparePacketAdmission(Packets[1], Batch);
            ASSERT_TRUE(First);
            ASSERT_TRUE(Second);
            EXPECT_EQ(State->Barrier.Active(), 1U);
            EXPECT_EQ(State->PendingPackets.load(), 2U);
            throw std::runtime_error("injected mid-batch failure");
        }
        catch (const std::runtime_error&)
        {
        }
        EXPECT_EQ(State->PendingPackets.load(), 0U);
        EXPECT_EQ(State->PendingBytes.load(), 0U);
        ASSERT_EQ(State->Barrier.Active(), 0U);
        RunBatchTask(F, CloseBatchTestState(State));
    }

    TEST(Ss2022BatchReservation, PostExceptionRestoresPacketsAndReleasesRealReservations)
    {
        GateFix F;
        auto State = PrepareIsolatedState(F);
        std::array<Prism::Contract::DatagramPacket, 2> Packets{};
        Packets[0].Payload.resize(12U, std::byte{0x41});
        Packets[1].Payload.resize(20U, std::byte{0x42});
        auto Batch = State->PrepareBatch();
        ASSERT_TRUE(Batch);
        auto Admissions = std::make_shared<std::vector<Ss::GateState::PacketAdmission>>();
        Admissions->reserve(Packets.size());
        for (auto& Packet : Packets)
        {
            auto Admission = State->PreparePacketAdmission(Packet, Batch);
            ASSERT_TRUE(Admission);
            Admissions->push_back(std::move(*Admission));
        }
        Batch.reset();
        const auto Published = Ss::Detail::PublishAdmissions(
            Ss::Detail::AdmissionBatch<Ss::GateState::PacketAdmission>{Packets, Admissions},
            [](const auto&) { throw std::runtime_error("injected post failure"); },
            [](auto& Packet, auto& Admission) { Packet = std::move(Admission).TakePacket(); });
        EXPECT_FALSE(Published);
        EXPECT_TRUE(Admissions->empty());
        EXPECT_EQ(Packets[0].Payload, (std::vector<std::byte>(12U, std::byte{0x41})));
        EXPECT_EQ(Packets[1].Payload, (std::vector<std::byte>(20U, std::byte{0x42})));
        EXPECT_EQ(State->PendingPackets.load(), 0U);
        EXPECT_EQ(State->PendingBytes.load(), 0U);
        ASSERT_EQ(State->Barrier.Active(), 0U);
        RunBatchTask(F, CloseBatchTestState(State));
    }

    TEST(Ss2022BatchReservation, FailedPacketDoesNotRetireOwnerWhileSiblingIsOutstanding)
    {
        GateFix F;
        auto State = PrepareIsolatedState(F);
        std::array<Prism::Contract::DatagramPacket, 2> Packets{};
        Packets[0].Payload.resize(10U);
        Packets[1].Payload.resize(20U);
        auto Batch = State->PrepareBatch();
        ASSERT_TRUE(Batch);
        auto Failed = State->PreparePacketAdmission(Packets[0], Batch);
        auto Remaining = State->PreparePacketAdmission(Packets[1], Batch);
        ASSERT_TRUE(Failed);
        ASSERT_TRUE(Remaining);
        Batch.reset();
        Failed.reset();
        EXPECT_EQ(State->Barrier.Active(), 1U);
        EXPECT_EQ(State->PendingPackets.load(), 1U);
        EXPECT_EQ(State->PendingBytes.load(), 20U);
        Remaining.reset();
        ASSERT_EQ(State->Barrier.Active(), 0U);
        EXPECT_EQ(State->PendingPackets.load(), 0U);
        EXPECT_EQ(State->PendingBytes.load(), 0U);
        RunBatchTask(F, CloseBatchTestState(State));
    }

    /** @brief 保存关联排空的完成通知和异常。 */
    struct DrainObservation final
    {
        explicit DrainObservation(Net::any_io_executor Executor) : Done(Executor, 1U)
        {
        }

        Signal Done;
        bool Completed{false};
        std::exception_ptr Failure;
    };

    auto ObserveClosedBatchDrain(std::shared_ptr<Ss::GateState> State,
        std::shared_ptr<Ss::GateState::ActivityReservation> Batch,
        std::optional<Ss::GateState::PacketAdmission> Admission)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Observation = std::make_shared<DrainObservation>(Executor);
        State->Close();
        Net::co_spawn(Executor, State->Barrier.Drain(),
            [Observation](std::exception_ptr Failure, std::expected<void, Prism::Fault::Failure> Result)
            {
                Observation->Failure = std::move(Failure);
                Observation->Completed = static_cast<bool>(Result);
                (void)Observation->Done.try_send(boost::system::error_code{});
            });
        co_await Net::post(Executor, Net::use_awaitable);
        co_await Net::post(Executor, Net::use_awaitable);
        EXPECT_FALSE(Observation->Completed);
        EXPECT_FALSE(State->PrepareBatch());
        Prism::Contract::DatagramPacket Later;
        Later.Payload.resize(7U);
        EXPECT_FALSE(State->PreparePacketAdmission(Later, Batch));
        EXPECT_EQ(Later.Payload.size(), 7U);
        EXPECT_EQ(State->PendingPackets.load(), 1U);
        Admission.reset();
        Batch.reset();
        co_await Observation->Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Observation->Failure);
        EXPECT_TRUE(Observation->Completed);
    }

    TEST(Ss2022BatchReservation, DrainSealsNewBatchesWhileExistingPacketRemainsOwned)
    {
        GateFix F;
        auto State = PrepareIsolatedState(F);
        Prism::Contract::DatagramPacket Packet;
        Packet.Payload.resize(16U);
        auto Batch = State->PrepareBatch();
        ASSERT_TRUE(Batch);
        auto Admission = State->PreparePacketAdmission(Packet, Batch);
        ASSERT_TRUE(Admission);
        RunBatchTask(F, ObserveClosedBatchDrain(State, std::move(Batch), std::move(Admission)));
        RunBatchTask(F, CloseBatchTestState(State));
        EXPECT_EQ(State->PendingPackets.load(), 0U);
        EXPECT_EQ(State->PendingBytes.load(), 0U);
    }
} // namespace Prism::Testing::Shadowsocks2022Gateway
