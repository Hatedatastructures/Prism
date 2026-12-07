/** @file UsageTest.cpp @brief 真实 SQLite 账本的预约、幂等、重启恢复和精确余额测试。 */
#include <Prism/Application/Storage/Store/SqliteUsage.hpp>
#include <Prism/Infra/Sqlite.hpp>

#include <cstdint>
#include <expected>
#include <limits>

#include "StorageFix.hpp"

namespace Prism::StorageTests
{
    /** @brief 为用量账本测试提供账户读取参数和预约请求。 */
    class UsageStorage : public StorageFix
    {
    public:
        /**
         * @brief 构造使用当前账户读取参数的预约请求。
         * @param Key 用于识别重复请求的键。
         * @param Bytes 请求的额度字节数。
         * @return 未完成预约总上限为 2 MiB 的请求。
         */
        auto Request(std::string Key, std::uint64_t Bytes = 1024U * 1024U)
            -> Account::UsageReservationRequest
        {
            return {Read, std::move(Key), Bytes, 2U * 1024U * 1024U};
        }

        /** @brief 测试使用的账户、周期和有效上限。 */
        Account::UsageReadRequest Read{"account/northstar", {0, 1000}, 4U * 1024U * 1024U};
    };

    TEST_F(UsageStorage, OpeningLedgerPreservesExistingUnmanagedData)
    {
        {
            Prism::Storage::Database Database;
            Database.Open(Directory / "ledger.sqlite3");
            Database.Execute("CREATE TABLE command_journal(request_key TEXT PRIMARY KEY, "
                             "state TEXT NOT NULL, result TEXT NOT NULL);"
                             "INSERT INTO command_journal VALUES('retained','accepted','original');");
        }
        Open();
        const auto Rows = Run(Owner->Domain()->Execute(
            [Storage = Owner]() -> std::expected<std::int64_t, Prism::Fault::Failure>
            {
                return Storage->Ledger().Scalar("SELECT COUNT(*) FROM command_journal "
                                                "WHERE request_key='retained' AND state='accepted' "
                                                "AND result='original'");
            }));
        ASSERT_TRUE(Rows);
        EXPECT_EQ(*Rows, 1);
    }

    TEST_F(UsageStorage, DurableReservationAndPartialSettlementDoNotDoubleDeduct)
    {
        Open();
        Application::Storage::Usage Usage(Owner);
        auto Reservation = Run(Usage.Reserve(Request("reserve-1")));
        ASSERT_TRUE(Reservation);
        auto Snapshot = Run(Usage.Read(Read));
        ASSERT_TRUE(Snapshot);
        EXPECT_EQ(Snapshot->ReservedBytes, 1024U * 1024U);
        EXPECT_EQ(Snapshot->RemainingBytes, 3U * 1024U * 1024U);
        auto Partial = Run(Usage.Settle({Reservation->ReservationId, 100, false}));
        ASSERT_TRUE(Partial);
        EXPECT_EQ(Partial->SettledBytes, 100);
        EXPECT_EQ(Partial->ReservedBytes, 1024U * 1024U - 100);
        EXPECT_EQ(Partial->RemainingBytes, Snapshot->RemainingBytes);
        auto Final = Run(Usage.Settle({Reservation->ReservationId, 123, true}));
        ASSERT_TRUE(Final);
        EXPECT_EQ(Final->ReservedBytes, 0);
        EXPECT_EQ(Final->SettledBytes, 123);
        EXPECT_EQ(Final->RemainingBytes, 4U * 1024U * 1024U - 123);
        auto Duplicate = Run(Usage.Settle({Reservation->ReservationId, 123, true}));
        ASSERT_TRUE(Duplicate);
        EXPECT_EQ(Duplicate->Revision, Final->Revision);
        EXPECT_FALSE(Run(Usage.Settle({Reservation->ReservationId, 124, true})));
        EXPECT_FALSE(Run(Usage.Settle({Reservation->ReservationId, 123, false})));
    }

    TEST_F(UsageStorage, SameRequestIsIdempotentAndDifferentBodyConflicts)
    {
        Open();
        Application::Storage::Usage Usage(Owner);
        auto First = Run(Usage.Reserve(Request("same-key")));
        auto Again = Run(Usage.Reserve(Request("same-key")));
        ASSERT_TRUE(First);
        ASSERT_TRUE(Again);
        EXPECT_EQ(First->ReservationId, Again->ReservationId);
        EXPECT_EQ(First->Revision, Again->Revision);
        EXPECT_FALSE(Run(Usage.Reserve(Request("same-key", 42))));
        auto State = Run(Usage.Read(Read));
        ASSERT_TRUE(State);
        EXPECT_EQ(State->ReservedBytes, First->Bytes);
    }

    TEST_F(UsageStorage, OutstandingCapIsSharedAndFinalReleaseMakesCreditReusable)
    {
        Open();
        Application::Storage::Usage First(Owner);
        Application::Storage::Usage Second(Owner);
        auto One = Run(First.Reserve(Request("one")));
        auto Two = Run(Second.Reserve(Request("two")));
        ASSERT_TRUE(One);
        ASSERT_TRUE(Two);
        EXPECT_FALSE(Run(First.Reserve(Request("three"))));
        ASSERT_TRUE(Run(First.Settle({One->ReservationId, 7, true})));
        EXPECT_TRUE(Run(Second.Reserve(Request("three"))));
    }

    TEST_F(UsageStorage, GrantsLastByteAndZeroAllowanceBlocks)
    {
        Open();
        Application::Storage::Usage Usage(Owner);
        Read.LimitBytes = 1;
        auto Grant = Run(Usage.Reserve(Request("last-byte")));
        ASSERT_TRUE(Grant);
        EXPECT_EQ(Grant->Bytes, 1);
        ASSERT_TRUE(Run(Usage.Settle({Grant->ReservationId, 1, true})));
        EXPECT_FALSE(Run(Usage.Reserve(Request("exhausted"))));
        Read.AccountKey = "empty";
        Read.LimitBytes = 0;
        EXPECT_FALSE(Run(Usage.Reserve(Request("zero"))));
    }

    TEST_F(UsageStorage, RestartKeepsInstanceAndMovesOnlyUnsettledRemainderToUncertain)
    {
        Open();
        const auto Identity = Owner->InstanceKey();
        std::string ReservationId;
        {
            Application::Storage::Usage Usage(Owner);
            auto Reserved = Run(Usage.Reserve(Request("pending")));
            ASSERT_TRUE(Reserved);
            ReservationId = Reserved->ReservationId;
            ASSERT_TRUE(Run(Usage.Settle({ReservationId, 17, false})));
        }
        Close();
        Open("test-second");
        EXPECT_EQ(Owner->InstanceKey(), Identity);
        EXPECT_EQ(Owner->Incarnation(), "test-second");
        Application::Storage::Usage Usage(Owner);
        auto State = Run(Usage.Read(Read));
        ASSERT_TRUE(State);
        EXPECT_EQ(State->SettledBytes, 17);
        EXPECT_EQ(State->ReservedBytes, 0);
        EXPECT_EQ(State->UncertainBytes, 1024U * 1024U - 17);
        EXPECT_EQ(State->RemainingBytes, 3U * 1024U * 1024U);
        EXPECT_FALSE(Run(Usage.Settle({ReservationId, 18, true})));
    }

    TEST_F(UsageStorage, AdjustmentChecksRevisionAndPayloadAndReplaysOriginalResult)
    {
        Open();
        Application::Storage::Usage Usage(Owner);
        Account::UsageAdjustmentRequest Request{Read, Account::UsageAdjustmentKind::AddAllowance, 100, 0,
            "add-first", "support adjustment"};
        auto First = Run(Usage.Adjust(Request));
        ASSERT_TRUE(First);
        EXPECT_EQ(First->AdditionalBytes, 100);
        auto Duplicate = Run(Usage.Adjust(Request));
        ASSERT_TRUE(Duplicate);
        EXPECT_EQ(Duplicate->Revision, First->Revision);
        Request.Bytes = 101;
        EXPECT_FALSE(Run(Usage.Adjust(Request)));
        Request.RequestKey = "second";
        EXPECT_FALSE(Run(Usage.Adjust(Request)));
        Request.ExpectedRevision = First->Revision;
        EXPECT_TRUE(Run(Usage.Adjust(Request)));
    }

    TEST_F(UsageStorage, FullUnsignedAllowanceDoesNotLosePrecision)
    {
        Open();
        Application::Storage::Usage Usage(Owner);
        Read.LimitBytes = (std::numeric_limits<std::uint64_t>::max)();
        auto Reserved = Run(Usage.Reserve(Request("precise", 1)));
        ASSERT_TRUE(Reserved);
        auto State = Run(Usage.Read(Read));
        ASSERT_TRUE(State);
        EXPECT_EQ(State->RemainingBytes, (std::numeric_limits<std::uint64_t>::max)() - 1);
    }

    TEST_F(UsageStorage, DirectoryAllowsOnlyOneWriterAndFailureDoesNotRemoveData)
    {
        Open();
        const auto Identity = Owner->InstanceKey();
        auto Duplicate = Run(Application::Storage::StoreRun::Open({Directory, "other"}));
        EXPECT_FALSE(Duplicate);
        EXPECT_EQ(Owner->InstanceKey(), Identity);
        EXPECT_TRUE(std::filesystem::exists(Directory / "ledger.sqlite3"));
    }
} // namespace Prism::StorageTests
