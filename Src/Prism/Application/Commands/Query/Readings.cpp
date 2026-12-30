/**
 * @file Readings.cpp
 * @brief 按当前发布目录读取资源窗口、账户账本和可导航资源。
 */
#include <Prism/Application/Commands/Query/Admin.hpp>

#include <Prism/Account/Policy/TransferBudget.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <charconv>
#include <limits>

namespace Prism::Application::OperationsManagementQueries
{
    namespace
    {
        using Payload = Prism::Operations::ManagementPayload;
        using Status = Prism::Operations::QueryStatus;

        [[nodiscard]] auto Lower(const char Value) noexcept
            -> char
        {
            if (Value >= 'A' && Value <= 'Z')
            {
                return static_cast<char>(Value + 'a' - 'A');
            }
            return Value;
        }

        /** @brief 对公开标识执行不区分 ASCII 大小写的子串匹配。 */
        [[nodiscard]] auto Contains(const std::string_view Name, const std::string_view Text) noexcept
            -> bool
        {
            return std::search(Name.begin(), Name.end(), Text.begin(), Text.end(),
                [](const char Left, const char Right) { return Lower(Left) == Lower(Right); }) != Name.end();
        }

        struct DirectorySearch final
        {
            const Prism::Operations::SearchRead& Request;
            Prism::Operations::SearchResults Result;

            /** @brief 检查是否已达到本次查询上限。 */
            [[nodiscard]] auto Full() const noexcept
                -> bool
            {
                return Result.Items.size() >= Request.Limit;
            }

            auto Session(const RuntimeState& State)
                -> void
            {
                auto Text = std::string_view{Request.Text};
                if (Text.starts_with("session-"))
                {
                    Text.remove_prefix(8);
                }
                std::uint64_t Id{};
                const auto* End = Text.data() + Text.size();
                const auto Parsed = std::from_chars(Text.data(), End, Id);
                const bool Valid = Parsed.ec == std::errc{} && Parsed.ptr == End && Id != 0U &&
                    !State.Listeners.empty() && State.Listeners.front();
                if (!Valid)
                {
                    return;
                }
                Prism::Runtime::SessionInfo Info;
                if (State.Listeners.front()->Registry().Find(Id, Info))
                {
                    const auto Key = std::to_string(Id);
                    Result.Items.push_back({"session", Key, "Session " + Key, "活动 TCP 会话",
                        State.Process->Id().Value(), Info.Generation.Value(), Info.Worker.Value(),
                        Info.AccountId.Value()});
                }
            }

            template <typename Collection>
            auto Ports(const Collection& Listeners, const std::string_view Transport)
                -> void
            {
                for (const auto& Listener : Listeners)
                {
                    if (Full())
                    {
                        return;
                    }
                    const auto Port = std::to_string(Listener.Port);
                    const auto& Keyword = Request.Text;
                    const bool Match = Contains(Port, Keyword) || Contains(Listener.Id, Keyword) ||
                        Contains(Transport, Keyword) || Contains(Listener.Address, Keyword);
                    if (Match)
                    {
                        Result.Items.push_back({"ingress", Listener.Id, Listener.Id,
                            std::string(Transport) + " · " + Listener.Address + ":" + Port});
                    }
                }
            }

            auto Resources(const RuntimeState& State, const RunGenSnap& Generation)
                -> void
            {
                const auto& Config = Generation.Generation->Configuration();
                const auto& Keyword = Request.Text;
                Ports(Config.Listeners.Tcp, "TCP");
                Ports(Config.Listeners.Udp, "UDP");
                Ports(Config.Listeners.Quic, "QUIC");
                for (const auto& Protocol : Config.Protocols)
                {
                    if (Full())
                    {
                        return;
                    }
                    if (Contains(Protocol.Id, Keyword) || Contains(Protocol.Name, Keyword))
                    {
                        Result.Items.push_back({"protocol", Protocol.Id, Protocol.Name, Protocol.Id});
                    }
                }
                for (const auto& Group : Config.AccountGroups)
                {
                    if (Full())
                    {
                        return;
                    }
                    if (Contains(Group.Id, Keyword) || Contains(Group.Name, Keyword))
                    {
                        Result.Items.push_back({"group", Group.Id, Group.Name, Group.Id});
                    }
                }
                for (std::size_t Index = 1U; Index <= State.Process->Workers().Size(); ++Index)
                {
                    if (Full())
                    {
                        return;
                    }
                    const auto Id = std::to_string(Index);
                    if (Contains("worker-" + Id, Keyword) || Contains("工作线程", Keyword))
                    {
                        Result.Items.push_back({"worker", Id, "Worker " + Id, "工作线程"});
                    }
                }
                for (const auto& [Name, Id] : Generation.Accounts.Directory->Active)
                {
                    if (Full())
                    {
                        return;
                    }
                    if (Contains(Name, Keyword))
                    {
                        Result.Items.push_back({"account", std::to_string(Id.Value()), Name, "代理账户"});
                    }
                }
            }
        };
    } // namespace

    auto Search(const RuntimeState& State, const Prism::Operations::SearchRead& Read,
        const Prism::RequestId Correlation)
        -> QueryRes
    {
        const auto Generation = State.ActiveGenerationSnapshot();
        if (!Generation || !Generation->Accounts.Directory || !State.Process)
        {
            return QueryRes::Unavailable(Correlation);
        }
        DirectorySearch Match{Read, {}};
        Match.Session(State);
        Match.Resources(State, *Generation);
        return QueryRes{Correlation, Status::Ok, Payload{std::move(Match.Result)}, {}};
    }

    auto MakeHistory(const RuntimeState& State, const Prism::Operations::HistoryRead& Read,
        const Prism::RequestId Correlation)
        -> QueryRes
    {
        if (!State.Traffic)
        {
            return QueryRes::Unavailable(Correlation);
        }
        const auto Now = UnixMilliseconds();
        auto Values = std::make_shared<std::vector<Prism::Statistics::HistoryResult>>();
        Values->reserve(Read.Queries.size());
        for (const auto& Request : Read.Queries)
        {
            Values->push_back(State.Traffic->Analysis().Query(Request, Now));
        }
        return QueryRes{Correlation, Status::Ok,
            Payload{Prism::Operations::HistoryWindows{std::move(Values)}}, {}};
    }

    auto FindBudget(const RuntimeState& State, const std::string_view Key)
        -> std::shared_ptr<Prism::Account::XferBudget>
    {
        const auto Generation = State.ActiveGenerationSnapshot();
        const bool Published = Generation && Generation->Accounts.Store && Generation->Accounts.Directory;
        if (!Published)
        {
            return {};
        }
        const auto& Accounts = Generation->Accounts.Directory->Active;
        const auto It = Accounts.find(Key);
        if (It == Accounts.end())
        {
            return {};
        }
        const auto Binding = Generation->Accounts.Store->FindById(It->second);
        if (!Binding)
        {
            return {};
        }
        auto Transfer = Binding->Runtime()->Transfer();
        if (!Transfer || Transfer->AccountKey() != Key)
        {
            return {};
        }
        return Transfer;
    }

    auto AdjustUsage(std::shared_ptr<RuntimeState> State, Prism::Operations::AdjustCommand Command)
        -> boost::asio::awaitable<Prism::Operations::CommandResult>
    {
        using Result = Prism::Operations::CommandResult;
        using Code = Prism::Fault::Code;
        using CommandStatus = Prism::Operations::CommandStatus;
        const auto Generation = State->ActiveGenerationSnapshot();
        if (!Generation || Generation->Id() != Command.Generation)
        {
            auto Rejected = Result::Rejected(Command.Correlation);
            Rejected.Status = CommandStatus::Conflict;
            Rejected.Message = "generation_changed";
            co_return Rejected;
        }
        const auto Budget = FindBudget(*State, Command.Key);
        if (!Budget)
        {
            co_return Result::Rejected(Command.Correlation);
        }
        Prism::Account::UsageAdjustmentRequest Request;
        Request.Usage.AccountKey = Command.Key;
        Request.Usage.Cycle.Start = static_cast<std::int64_t>(Command.CycleStart);
        if (Command.Kind == Prism::Operations::AdjustKind::ReleaseUncertain)
        {
            Request.Kind = Prism::Account::UsageAdjustmentKind::ReleaseUncertain;
        }
        Request.RequestKey = std::move(Command.RequestKey);
        Request.ExpectedRevision = Command.Revision;
        Request.Bytes = Command.Bytes;
        Request.Reason = std::move(Command.Reason);
        const auto Applied = co_await Budget->Adjust(std::move(Request));
        auto Outcome = Result::Completed(Command.Correlation, {}, Command.Generation);
        Outcome.Account = Generation->Accounts.Directory->Active.at(Command.Key);
        Outcome.Process = State->Process->Id();
        if (Applied)
        {
            Outcome.Message = "usage_adjusted";
            co_return Outcome;
        }
        Outcome.Failure = Applied.error();
        switch (Applied.error().Code)
        {
        case Code::ReplayDetected:
            Outcome.Status = CommandStatus::Conflict;
            Outcome.Message = "usage_revision_conflict";
            break;
        case Code::WouldBlock:
            Outcome.Status = CommandStatus::Blocked;
            Outcome.Message = "usage_busy";
            break;
        case Code::InvalidArgument:
            Outcome.Status = CommandStatus::Invalid;
            Outcome.Message = "invalid_usage_adjustment";
            break;
        default:
            Outcome.Status = CommandStatus::Unavailable;
            Outcome.Message = "usage_unavailable";
            break;
        }
        co_return Outcome;
    }

    auto ReadUsage(std::shared_ptr<RuntimeState> State, Prism::Operations::UsageRead Read,
        const Prism::RequestId Correlation)
        -> boost::asio::awaitable<QueryRes>
    {
        const auto Generation = State->ActiveGenerationSnapshot();
        const auto Budget = FindBudget(*State, Read.Key);
        if (!Budget)
        {
            co_return QueryRes{Correlation, Status::NotFound, {}, "account_not_found"};
        }
        const auto Data = co_await Budget->Read();
        if (!Data)
        {
            co_return QueryRes::Failed(Correlation, Data.error());
        }
        const bool Current = State->ActiveGenerationSnapshot() == Generation &&
            Data->AccountKey == Read.Key && Data->Cycle.Start >= 0;
        if (!Current)
        {
            co_return QueryRes::Unavailable(Correlation);
        }
        Prism::Operations::UsageView Result;
        Result.Key = std::move(Read.Key);
        Result.Start = static_cast<std::uint64_t>(Data->Cycle.Start);
        if (Data->Cycle.End)
        {
            Result.End = static_cast<std::uint64_t>(*Data->Cycle.End);
        }
        if (Data->LimitBytes)
        {
            if (Data->AdditionalBytes > (std::numeric_limits<std::uint64_t>::max)() - *Data->LimitBytes)
            {
                co_return QueryRes::Unavailable(Correlation);
            }
            Result.Limit = *Data->LimitBytes + Data->AdditionalBytes;
            Result.Remaining = Data->RemainingBytes;
        }
        Result.Revision = Data->Revision;
        Result.Settled = Data->SettledBytes;
        Result.Reserved = Data->ReservedBytes;
        Result.Uncertain = Data->UncertainBytes;
        Result.Additional = Data->AdditionalBytes;
        Result.Overage = Data->OverageBytes;
        co_return QueryRes{Correlation, Status::Ok, Payload{std::move(Result)}, {}};
    }
} // namespace Prism::Application::OperationsManagementQueries
