/**
 * @file HistoryGather.cpp
 * @brief 资源索引、增量采样与分级有界历史。
 */
#include <Prism/Runtime/Session/HistoryGather.hpp>

#include <algorithm>
#include <charconv>
#include <limits>
#include <string_view>

namespace Prism::Runtime::Detail
{
    namespace
    {
        namespace Stats = Prism::Statistics;
        using EventKind = Prism::Foundation::TrafficEventKind;

        /** @brief 判断观察是否是需要记录的终态错误。 */
        [[nodiscard]] auto IsError(const Prism::Fault::Failure& Failure) noexcept
            -> bool
        {
            return Failure.Failed() && Failure.Code != Prism::Fault::Code::Canceled &&
                Failure.Code != Prism::Fault::Code::Eof;
        }

        /** @brief 判断采样是否已知丢失观察或严重超期。 */
        [[nodiscard]] auto IsIncomplete(const Stats::HistoryQuality& Quality, const std::uint64_t Elapsed,
            const std::uint64_t Interval) noexcept
            -> bool
        {
            return Quality.Incomplete || Quality.Dropped != 0U || Quality.AggregationFailures != 0U ||
                Elapsed > (std::max)(std::uint64_t{2'000}, Interval * 2U);
        }

        /** @brief 判断传入的代次是否有当前观察目录。 */
        [[nodiscard]] auto HasCatalog(const Stats::HistogramCatalog& Value) noexcept
            -> bool
        {
            return Value.Generation != 0U && !Value.InstanceKey.empty() && !Value.Incarnation.empty();
        }

        /** @brief 判断是否为当前代次之外的会话事件。 */
        [[nodiscard]] auto IsOtherGeneration(const Prism::Foundation::TrafficEvent& Value,
            const std::uint64_t Generation) noexcept
            -> bool
        {
            return Value.Kind != EventKind::NetworkLatency && Value.Generation.Value() != Generation;
        }

        /** @brief 将承载和从一开始的监听序号合并为同一代次内的唯一数值键。 */
        [[nodiscard]] auto ListenerId(const std::uint64_t Slot, const std::uint8_t Transport) noexcept
            -> std::uint64_t
        {
            return (Slot << 8U) | Transport;
        }

        /** @brief 判断窗口中的计数相加是否溢出。 */
        [[nodiscard]] auto WouldOverflow(const std::uint64_t Current, const std::uint64_t Delta) noexcept
            -> bool
        {
            return Delta > (std::numeric_limits<std::uint64_t>::max)() - Current;
        }

        [[nodiscard]] auto BytesPerSecond(const std::uint64_t Bytes, const std::uint64_t Width) noexcept
            -> std::uint64_t
        {
            constexpr auto Max = (std::numeric_limits<std::uint64_t>::max)();
            if (Bytes <= Max / 1'000U)
            {
                return Bytes * 1'000U / Width;
            }
            const auto Rate = static_cast<long double>(Bytes) * 1'000 / Width;
            if (Rate >= static_cast<long double>(Max))
            {
                return Max;
            }
            return static_cast<std::uint64_t>(Rate);
        }

        [[nodiscard]] auto MetricOf(const Prism::Foundation::TrafficEvent& Event) noexcept
            -> Stats::HistoryMetric
        {
            if (Event.Kind == EventKind::RecognitionLatency)
            {
                return Stats::HistoryMetric::RecognitionAdmission;
            }
            if (Event.Kind != EventKind::NetworkLatency)
            {
                return Stats::HistoryMetric::Traffic;
            }
            if (Event.NetworkStage == Prism::Foundation::NetworkLatencyStage::DnsResolution)
            {
                return Stats::HistoryMetric::DnsResolution;
            }
            return Stats::HistoryMetric::TcpConnect;
        }
    } // namespace

    auto HistGather::Configure(Stats::HistogramCatalog Catalog, const std::uint64_t Now)
        -> void
    {
        *this = HistGather{};
        if (!HasCatalog(Catalog))
        {
            return;
        }
        if (Catalog.MemoryBudgetBytes != 0U)
        {
            const auto Derived = Catalog.MemoryBudgetBytes / EstimatedBytesPerRecord;
            RecordBudget_ = static_cast<std::size_t>(
                (std::clamp)(Derived, std::uint64_t{MinMemoryRecords}, std::uint64_t{MaxMemoryRecords}));
        }
        else
        {
            RecordBudget_ = MaxMemoryRecords;
        }
        Tiers_[0].Limit = RecordBudget_ / 2U;
        Tiers_[1].Limit = RecordBudget_ / 4U;
        Tiers_[2].Limit = RecordBudget_ / 8U;
        Tiers_[3].Limit = RecordBudget_ - Tiers_[0].Limit - Tiers_[1].Limit - Tiers_[2].Limit;
        LastSample_ = Now;
        Monitored_.emplace_back(Scope::Process, 0U, Metric::Traffic);
        for (std::uint64_t Worker = 1; Worker <= Catalog.Workers; ++Worker)
        {
            Monitored_.emplace_back(Scope::Worker, Worker, Metric::Traffic);
        }
        for (const auto& Item : Catalog.Ingresses)
        {
            const auto Id = ListenerId(Item.NumericId, Item.Transport);
            Names_[{Scope::Ingress, Item.Key}] = Id;
            Monitored_.emplace_back(Scope::Ingress, Id, Metric::Traffic);
        }
        for (const auto& Item : Catalog.Protocols)
        {
            Names_[{Scope::ProtocolInstance, Item.Key}] = Item.NumericId;
            Monitored_.emplace_back(Scope::ProtocolType, Item.Type, Metric::Traffic);
        }
        std::ranges::sort(Monitored_);
        Monitored_.erase(std::unique(Monitored_.begin(), Monitored_.end()), Monitored_.end());
        std::uint64_t NextGroup{0};
        for (const auto& Item : Catalog.Accounts)
        {
            Names_[{Scope::Account, Item.Key}] = Item.NumericId;
            if (Item.GroupKey.empty())
            {
                continue;
            }
            const auto [Group, Added] =
                Names_.try_emplace(std::pair{Scope::Group, Item.GroupKey}, NextGroup + 1U);
            if (Added)
            {
                ++NextGroup;
            }
            Groups_.emplace(Item.NumericId, Group->second);
        }
        Catalog_ = std::move(Catalog);
    }

    auto HistGather::Record(const Prism::Foundation::TrafficEvent& Event) noexcept
        -> bool
    {
        if (!Catalog_.Generation || IsOtherGeneration(Event, Catalog_.Generation))
        {
            return true;
        }
        try
        {
            const auto What = MetricOf(Event);
            Add({Scope::Process, 0U, What}, Event);
            if (Event.Worker)
            {
                Add({Scope::Worker, Event.Worker.Value(), What}, Event);
            }
            if (Event.Kind == EventKind::NetworkLatency)
            {
                return true;
            }
            if (Event.Account)
            {
                const auto Account = Event.Account.Value();
                Add({Scope::Account, Account, What}, Event);
                if (const auto It = Groups_.find(Account); It != Groups_.end())
                {
                    Add({Scope::Group, It->second, What}, Event);
                }
            }
            if (Event.Protocol != 0U)
            {
                Add({Scope::ProtocolType, Event.Protocol, What}, Event);
                if (What == Metric::RecognitionAdmission && Event.Protocol < 256U)
                {
                    Latencies_[Event.Protocol].Record(Event.DurationMicroseconds);
                }
            }
            if (Event.ProtocolInstance != 0U)
            {
                Add({Scope::ProtocolInstance, Event.ProtocolInstance, What}, Event);
            }
            if (Event.Ingress != 0U)
            {
                const auto Id = ListenerId(Event.Ingress, static_cast<std::uint8_t>(Event.Transport));
                Add({Scope::Ingress, Id, What}, Event);
            }
            return true;
        }
        catch (...)
        {
            PendingFailure_ = true;
            return false;
        }
    }

    auto HistGather::Add(const Key& Identity, const Prism::Foundation::TrafficEvent& Event)
        -> void
    {
        const bool Full = Pending_.size() >= MaxPendingSeries && !Pending_.contains(Identity);
        if (Full)
        {
            PendingFailure_ = true;
            return;
        }
        auto& Value = Pending_[Identity];
        if (std::get<2>(Identity) != Metric::Traffic)
        {
            if (!Value.Latency)
            {
                Value.Latency = std::make_unique<Stats::LatencyHistogram>();
            }
            Value.Latency->Record(Event.DurationMicroseconds);
        }
        else
        {
            const bool Overflow = WouldOverflow(Value.Up, Event.Up) || WouldOverflow(Value.Down, Event.Down);
            if (Overflow)
            {
                PendingFailure_ = true;
                return;
            }
            Value.Up += Event.Up;
            Value.Down += Event.Down;
            if (Event.Kind != EventKind::Completed)
            {
                return;
            }
        }
        ++Value.Events;
        if (IsError(Event.Failure))
        {
            ++Value.Errors;
        }
    }

    auto HistGather::StoredLatency::Store(const Stats::LatencyHistogram& Value)
        -> void
    {
        const auto& Bins = Value.Buckets;
        const auto Begin = std::ranges::find_if(Bins, [](const auto Count) { return Count != 0U; });
        auto End = Bins.end();
        while (End != Begin && *(End - 1) == 0U)
            --End;
        Counts.assign(Begin, End);
        First = static_cast<std::size_t>(Begin - Bins.begin());
        Maximum = Value.Maximum;
        RangeExceeded = Value.RangeExceeded;
    }

    auto HistGather::StoredLatency::Restore() const noexcept
        -> Stats::LatencyHistogram
    {
        Stats::LatencyHistogram Result;
        std::ranges::copy(Counts, Result.Buckets.data() + First);
        Result.Maximum = Maximum;
        Result.RangeExceeded = RangeExceeded;
        return Result;
    }

    auto HistGather::Bucket::Merge(const PendingBucket& Value)
        -> void
    {
        const bool Overflow = WouldOverflow(Up, Value.Up) || WouldOverflow(Down, Value.Down) ||
            WouldOverflow(Events, Value.Events) || WouldOverflow(Errors, Value.Errors);
        if (Overflow)
        {
            Incomplete = true;
            return;
        }
        Up += Value.Up;
        Down += Value.Down;
        Width += Value.Width;
        Events += Value.Events;
        Errors += Value.Errors;
        Incomplete = Incomplete || Value.Incomplete;
        if (Value.Latency)
        {
            if (!Latency)
            {
                auto First = std::make_unique<StoredLatency>();
                First->Store(*Value.Latency);
                Latency = std::move(First);
                return;
            }
            auto Total = Latency->Restore();
            if (Total.Merge(*Value.Latency))
                Latency->Store(Total);
            else
                Incomplete = true;
        }
    }

    auto HistGather::Bucket::Accumulate(RecordValue& Point) const noexcept
        -> void
    {
        if (WouldOverflow(Point.UpBytes, Up) || WouldOverflow(Point.DownBytes, Down) ||
            WouldOverflow(Point.Events, Events) || WouldOverflow(Point.Errors, Errors))
        {
            Point.Quality.Incomplete = true;
            return;
        }
        Point.UpBytes += Up;
        Point.DownBytes += Down;
        Point.Events += Events;
        Point.Errors += Errors;
        Point.Quality.Incomplete = Point.Quality.Incomplete || Incomplete;
        if (Latency && !Point.Latency.Merge(Latency->Restore()))
        {
            Point.Quality.Incomplete = true;
        }
    }

    auto HistGather::Tier::Cover(const Window& Span)
        -> void
    {
        const auto Start = Span.Start - Span.Start % Width;
        if (Windows.empty() || Windows.back().Start != Start)
        {
            Windows.push_back({.Start = Start});
        }
        auto& Current = Windows.back();
        Current.Width += Span.Width;
        Current.Incomplete = Current.Incomplete || Span.Incomplete;
    }

    auto HistGather::Tier::Append(const Key& Identity, const PendingBucket& Value)
        -> void
    {
        auto& Current = Windows.back();
        const auto [It, Inserted] = Series.try_emplace(Identity);
        auto& Items = It->second;
        if (Items.empty() || Items.back().Start != Current.Start)
        {
            if (Current.Records >= Limit - 1U)
            {
                Current.Incomplete = true;
                if (Inserted)
                    Series.erase(It);
                return;
            }
            try
            {
                Items.emplace_back().Start = Current.Start;
                Order.push_back(Identity);
            }
            catch (...)
            {
                if (!Items.empty() && Items.back().Start == Current.Start)
                    Items.pop_back();
                if (Items.empty())
                    Series.erase(It);
                throw;
            }
            ++Current.Records;
        }
        Items.back().Merge(Value);
    }

    auto HistGather::Tier::Trim(const std::uint64_t Now)
        -> void
    {
        while (!Windows.empty())
        {
            const auto& First = Windows.front();
            if (Order.size() + Windows.size() <= Limit && Now - First.Start <= Retention)
                break;
            // 同一时段整组淘汰，避免把已淘汰的真实流量补成空闲零值。
            for (std::uint32_t Index = 0; Index < First.Records; ++Index)
            {
                const auto It = Series.find(Order.front());
                It->second.pop_front();
                if (It->second.empty())
                    Series.erase(It);
                Order.pop_front();
            }
            Windows.pop_front();
        }
    }

    auto HistGather::Sample(const std::uint64_t Now, Stats::HistoryQuality Quality) noexcept
        -> void
    {
        if (!Catalog_.Generation)
        {
            return;
        }
        if (Now <= LastSample_)
        {
            PendingFailure_ = true;
            return;
        }
        RatesReady_ = false;
        try
        {
            SampleOwned(Now, Quality);
            PendingFailure_ = false;
        }
        catch (...)
        {
            PendingFailure_ = true;
            for (auto& Level : Tiers_)
            {
                if (!Level.Windows.empty() && Level.Windows.back().Start == LastSample_ - LastSample_ % Level.Width)
                    Level.Windows.back().Incomplete = true;
            }
        }
        for (auto& Level : Tiers_)
            Level.Trim(Now);
        Pending_.clear();
        LastSample_ = Now;
    }

    auto HistGather::SampleOwned(const std::uint64_t Now, const Stats::HistoryQuality Quality)
        -> void
    {
        const auto Elapsed = Now - LastSample_;
        const bool Lost = PendingFailure_ || IsIncomplete(Quality, Elapsed, Catalog_.Interval);
        Rates_.clear();
        const Window Span{.Start = LastSample_, .Width = Elapsed, .Incomplete = Lost};
        for (auto& Level : Tiers_)
            Level.Cover(Span);
        for (auto& [Identity, Value] : Pending_)
        {
            Value.Width = Elapsed;
            Value.Start = LastSample_;
            Value.Incomplete = Lost;
            const auto [Kind, Id, What] = Identity;
            const bool AccountTraffic = Kind == Scope::Account && What == Metric::Traffic;
            if (AccountTraffic)
            {
                Rates_.emplace(Id, Stats::HistoryRate{BytesPerSecond(Value.Up, Elapsed),
                    BytesPerSecond(Value.Down, Elapsed)});
            }
            for (auto& Level : Tiers_)
            {
                Level.Append(Identity, Value);
            }
        }
        RatesReady_ = !Lost;
    }

    auto HistGather::Rate(const Prism::AccountId Account) const noexcept
        -> std::optional<Stats::HistoryRate>
    {
        if (!RatesReady_)
        {
            return std::nullopt;
        }
        if (const auto It = Rates_.find(Account.Value()); It != Rates_.end())
        {
            return It->second;
        }
        return Stats::HistoryRate{};
    }

    auto HistGather::Resolve(const Stats::HistoryQuery& Request) const
        -> std::optional<Key>
    {
        const auto Kind = Request.Scope;
        auto Id = std::uint64_t{0};
        if (Kind == Scope::Process)
        {
            if (Request.Key != "process")
            {
                return std::nullopt;
            }
        }
        else if (Kind == Scope::Worker || Kind == Scope::ProtocolType)
        {
            const auto* End = Request.Key.data() + Request.Key.size();
            const auto Parsed = std::from_chars(Request.Key.data(), End, Id);
            const bool Valid = Parsed.ec == std::errc{} && Parsed.ptr == End && Id > 0U;
            if (!Valid)
            {
                return std::nullopt;
            }
        }
        else
        {
            const auto It = Names_.find({Kind, Request.Key});
            if (It == Names_.end())
            {
                return std::nullopt;
            }
            Id = It->second;
        }
        return Key{Kind, Id, Request.Metric};
    }

    auto HistGather::Observe(const Stats::HistoryQuery& Request, Stats::HistoryResult& Result,
        const Window& Span) const
        -> RecordValue&
    {
        const auto Width = Result.ResolutionMilliseconds;
        auto Time = Request.From;
        if (Span.Start > Request.From)
        {
            Time = Span.Start - (Span.Start - Request.From) % Width;
        }
        if (Result.Items.empty() || Result.Items.back().Timestamp != Time)
        {
            auto& Next = Result.Items.emplace_back();
            Next.Timestamp = Time;
            Next.Scope = Request.Scope;
            Next.Key = Request.Key;
            Next.InstanceKey = Catalog_.InstanceKey;
            Next.Incarnation = Catalog_.Incarnation;
            Next.Generation = Catalog_.Generation;
            Next.ResolutionMilliseconds = Width;
            Next.Metric = Request.Metric;
        }
        auto& Point = Result.Items.back();
        if (WouldOverflow(Point.ObservedMilliseconds, Span.Width))
        {
            Point.ObservedMilliseconds = (std::numeric_limits<std::uint64_t>::max)();
            Point.Quality.Incomplete = true;
        }
        else
        {
            Point.ObservedMilliseconds += Span.Width;
        }
        Point.Quality.Incomplete = Point.Quality.Incomplete || Span.Incomplete;
        return Point;
    }

    auto HistGather::Query(const Stats::HistoryQuery& Request, const std::uint64_t Now) const
        -> Stats::HistoryResult
    {
        Stats::HistoryResult Result;
        Result.Generation = Catalog_.Generation;
        Result.Key = Request.Key;
        Result.SampledAt = LastSample_;
        Result.From = Request.From;
        Result.To = Request.To;
        // 以采样时刻判定保留档位，避免传输耗时将刚好 15 分钟的请求降一档。
        const auto Reference = (std::min)(Now, (std::max)(LastSample_, Request.To));
        Result.ResolutionMilliseconds = Stats::HistoryResolution(Request, Reference);
        Result.Coverage = "当前进程和配置代次，按控制线程采样，缺测区间留空";
        if (!Result.ResolutionMilliseconds)
        {
            Result.Failure = "invalid_history_query";
            return Result;
        }
        const auto Identity = Resolve(Request);
        if (!Identity)
        {
            Result.Coverage = "当前配置未提供该资源的独立采样";
            Stats::FindHistoryGaps(Result);
            return Result;
        }
        const auto Age = Reference - (std::min)(Reference, Request.From);
        const auto* Level = &Tiers_.back();
        for (const auto& Candidate : Tiers_)
        {
            if (Age <= Candidate.Retention)
            {
                Level = &Candidate;
                break;
            }
        }
        const auto QueryStart = Request.From - Request.From % Level->Width;
        const auto Found = Level->Series.find(*Identity);
        const std::deque<Bucket>* Values = nullptr;
        if (Found != Level->Series.end())
        {
            Values = &Found->second;
        }
        if (std::ranges::binary_search(Monitored_, *Identity))
        {
            // 常驻计数器共享真实采样时段，按时间归并稀疏增量。未采样时段不补零。
            std::size_t Position = 0;
            if (Values)
            {
                const auto First = std::ranges::lower_bound(*Values, QueryStart, {}, &Bucket::Start);
                Position = static_cast<std::size_t>(First - Values->begin());
            }
            const auto& Windows = Level->Windows;
            auto Span = std::ranges::lower_bound(Windows, QueryStart, {}, &Window::Start);
            for (; Span != Windows.end() && Span->Start < Request.To; ++Span)
            {
                auto& Point = Observe(Request, Result, *Span);
                if (Values && Position < Values->size() && (*Values)[Position].Start == Span->Start)
                    (*Values)[Position++].Accumulate(Point);
            }
        }
        else if (Values)
        {
            auto It = std::ranges::lower_bound(*Values, QueryStart, {}, &Bucket::Start);
            for (; It != Values->end() && It->Start < Request.To; ++It)
            {
                const Window Span{.Start = It->Start, .Width = It->Width, .Incomplete = It->Incomplete};
                It->Accumulate(Observe(Request, Result, Span));
            }
        }
        Result.Available = !Result.Items.empty();
        Stats::FindHistoryGaps(Result);
        return Result;
    }
} // namespace Prism::Runtime::Detail
