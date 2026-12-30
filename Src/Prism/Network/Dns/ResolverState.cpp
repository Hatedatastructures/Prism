/**
 * @file ResolverState.cpp
 * @brief DNS 查询状态 owner、解析流程与 A/AAAA 合并实现。
 * @note 正负缓存命中均递增 HitCount；调用方直接传入的 IP 字面量不写缓存。
 */

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Dns/Cache.hpp>
#include <Prism/Network/Dns/Coalescer.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/Dns/Detail/CacheResult.hpp>
#include <Prism/Network/Dns/Detail/MaintOwner.hpp>
#include <Prism/Network/Dns/Detail/ResolveFault.hpp>
#include <Prism/Network/Dns/Detail/ResolveOptions.hpp>
#include <Prism/Network/Dns/Detail/ResolveOwner.hpp>
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/Dns/Rules.hpp>
#include <Prism/Network/Dns/Upstream/Upstream.hpp>
#include <Prism/Network/DomainName.hpp>

#include <boost/asio.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>

namespace Prism::Network::Dns::Detail
{
    /** @brief A/AAAA 合并的拥有型输入；内存池只为新增地址预约真实块。 */
    struct FamilyMergeRequest final
    {
        QueryResult Primary;
        QueryResult Secondary;
        Memory::BytePool& Pool;
    };

    /** @brief Resolver 查询和维护协程共享的缓存、上游与计时器状态。 */
    struct ResolverSharedState final
    {
        ResolverSharedState(Net::any_io_executor Executor, const ResolveOptions& Options);

        Cache Cache_;
        mutable std::shared_mutex CacheGate_;
        Coalescer<QueryResult> Coalescer_;
        std::shared_ptr<Upstream> Upstream_;
        Net::steady_timer MaintenanceTimer_;
        std::shared_ptr<std::atomic<bool>> Alive_;
    };

    namespace
    {
        /**
         * @brief 保留发布失败，缺少失败原因时返回 DNS 失败。
         * @param Failure 发布操作记录的失败。
         * @return 原失败，或默认的 DNS 失败。
         */
        [[nodiscard]] auto PublishedFailureOrDnsFailed(Prism::Fault::Failure Failure) noexcept
            -> Prism::Fault::Failure
        {
            if (Failure.Failed())
            {
                return Failure;
            }
            return {Prism::Fault::Code::DnsFailed};
        }

        [[nodiscard]] auto ContainsAddress(const AddrList& Addresses,
            const Net::ip::address& Address) noexcept
            -> bool
        {
            for (const auto& Entry : Addresses)
            {
                if (Entry == Address)
                    return true;
            }
            return false;
        }
    } // namespace

    [[nodiscard]] auto MergeFamilies(FamilyMergeRequest Request)
        -> QueryResult
    {
        QueryResult Merged;
        Merged.Response = std::move(Request.Primary.Response);
        Merged.ServerAddr = Request.Primary.ServerAddr;
        if (Merged.ServerAddr.empty())
            Merged.ServerAddr = Request.Secondary.ServerAddr;
        Merged.RttMs = std::max(Request.Primary.RttMs, Request.Secondary.RttMs);
        for (const auto& Address : Request.Secondary.Response.Ips)
        {
            if (ContainsAddress(Merged.Response.Ips, Address))
                continue;
            const auto Appended = Merged.Response.Ips.TryAppend(Address, Request.Pool);
            if (!Appended)
            {
                Merged.Error = Appended.error();
                return Merged;
            }
        }
        MergeTtl(Merged.Response, Request.Secondary.Response);
        if (Merged.Response.Ips.Empty() && Request.Primary.Error.Failed())
            Merged.Error = Request.Primary.Error;
        else if (Merged.Response.Ips.Empty() && Request.Secondary.Error.Failed())
            Merged.Error = Request.Secondary.Error;
        return Merged;
    }

    ResolverSharedState::ResolverSharedState(Net::any_io_executor Executor, const ResolveOptions& Options)
        : Cache_(Options.Cache), Coalescer_(Executor, Options.Flight),
          Upstream_(std::make_shared<Upstream>(Executor, Options.Upstream)), MaintenanceTimer_(Executor),
          Alive_(std::make_shared<std::atomic<bool>>(true))
    {
    }

    /**
     * @class ResolverState
     * @brief 拥有 DNS 查询状态、规则快照和后台维护资源。
     * @details 在途查询共享持有状态。
     * @note ContextPin_ 只固定已注册的 IoContextOwner；外部 context 由调用方保活至 Shutdown 完成。
     */
    class ResolverState final
    {
        using FlightPtr = Coalescer<QueryResult>::FlightPtr;

        /** @brief 进入串行查询时，名称是否已完成原样的字面量和规则检查。 */
        enum class NameStage
        {
            /** @brief 原名未变，直接复查缓存和在途查询。 */
            Checked,
            /** @brief 规范化或别名改变了名称，须对新名称检查字面量和规则。 */
            Changed
        };

    public:
        /**
         * @brief 构造（默认配置）
         * @param Executor 执行器
         */
        explicit ResolverState(Net::any_io_executor Executor) : ResolverState(std::move(Executor), Config{})
        {
        }

        /**
         * @brief 构造（完整配置）
         * @param Executor 执行器
         * @param ConfigValue 配置（上游列表 / 策略 / 规则 / 缓存参数）
         */
        explicit ResolverState(Net::any_io_executor Executor, const Config& ConfigValue)
            : ContextPin_(Prism::Executor::IoContextOwner::Find(Executor)), Ex_(std::move(Executor)),
              Config_(ConfigValue), Rules_(Detail::MakeRulesOptions(ConfigValue)),
              Serial_(Prism::Executor::MakeNewStrand(Ex_)), State_(std::make_shared<ResolverSharedState>(Serial_,
                                                  Detail::MakeResolverOptions(ConfigValue))),
              CacheResults_(ResolverCacheView{State_->Cache_, State_->CacheGate_, Pool_,
                  Config_.CacheEnabled, Config_.NegativeOnTimeout, Hits_}),
              Maintenance_(Serial_, State_)
        {
        }

        /**
         * @brief 由强状态 owner 等待维护协程真实完成并保留 typed 失败。
         * @param Owner 在整个等待期间共享持有的解析状态。
         * @return 维护停止结果；未完成或调度失败不伪造成功。
         */
        [[nodiscard]] static auto ShutdownOwned(std::shared_ptr<ResolverState> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Owner->Maintenance_.Shutdown();
        }

        ResolverState(const ResolverState&) = delete;

        auto operator=(const ResolverState&) -> ResolverState& = delete;

        /**
         * @brief 在强状态 owner 内执行完整解析管道。
         * @param Owner 共享解析状态与维护 owner；保活到本次查询完成。
         * @param Host 调用前复制的自有输入域名。
         * @return 调用方拥有的 typed 地址列表；规则 Negative 为成功空表。
         * @details 快查在调用方执行，上游查询在串行执行域运行。
         * @note 失败保留可用的 Native 原因。
         */
        [[nodiscard]] static auto ResolveOwned(std::shared_ptr<ResolverState> Owner, std::string Host)
            -> Net::awaitable<std::expected<AddrList, Prism::Fault::Failure>>
        {
            if (!Owner->State_->Alive_->load(std::memory_order_acquire))
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled,
                    std::make_error_code(std::errc::operation_canceled)});
            }

            // 快路径：IP 字面量、静态规则和共享锁缓存命中直接在调用线程完成，零 strand 切换。
            if (auto Literal = Owner->ResolveLiteralFast(Host))
            {
                co_return std::move(*Literal);
            }
            auto Domain = Prism::Network::DomainName::Parse(Host);
            if (!Domain)
            {
                if (Domain.error().Native)
                {
                    co_return std::unexpected(Detail::ResolverFailureFromNative(Domain.error().Native));
                }
                co_return std::unexpected(Prism::Fault::Failure{Domain.error().Code, {}});
            }
            auto Stage = NameStage::Checked;
            if (Host != Domain->View())
            {
                Host.assign(Domain->View());
                Stage = NameStage::Changed;
            }
            if (auto RuleResult = Owner->ResolveRule(Host, *Domain))
            {
                co_return std::move(*RuleResult);
            }
            if (auto Cached = Owner->CacheResults_.PeekConcurrent(Host))
            {
                co_return std::move(*Cached);
            }
            if (Host != Domain->View())
            {
                Stage = NameStage::Changed;
            }

            const auto Caller = co_await Net::this_coro::executor;
            auto Addresses = std::expected<AddrList, Prism::Fault::Failure>{
                std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::GenericError, {}})};
            try
            {
                Addresses = co_await Net::co_spawn(Owner->Serial_,
                    Owner->ResolveOnSerial(std::move(Host), Stage), Net::use_awaitable);
            }
            catch (const boost::system::system_error& Error)
            {
                Addresses = std::unexpected(Detail::ResolverFailureFromBoost(Error.code()));
            }
            catch (const std::system_error& Error)
            {
                Addresses = std::unexpected(Detail::ResolverFailureFromNative(Error.code()));
            }
            catch (...)
            {
                Addresses = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError, {}});
            }
            co_await Net::dispatch(Caller, Net::use_awaitable);
            co_return std::move(Addresses);
        }

    private:
        /** @brief 调用方线程直接解析数值 IP，无需切 strand 或污染缓存。 */
        [[nodiscard]] auto ResolveLiteralFast(const std::string& Name)
            -> std::optional<std::expected<AddrList, Prism::Fault::Failure>>
        {
            boost::system::error_code Error;
            const auto Literal = Net::ip::make_address(Name, Error);
            if (Error)
                return std::nullopt;
            if (Config_.DisableIpv6 && Literal.is_v6())
                return std::expected<AddrList, Prism::Fault::Failure>{
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Ipv6Disabled, {}})};
            if (Rules_.IsBlacklisted(Literal))
                return std::expected<AddrList, Prism::Fault::Failure>{
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked, {}})};
            AddrList Single;
            const auto Appended = Single.TryAppend(Literal, Pool_);
            if (!Appended)
                return std::expected<AddrList, Prism::Fault::Failure>{std::unexpected(Appended.error())};
            return Single;
        }

        /**
         * @brief 检查规范化或重写后得到的数值地址，按配置写入正缓存。
         * @param Name 调用期间借用的名称。
         * @return 非字面量返回空值，否则返回地址列表或过滤错误。
         */
        [[nodiscard]] auto ResolveLiteral(const std::string& Name)
            -> std::optional<std::expected<AddrList, Prism::Fault::Failure>>
        {
            boost::system::error_code Error;
            const auto Literal = Net::ip::make_address(Name, Error);
            if (Error)
                return std::nullopt;
            if (Config_.DisableIpv6 && Literal.is_v6())
                return std::expected<AddrList, Prism::Fault::Failure>{
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Ipv6Disabled, {}})};
            if (Rules_.IsBlacklisted(Literal))
                return std::expected<AddrList, Prism::Fault::Failure>{
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked, {}})};
            const std::array Addresses{Literal};
            CacheResults_.StorePositive(Name, Addresses, DefaultTtl());
            return CacheResults_.MakeAddressList(Addresses);
        }

        /**
         * @brief 对当前名称应用一次冻结的解析规则。
         * @param[in,out] Name 查询名称，匹配别名时改为目标名称。
         * @param Domain 同步借用的原始规范化名称，供调用者判断名称是否变化。
         * @return 规则直接决定的地址或错误，仍需查询时返回空值。
         */
        [[nodiscard]] auto ResolveRule(std::string& Name, const Prism::Network::DomainName& Domain)
            -> std::optional<std::expected<AddrList, Prism::Fault::Failure>>
        {
            const auto Rule = Rules_.Match(Domain);
            if (!Rule)
            {
                return std::nullopt;
            }
            switch (Rule->Action)
            {
            case RuleAction::Block:
                return std::expected<AddrList, Prism::Fault::Failure>{
                    std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked, {}})};
            case RuleAction::Negative:
                return std::expected<AddrList, Prism::Fault::Failure>{AddrList{}};
            case RuleAction::Rewrite: {
                auto Addresses = FilterIps(Rule->Addresses);
                if (Addresses.empty())
                {
                    return std::expected<AddrList, Prism::Fault::Failure>{
                        std::unexpected(ClassifyEmptyFilterFailure(Rule->Addresses))};
                }
                CacheResults_.StorePositive(Name, Addresses, DefaultTtl());
                return CacheResults_.MakeAddressList(Addresses);
            }
            case RuleAction::Pass:
                break;
            }
            if (Rule->CnameTarget)
            {
                Name.assign(Rule->CnameTarget->View());
            }
            return std::nullopt;
        }

        /**
         * @brief 在解析器串行执行域复查缓存并合并同名查询。
         * @param Name 本协程拥有的规范化名称。
         * @param Stage 调用方检查过的原名是否发生变化。
         * @return 等待缓存、规则或上游返回地址列表，失败时保留解析错误。
         */
        [[nodiscard]] auto ResolveOnSerial(std::string Name, const NameStage Stage)
            -> Net::awaitable<std::expected<AddrList, Prism::Fault::Failure>>
        {
            if (!State_->Alive_->load(std::memory_order_acquire))
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled,
                    std::make_error_code(std::errc::operation_canceled)});
            }
            if (Stage == NameStage::Changed)
            {
                if (auto Literal = ResolveLiteral(Name))
                {
                    co_return std::move(*Literal);
                }
                const auto Domain = Prism::Network::DomainName::Parse(Name);
                if (!Domain)
                {
                    co_return std::unexpected(Domain.error());
                }
                if (auto RuleResult = ResolveRule(Name, *Domain))
                {
                    co_return std::move(*RuleResult);
                }
            }

            if (auto Cached = CacheResults_.Read(Name))
            {
                co_return std::move(*Cached);
            }

            const auto Lookup = State_->Coalescer_.FindCreate(Name, QTypeNum(QType::A));
            if (!Lookup)
            {
                co_return std::unexpected(Lookup.error());
            }
            const auto& Flight = Lookup->Flight;
            std::shared_ptr<const QueryResult> Result;
            if (!Lookup->IsNew)
            {
                const auto Waited = co_await WaitForFlight(Flight);
                if (!Waited)
                {
                    co_return std::unexpected(Waited.error());
                }

                if (auto Cached = CacheResults_.Read(Name))
                {
                    co_return std::move(*Cached);
                }
                if (auto Shared = State_->Coalescer_.GetResult(*Flight))
                {
                    Result = std::move(Shared);
                }
                else
                {
                    const auto Failure = Flight->PublicationFailure();
                    co_return std::unexpected(PublishedFailureOrDnsFailed(Failure));
                }
            }
            else
            {
                /** @brief 在领头查询退出时发布未完成的失败并清理合并项。 */
                struct LeaderPublication final
                {
                    FlightPtr Value;
                    Coalescer<QueryResult>& Owner;
                    Prism::Fault::Failure Failure{Prism::Fault::Code::IoError};

                    ~LeaderPublication()
                    {
                        if (!Value->Ready())
                            Owner.SetFailure(Value, Failure);
                        Owner.CleanupFlight(Value);
                    }
                } Publication{Flight, State_->Coalescer_};

                try
                {
                    Result = co_await RunLeader(Flight, Name);
                }
                catch (const std::bad_alloc&)
                {
                    Publication.Failure = {Prism::Fault::Code::ResourceUnavailable};
                }
                catch (const boost::system::system_error& Error)
                {
                    Publication.Failure = Detail::ResolverFailureFromBoost(Error.code());
                }
                catch (const std::system_error& Error)
                {
                    Publication.Failure = Detail::ResolverFailureFromNative(Error.code());
                }
                catch (...)
                {
                    Publication.Failure = {Prism::Fault::Code::IoError};
                }
            }

            if (!Result)
            {
                const auto Failure = Flight->PublicationFailure();
                co_return std::unexpected(PublishedFailureOrDnsFailed(Failure));
            }
            co_return FinalizeResult(Name, *Result);
        }

    public:
        /**
         * @brief IP 黑名单检查
         * @param Address 已解析的数值地址，同步借用至返回。
         * @return 命中返回 true
         */
        [[nodiscard]] auto IsBlacklisted(const Net::ip::address& Address) const
            -> bool
        {
            return Rules_.IsBlacklisted(Address);
        }

        /**
         * @brief 缓存命中数（含负缓存命中）
         * @return 命中次数
         */
        [[nodiscard]] auto HitCount() const noexcept
            -> std::uint64_t
        {
            return Hits_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 当前缓存条目数
         * @return 条目数
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            std::shared_lock Lock(State_->CacheGate_);
            return State_->Cache_.Size();
        }

        /**
         * @brief 清空缓存
         */
        void Clear()
        {
            std::unique_lock Lock(State_->CacheGate_);
            State_->Cache_.Clear();
        }

    private:
        /// A 记录类型数值
        [[nodiscard]] static constexpr auto QTypeNum(const QType QueryTypeValue)
            -> std::uint16_t
        {
            return static_cast<std::uint16_t>(QueryTypeValue);
        }

        /// 默认正缓存 TTL（响应无 TTL 时兜底）
        [[nodiscard]] auto DefaultTtl() const
            -> std::chrono::seconds
        {
            return std::chrono::seconds(Config_.CacheTtl);
        }

        /// 从查询结果计算缓存 TTL（报文无 TTL 时回退配置默认值）
        [[nodiscard]] auto ResultTtl(const QueryResult& Result) const
            -> std::chrono::seconds
        {
            if (Result.Response.HasTtl)
            {
                return std::chrono::seconds(Result.Response.MinTtl);
            }
            return DefaultTtl();
        }

        /**
         * @brief 等待 single-flight leader 完成
         * @param Flight 共享查询记录
         * @return 等待结束后，成功表示 leader 已发布结果；额度不足、取消或等待失败返回对应错误。
         */
        [[nodiscard]] auto WaitForFlight(FlightPtr Flight)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!Flight->TryAcquireWaiter())
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }

            /** @brief 在等待结束时释放预约并尝试清理合并查询。 */
            struct Waiter final
            {
                FlightPtr Value;
                Coalescer<QueryResult>& Owner;

                ~Waiter()
                {
                    Value->ReleaseWaiter();
                    Owner.CleanupFlight(Value);
                }
            } Reservation{Flight, State_->Coalescer_};

            if (!Flight->Ready())
            {
                boost::system::error_code WaitError;
                co_await Flight->Timer().async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
                if (!!Cancellation.cancelled())
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                if (!Flight->Ready())
                {
                    if (WaitError)
                    {
                        co_return std::unexpected(Detail::ResolverFailureFromBoost(WaitError));
                    }
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                }
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 执行 single-flight leader 查询并发布结果
         * @param Flight 共享查询记录
         * @param Name 已规范化域名
         * @return 上游或操作系统解析结果
         */
        auto RunLeader(FlightPtr Flight, const std::string& Name)
            -> Net::awaitable<std::shared_ptr<const QueryResult>>
        {
            QueryResult Result;
            try
            {
                Result = co_await QueryBothFamilies(Name);
            }
            catch (const std::bad_alloc&)
            {
                Result.Error = Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
            }
            catch (const boost::system::system_error& Error)
            {
                Result.Error = Detail::ResolverFailureFromBoost(Error.code());
            }
            catch (const std::system_error& Error)
            {
                Result.Error = Detail::ResolverFailureFromNative(Error.code());
            }
            catch (...)
            {
                Result.Error = Prism::Fault::Failure{Prism::Fault::Code::IoError, {}};
            }
            State_->Coalescer_.SetResult(Flight, std::move(Result));
            co_return State_->Coalescer_.GetResult(*Flight);
        }

        /**
         * @brief 过滤、缓存并转换最终解析结果
         * @param Name 已规范化域名
         * @param Result 上游查询结果
         * @return 成功返回有界、独占地址列表；失败保留唯一领域类别与原生 cause。
         */
        [[nodiscard]] auto FinalizeResult(const std::string& Name, const QueryResult& Result)
            -> std::expected<AddrList, Prism::Fault::Failure>
        {
            auto Addresses = FilterIps(Result.Response.Ips);
            if (Result.Error.Succeeded() && !Addresses.empty())
            {
                CacheResults_.StorePositive(Name, Addresses, ResultTtl(Result));
                return CacheResults_.MakeAddressList(Addresses);
            }
            if (Detail::IsResolverCancellation(Result.Error))
            {
                return std::unexpected(Result.Error);
            }
            if (Result.Error.Succeeded() && !Result.Response.Ips.Empty())
            {
                const auto FilteredFailure =
                    ClassifyEmptyFilterFailure(Result.Response.Ips, Prism::Fault::Code::DnsFailed);
                CacheResults_.StoreNegative(Name, FilteredFailure);
                return std::unexpected(FilteredFailure);
            }
            CacheResults_.StoreNegative(Name, Result.Error);
            if (Result.Error.Failed())
            {
                return std::unexpected(Result.Error);
            }
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}});
        }

        /**
         * @brief 并发查询 A 与 AAAA 并合并；DisableIpv6 时仅查询 A。
         * @param Name 已规范化域名。
         * @return 等待查询完成后返回合并结果；无地址时保留首个失败，追加地址失败时返回追加错误。
         * @note 两个地址族共享外层 single-flight；合并时去重并保留顺序。
         */
        [[nodiscard]] auto QueryBothFamilies(const std::string& Name)
            -> Net::awaitable<QueryResult>
        {
            using Net::experimental::awaitable_operators::operator&&;
            using Net::experimental::awaitable_operators::operator||;

            if (Config_.DisableIpv6)
            {
                co_return co_await QueryOne(Name, QType::A);
            }
            // RFC 8305 50ms Happy Eyeballs：任一地址族先获得有效地址后，
            // 至多再等待另一地址族 50ms，避免 IPv6/IPv4 黑洞阻塞建连数秒。
            constexpr auto ResolutionDelay = std::chrono::milliseconds(50);
            const auto Executor = co_await Net::this_coro::executor;
            Net::steady_timer CancelA(Executor, Net::steady_timer::time_point::max());
            Net::steady_timer CancelAaaa(Executor, Net::steady_timer::time_point::max());
            bool TriggerA = false;
            bool TriggerAaaa = false;
            bool DoneA = false;
            bool DoneAaaa = false;
            bool GraceArmed = false;
            QueryResult PrimaryResult;
            QueryResult SecondaryResult;
            struct DualFamilyRace final
            {
                ResolverState& Owner;
                const std::string& Name;
                std::chrono::milliseconds ResolutionDelay;
                Net::steady_timer& CancelA;
                Net::steady_timer& CancelAaaa;
                bool& TriggerA;
                bool& TriggerAaaa;
                bool& DoneA;
                bool& DoneAaaa;
                bool& GraceArmed;
                QueryResult& PrimaryResult;
                QueryResult& SecondaryResult;

                static auto WaitGrace(Net::steady_timer& Timer, const bool& Triggered)
                    -> Net::awaitable<void>
                {
                    while (!Triggered)
                    {
                        boost::system::error_code Error;
                        co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
                        if (!!(co_await Net::this_coro::cancellation_state).cancelled())
                        {
                            co_return;
                        }
                    }
                    boost::system::error_code GraceError;
                    co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, GraceError));
                }

                auto RunA()
                    -> Net::awaitable<void>
                {
                    auto Outcome = co_await (Owner.QueryOne(Name, QType::A) || WaitGrace(CancelA, TriggerA));
                    DoneA = true;
                    if (Outcome.index() == 0U)
                    {
                        PrimaryResult = std::move(std::get<0>(Outcome));
                        if (PrimaryResult.Error.Succeeded() && Owner.HasAllowedIp(PrimaryResult.Response.Ips) &&
                            !DoneAaaa && !GraceArmed)
                        {
                            GraceArmed = true;
                            TriggerAaaa = true;
                            CancelAaaa.expires_after(ResolutionDelay);
                        }
                    }
                    if (DoneAaaa)
                    {
                        CancelAaaa.cancel();
                    }
                }

                auto RunAaaa()
                    -> Net::awaitable<void>
                {
                    auto Outcome =
                        co_await (Owner.QueryOne(Name, QType::Aaaa) || WaitGrace(CancelAaaa, TriggerAaaa));
                    DoneAaaa = true;
                    if (Outcome.index() == 0U)
                    {
                        SecondaryResult = std::move(std::get<0>(Outcome));
                        if (SecondaryResult.Error.Succeeded() &&
                            Owner.HasAllowedIp(SecondaryResult.Response.Ips) && !DoneA && !GraceArmed)
                        {
                            GraceArmed = true;
                            TriggerA = true;
                            CancelA.expires_after(ResolutionDelay);
                        }
                    }
                    if (DoneA)
                    {
                        CancelA.cancel();
                    }
                }
            };
            DualFamilyRace Race{*this, Name, ResolutionDelay, CancelA, CancelAaaa, TriggerA, TriggerAaaa,
                DoneA, DoneAaaa, GraceArmed, PrimaryResult, SecondaryResult};
            co_await (Race.RunA() && Race.RunAaaa());
            co_return Detail::MergeFamilies(
                Detail::FamilyMergeRequest{std::move(PrimaryResult), std::move(SecondaryResult), Pool_});
        }

        /**
         * @brief 单类型查询：有上游走 Upstream，否则回退 OS resolver
         * @param Name 已规范化域名
         * @param QueryType 查询类型
         * @return 查询结果
         */
        [[nodiscard]] auto QueryOne(const std::string& Name, const QType QueryType)
            -> Net::awaitable<QueryResult>
        {
            if (!Config_.Servers.empty())
            {
                co_return co_await State_->Upstream_->Resolve(Name, QueryType);
            }
            co_return co_await OsResolve(Name, QueryType);
        }

        /**
         * @brief 使用系统 resolver 解析上游未配置的域名。
         * @param Name 已规范化域名。
         * @param QueryType 待查询的地址族类型。
         * @return 等待解析或超时后返回结果；TimeoutMs 为零时直接返回超时。
         */
        [[nodiscard]] auto OsResolve(const std::string& Name, const QType QueryType)
            -> Net::awaitable<QueryResult>
        {
            using Net::experimental::awaitable_operators::operator||;

            const auto Start = std::chrono::steady_clock::now();
            const auto Executor = Ex_;
            const auto Timeout = std::chrono::milliseconds(Config_.TimeoutMs);
            if (Timeout.count() == 0)
            {
                QueryResult TimedOut;
                TimedOut.Error = Prism::Fault::Failure{Prism::Fault::Code::Timeout, {}};
                co_return TimedOut;
            }
            Net::steady_timer Timer(Executor);
            Timer.expires_after(Timeout);
            auto Outcome =
                co_await (Detail::ResolveOsHost(Detail::OsResolveRequest{Executor, Name, QueryType, Pool_}) ||
                    Timer.async_wait(Net::use_awaitable));
            if (Outcome.index() == 1)
            {
                QueryResult TimedOut;
                TimedOut.Error = Prism::Fault::Failure{Prism::Fault::Code::Timeout, {}};
                co_return TimedOut;
            }
            auto Result = std::move(std::get<0>(Outcome));
            Result.RttMs = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - Start)
                    .count());
            co_return Result;
        }

        /**
         * @brief 过滤结果地址（黑名单剔除，纯地址比较）
         * @tparam AddressRange 只读地址范围；规则地址与唯一应答地址列表共用
         * @param Addresses 原始地址列表
         * @return 过滤后列表
         */
        template <class AddressRange>
        [[nodiscard]] auto ClassifyEmptyFilterFailure(const AddressRange& Addresses,
            const Prism::Fault::Code Fallback = Prism::Fault::Code::UnsupportedAddress) const
            -> Prism::Fault::Failure
        {
            const bool HasBlockedAddress = std::any_of(Addresses.begin(), Addresses.end(),
                [this](const auto& Address) { return Rules_.IsBlacklisted(Address); });
            const bool DisabledIpv6Only = Config_.DisableIpv6 && (Addresses.begin() != Addresses.end()) &&
                std::all_of(Addresses.begin(), Addresses.end(),
                    [](const auto& Address) { return Address.is_v6(); });
            if (HasBlockedAddress)
            {
                return Prism::Fault::Failure{Prism::Fault::Code::Blocked, {}};
            }
            if (DisabledIpv6Only)
            {
                return Prism::Fault::Failure{Prism::Fault::Code::Ipv6Disabled, {}};
            }
            return Prism::Fault::Failure{Fallback, {}};
        }

        template <class AddressRange>
        [[nodiscard]] auto HasAllowedIp(const AddressRange& Addresses) const noexcept
            -> bool
        {
            for (const auto& Address : Addresses)
            {
                if (!Rules_.IsBlacklisted(Address) && !(Config_.DisableIpv6 && Address.is_v6()))
                {
                    return true;
                }
            }
            return false;
        }

        /**
         * @brief 按原顺序保留可用地址，少量地址使用列表内置存储。
         * @tparam AddressRange 来自应答或静态规则的地址范围。
         * @param Addresses 只在调用期间借用的地址列表。
         * @return 拥有过滤后地址的列表，没有可用地址时为空。
         */
        template <class AddressRange>
        [[nodiscard]] auto FilterIps(const AddressRange& Addresses) const
            -> IpList
        {
            IpList Result;
            for (const auto& Address : Addresses)
            {
                if (!Rules_.IsBlacklisted(Address) && !(Config_.DisableIpv6 && Address.is_v6()))
                {
                    Result.push_back(Address);
                }
            }
            return Result;
        }

        std::shared_ptr<Prism::Executor::IoContextOwner> ContextPin_;
        Net::any_io_executor Ex_;
        Config Config_;
        RulesEngine Rules_;                                               ///< 规则引擎（地址/CNAME/黑名单）
        Net::any_io_executor Serial_;                                     ///< 查询、缓存与维护的单一执行序列
        std::shared_ptr<ResolverSharedState> State_;                      ///< 查询资源与维护协程共享状态
        Memory::BytePool Pool_{Memory::BytePoolOptions{.BlockCount = 128}}; ///< 合并与OS回退地址列表的冷池
        std::atomic<std::uint64_t> Hits_{0};                              ///< 缓存命中计数
        CacheResult CacheResults_; ///< 缓存与独占 typed 返回值转换 owner。
        MaintOwner<ResolverSharedState> Maintenance_;
    };

    auto MakeResolverState(Net::any_io_executor Executor, const Config& ConfigValue)
        -> std::shared_ptr<ResolverState>
    {
        return std::make_shared<ResolverState>(std::move(Executor), ConfigValue);
    }

    auto IsResolverBlacklisted(const ResolverState& Owner, const Net::ip::address& Address)
        -> bool
    {
        return Owner.IsBlacklisted(Address);
    }

    auto ResolverHitCount(const ResolverState& Owner) noexcept
        -> std::uint64_t
    {
        return Owner.HitCount();
    }

    auto ResolverSize(const ResolverState& Owner) noexcept
        -> std::size_t
    {
        return Owner.Size();
    }

    auto ClearResolverCache(ResolverState& Owner)
        -> void
    {
        Owner.Clear();
    }
} // namespace Prism::Network::Dns::Detail

namespace Prism::Network::Dns
{
    auto Resolver::Shutdown()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return Detail::ResolverState::ShutdownOwned(State_);
    }

    auto Resolver::AsyncResolve(const std::string_view Host)
        -> Net::awaitable<std::expected<AddrList, Prism::Fault::Failure>>
    {
        return Detail::ResolverState::ResolveOwned(State_, std::string(Host));
    }
} // namespace Prism::Network::Dns
