/**
 * @file State.hpp
 * @brief DNS 多上游查询的共享状态所有者。
 * @details 单上游传输与超时由 QueryExec 管理。
 */

#pragma once

#include <Prism/Infra/Fault/Category.hpp>
#include <Prism/Network/Dns/Detail/Resolve/Fallback.hpp>
#include <Prism/Network/Dns/Detail/Resolve/QueryExec.hpp>
#include <Prism/Network/Dns/Detail/Resolve/QueryIds.hpp>
#include <Prism/Network/Dns/Detail/ResolveFault.hpp>
#include <Prism/Network/Dns/Message/Answer.hpp>
#include <Prism/Network/Dns/Message/QueryKey.hpp>
#include <Prism/Network/Dns/Upstream/Types.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/steady_timer.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Network::Dns
{
    class Upstream;
}

namespace Prism::Network::Dns::Detail
{
    /** @brief DNS 查询在异步边界接管的输入及调用对象所有权。 */
    struct UpstreamRequest final
    {
        /** @brief 自有的待解析域名。 */
        std::string Domain;
        /** @brief DNS 查询类型。 */
        QType QueryType;
        /** @brief 公开门面的共享 owner；非空表示门面由 shared_ptr 持有，多上游并发查询要求非空。 */
        std::shared_ptr<Prism::Network::Dns::Upstream> FacadeOwner;
    };

    namespace Net = boost::asio;

    /**
     * @class UpstreamState
     * @brief 异步 DNS 多上游查询的共享状态所有者。
     * @details 状态设置与查询须在同一串行域调用。
     * @note 单个 io_context 的多线程 run 不构成串行调用；Resolver 通过 Serial_ 提供此执行域。
     *       socket 生命周期由 QueryExec、连接池及传输 owner 管理；DNS 查询不暴露流式半关闭。
     */
    class UpstreamState final
    {
    public:
        /**
         * @brief 构造查询客户端
         * @param Executor 执行器
         * @param Options 上游服务器、策略、超时和连接池配置
         */
        explicit UpstreamState(Net::any_io_executor Executor, UpstreamOptions Options = {});

        /**
         * @brief 替换上游服务器列表
         * @param Servers 新列表
         */
        auto SetServers(const std::vector<Server>& Servers)
            -> void;

        /**
         * @brief 设置解析策略
         * @param QueryMode Fallback、First 或 Fastest
         */
        auto SetMode(const Mode QueryMode)
            -> void;

        /**
         * @brief 设置默认超时
         * @param Timeout 毫秒数
         */
        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void;

        /**
         * @brief 返回当前上游数量
         * @return 上游服务器列表大小
         */
        [[nodiscard]] auto ServerCount() const
            -> std::size_t;

        /**
         * @brief 返回闲置连接总数
         * @return TCP、DoT、DoH 三池合计的闲置连接数
         */
        [[nodiscard]] auto IdleConnCount() const
            -> std::size_t;

        /**
         * @brief 清理全部过期闲置连接
         * @return 清理数量
         */
        auto ClearIdleConns()
            -> std::size_t;

        /**
         * @brief 在返回 awaitable 前接管状态、域名和原门面所有者。
         * @param Owner 共享持有查询状态；覆盖本协程及全部 nested query 的真实退栈。
         * @param Request 自有域名、查询类型及原公开对象所有者；整个异步过程保持有效。
         * @return 等待查询结束后返回结果；上游失败保留原始错误类别和值。
         * @note 构建查询和 ID 预约保持至全部传输任务完成；并发策略会取消并等待未选中任务退栈。
         */
        [[nodiscard]] static auto ResolveOwned(std::shared_ptr<UpstreamState> Owner, UpstreamRequest Request)
            -> Net::awaitable<QueryResult>;

    private:
        /** @brief 一次查询的拥有型 wire、完整问题身份和真实在途 ID 预约；预约覆盖全部传输退栈。 */
        struct EncodedQuery final
        {
            /** @brief 保存构建查询的固定缓冲。 */
            std::array<std::uint8_t, 320> Wire{};
            /** @brief 构建查询的有效字节数。 */
            std::size_t Size{0};
            /** @brief 查询名称、类型和问题身份。 */
            QueryKey Identity;
            /** @brief 持有到全部在途传输结束的查询 ID 预约。 */
            QueryIdReservation Reservation;

            /**
             * @brief 接管查询名称和在途 ID 预约。
             * @param Name 移交给问题身份的域名。
             * @param Parameters 查询标识、类型和类别等构建参数。
             * @param Lease 保持到查询结束的 ID 预约。
             */
            EncodedQuery(Prism::Network::DomainName Name, QueryParameters Parameters,
                QueryIdReservation Lease)
                : Identity(std::move(Name), Parameters), Reservation(std::move(Lease))
            {
            }

            /**
             * @brief 借用已构建的查询字节。
             * @return 有效字节的只读视图；不超过本对象生命周期，重新构建会改变内容。
             */
            [[nodiscard]] auto Bytes() const noexcept
                -> std::span<const std::uint8_t>
            {
                return std::span<const std::uint8_t>(Wire).first(Size);
            }
        };

        /**
         * @brief 构建标准查询并追加 EDNS0 OPT，声明 1232 字节 UDP 预算。
         * @param[in,out] Query 提供问题身份并接收构建结果。
         * @return 构建和追加成功时为 true，否则为 false；失败时缓冲可能已部分写入。
         */
        [[nodiscard]] static auto EncodeQuery(EncodedQuery& Query) noexcept
            -> bool
        {
            const auto Encoded = Query.Identity.Encode(std::span<std::uint8_t>(Query.Wire));
            if (!Encoded)
                return false;
            auto Offset = *Encoded;
            if (Query.Wire.size() - Offset < 11)
                return false;
            const std::array<std::uint8_t, 11> Opt{0, 0, 0x29, 0x04, 0xD0, 0, 0, 0, 0, 0, 0};
            std::memcpy(Query.Wire.data() + Offset, Opt.data(), Opt.size());
            Offset += Opt.size();
            // ARCOUNT 是网络字节序的 16 位计数。本次只追加一条 OPT 记录。
            Query.Wire[10] = 0;
            Query.Wire[11] = 1;
            Query.Size = Offset;
            return true;
        }

        /**
         * @brief 顺序尝试所有上游
         * @param Query 拥有型构建查询；在途 ID 预约随 共享所有者保留至全部 I/O 退栈
         * @return 首个成功结果；全部失败返回最后一个结果
         * @note 每次尝试的绝对 deadline 由 QueryExec 处理，Fallback 不再叠加超时层。
         */
        [[nodiscard]] auto ResolveFallback(std::shared_ptr<EncodedQuery> Query)
            -> Net::awaitable<QueryResult>
        {
            auto QueryFunction =
                [this](const Server& ServerConfig,
                    const std::shared_ptr<EncodedQuery>& Value) -> Net::awaitable<QueryResult>
            { co_return co_await Query_.Query(ServerConfig, Value->Bytes(), Value->Identity); };
            co_return co_await Prism::Network::Dns::Detail::ResolveFallback(
                FallbackRequest{Servers_, std::move(Query), std::move(QueryFunction)});
        }

        /**
         * @brief 持有一次并发查询的输入、结果和完成状态。
         * @tparam CompletionTimer 唤醒查询等待方的定时器类型。
         * @details 退出时须收口已启动的查询。
         */
        template <typename CompletionTimer>
        struct ConcurrentResolveState final
        {
            /** @brief 使查询状态在所有 worker 退出前保持有效。 */
            std::shared_ptr<UpstreamState> Owner;
            /** @brief 执行并发上游查询的执行器。 */
            Net::any_io_executor Executor;
            /** @brief 本批次使用的上游服务器快照。 */
            std::vector<Server> Servers;
            /** @brief 本批次使用的结果选择策略。 */
            Mode ModeValue{Mode::Fastest};
            /** @brief 共享持有的构建查询和 ID 预约。 */
            std::shared_ptr<EncodedQuery> Query;
            /** @brief 各上游对应的结果槽位。 */
            std::shared_ptr<std::vector<QueryResult>> Results;
            /** @brief 各结果槽位是否已发布。 */
            std::shared_ptr<std::vector<std::atomic_bool>> Ready;
            /** @brief 已经完成的 worker 数。 */
            std::shared_ptr<std::atomic<std::size_t>> Completed;
            /** @brief 用于唤醒等待方的完成通知定时器。 */
            std::shared_ptr<CompletionTimer> Completion;
            /** @brief 已登记 worker 的取消信号。 */
            std::shared_ptr<std::vector<std::shared_ptr<Net::cancellation_signal>>> Cancels;
            /** @brief 待启动的上游总数。 */
            std::size_t Total{0};
            /** @brief 成功启动并需等待退出的 worker 数。 */
            std::size_t Started{0};
            /** @brief 启动 worker 时记录的首个异常。 */
            std::exception_ptr StartFailure;
            /** @brief 通知等待方失败时记录的首个异常。 */
            std::exception_ptr NotificationFailure;
        };

        /**
         * @brief 一条并发上游查询的输入。
         * @tparam CompletionTimer 批次使用的完成通知定时器类型。
         */
        template <typename CompletionTimer>
        struct ConcurrentQueryJob final
        {
            /** @brief 保持批次和共享状态有效。 */
            std::shared_ptr<ConcurrentResolveState<CompletionTimer>> Batch;
            /** @brief 本 worker 使用的上游服务器配置。 */
            Server ServerConfig;
            /** @brief 本 worker 对应的结果槽位。 */
            std::size_t Index{0};
        };

        /**
         * @brief 执行一条并发上游查询并保存结果。
         * @tparam CompletionTimer 批次使用的完成通知定时器类型。
         * @param Job 按值拥有的查询输入、结果槽位和完成 owner。
         * @return worker 完成后返回；单条查询异常转换为该上游的 IoError 结果。
         */
        template <typename CompletionTimer>
        [[nodiscard]] static auto RunQueryJob(ConcurrentQueryJob<CompletionTimer> Job)
            -> Net::awaitable<void>
        {
            const auto Batch = Job.Batch;
            try
            {
                (*Batch->Results)[Job.Index] = co_await Batch->Owner->Query_.Query(Job.ServerConfig,
                    Batch->Query->Bytes(), Batch->Query->Identity);
            }
            catch (...)
            {
                QueryResult Failed;
                Failed.ServerAddr = std::move(Job.ServerConfig.Address);
                Failed.Error = Prism::Fault::Failure{Prism::Fault::Code::IoError, {}};
                (*Batch->Results)[Job.Index] = std::move(Failed);
            }
        }

        /**
         * @brief 在协程完成回调中发布结果并唤醒等待者。
         * @tparam CompletionTimer 批次使用的完成通知定时器类型。
         * @param Batch 共享持有的查询批次。
         * @param Index 已完成查询的结果槽位。
         * @param Exception 协程退出时交付的异常指针。
         * @details 先发布结果和计数，再尝试唤醒。
         */
        template <typename CompletionTimer>
        static auto CompleteQueryJob(const std::shared_ptr<ConcurrentResolveState<CompletionTimer>>& Batch,
            const std::size_t Index, std::exception_ptr Exception) noexcept
            -> void
        {
            if (Exception)
            {
                QueryResult Failed;
                Failed.ServerAddr = std::move(Batch->Servers[Index].Address);
                Failed.Error = Prism::Fault::Failure{Prism::Fault::Code::IoError, {}};
                (*Batch->Results)[Index] = std::move(Failed);
            }
            (*Batch->Ready)[Index].store(true, std::memory_order_release);
            Batch->Completed->fetch_add(1, std::memory_order_release);
            try
            {
                (void)Batch->Completion->cancel();
            }
            catch (...)
            {
                if (!Batch->NotificationFailure)
                    Batch->NotificationFailure = std::current_exception();
                try
                {
                    (void)Batch->Completion->expires_at(Net::steady_timer::time_point::min());
                }
                catch (...)
                {
                }
            }
        }

        /**
         * @brief 启动 batch 中所有 worker，并记录真实 Started 数量和启动异常。
         * @tparam CompletionTimer 批次使用的完成通知定时器类型。
         * @param Batch 按值拥有 server snapshot、executor 和全部完成 owner 的状态。
         * @note 失败仅记录，调用方须取消并等待已启动的部分。
         */
        template <typename CompletionTimer>
        static auto StartWorkers(const std::shared_ptr<ConcurrentResolveState<CompletionTimer>>& Batch)
            -> void
        {
            for (std::size_t Index = 0; Index < Batch->Total; ++Index)
            {
                std::shared_ptr<Net::cancellation_signal> Cancel;
                bool Registered = false;
                try
                {
                    const auto ServerConfig = Batch->Servers[Index];
                    Cancel = std::make_shared<Net::cancellation_signal>();
                    Batch->Cancels->push_back(Cancel);
                    Registered = true;
                    auto Job = ConcurrentQueryJob<CompletionTimer>{Batch, ServerConfig, Index};
                    Net::co_spawn(Batch->Executor, RunQueryJob(std::move(Job)),
                        Net::bind_cancellation_slot(Cancel->slot(), [Batch, Index](std::exception_ptr Error)
                            { CompleteQueryJob(Batch, Index, std::move(Error)); }));
                    ++Batch->Started;
                }
                catch (...)
                {
                    if (Registered)
                    {
                        Batch->Cancels->pop_back();
                    }
                    if (!Batch->StartFailure)
                    {
                        Batch->StartFailure = std::current_exception();
                    }
                    break;
                }
            }
        }

        /**
         * @brief 对每个已启动 worker 发出取消，并保留首个取消失败。
         * @tparam CompletionTimer 批次使用的完成通知定时器类型。
         * @param Batch 整个并发查询的共享 owner state。
         * @param Failure 已记录的 caller/start 异常；只在为空时记录取消异常。
         * @note 每个 signal 都会尝试，不因首个异常跳过其他 worker。
         */
        template <typename CompletionTimer>
        static auto CancelWorkers(const std::shared_ptr<ConcurrentResolveState<CompletionTimer>>& Batch,
            std::exception_ptr& Failure) noexcept
            -> void
        {
            for (const auto& Signal : *Batch->Cancels)
            {
                try
                {
                    Signal->emit(Net::cancellation_type::all);
                }
                catch (...)
                {
                    if (!Failure)
                    {
                        Failure = std::current_exception();
                    }
                }
            }
        }

        /**
         * @brief 在 caller cancellation 已屏蔽后等待已启动 worker 全部真正收口。
         * @tparam CompletionTimer 批次使用的完成通知定时器类型。
         * @param Batch 整个并发查询的共享 owner state。
         * @return 所有 worker 发出完成通知后返回。
         * @note 只等待 Started，不把未成功 co_spawn 的 worker 伪造为已启动。
         */
        template <typename CompletionTimer>
        [[nodiscard]] static auto JoinWorkers(
            const std::shared_ptr<ConcurrentResolveState<CompletionTimer>>& Batch)
            -> Net::awaitable<void>
        {
            while (Batch->Completed->load(std::memory_order_acquire) < Batch->Started)
            {
                (void)Batch->Completion->expires_at(Net::steady_timer::time_point::max());
                boost::system::error_code WaitError;
                co_await Batch->Completion->async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
                if (WaitError && WaitError != Net::error::operation_aborted)
                {
                    throw boost::system::system_error(WaitError);
                }
            }
            co_return;
        }

        /**
         * @brief 按上游顺序查找已完成且含地址的成功结果。
         * @tparam CompletionTimer 批次使用的完成通知定时器类型。
         * @param Batch 共享持有的查询批次。
         * @return 找到时返回结果槽位；没有符合条件的结果时返回空值。
         */
        template <typename CompletionTimer>
        [[nodiscard]] static auto FindFirstSuccess(
            const std::shared_ptr<ConcurrentResolveState<CompletionTimer>>& Batch)
            -> std::optional<std::size_t>
        {
            for (std::size_t Index = 0; Index < Batch->Started; ++Index)
            {
                if (!(*Batch->Ready)[Index].load(std::memory_order_acquire))
                    continue;
                const auto& Result = (*Batch->Results)[Index];
                if (Result.Error.Succeeded() && !Result.Response.Ips.Empty())
                    return Index;
            }
            return std::nullopt;
        }

        /**
         * @brief 并发查询所有上游并选择结果。
         * @param Query 批次持有的构建查询及在途 ID 预约。
         * @param Owner 保持 Upstream 和 QueryExec 存活的所有者。
         * @return 等待查询及必要的收尾后返回结果；调度或等待异常向调用方传播。
         * @details 提前选定结果或取消后会等待已启动的查询收尾。
         */
        [[nodiscard]] auto ResolveConcurrent(std::shared_ptr<EncodedQuery> Query,
            std::shared_ptr<UpstreamState> Owner)
            -> Net::awaitable<QueryResult>;

        /** @brief 执行 DNS 查询的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 当前配置的上游服务器列表。 */
        std::vector<Server> Servers_;
        /** @brief 当前配置的查询选择策略。 */
        Mode Mode_;
        /** @brief 拥有单上游传输及连接池的查询执行器。 */
        QueryExec Query_;
        /** @brief 管理在途 DNS 查询 ID 的预约池。 */
        QueryIds Ids_{4096};
    };

} // namespace Prism::Network::Dns::Detail

#include <Prism/Network/Dns/Detail/Upstream/Resolve.hpp>
