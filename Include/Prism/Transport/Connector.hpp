/** @file Connector.hpp @brief Asio唯一ABI适配；拥有描述符、关联属性和一次有界scatter缓冲。 */
#pragma once
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/consign.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <new>
#include <span>
#include <tuple>
#include <type_traits>
#include <utility>
namespace Prism::Transport
{
    /**
     * @brief Asio 官方 ABI 的唯一适配层，把 typed 前门转换成 error_code/bytes 完成签名。
     * @details 输入所有权：构造与赋值移交 SharedTransmission 的共享所有权，每个异步操作再把该 shared_ptr
     *          复制进完成 owner，因此载体一定保活到 completion；Buffers 序列只借用到该操作 completion。单缓冲
     *          读直接写入调用方缓冲区，多缓冲读经按需申请、最多 64KiB 的暂存区复制一次，写侧逐缓冲区
     *          调用 WriteExact，故整段序列在 completion 前不得改写或释放。Release() 把所有权整体移出。
     *          输出与错误：ABI 完成只带 (error_code, size)，不另建第二份错误事实，只在最终返回处经
     *          Detail::ToAsioFailure 转换；Native 存在时保持原 category/value，无 Native 时把 EOF、取消、
     *          超时分别映射为 asio::error::eof/operation_aborted/timed_out，供 TLS engine 等官方消费者识别。
     *          底层 typed 的取消、EOF、本地封止与原生错误四类在转换前各自保留 Code 与 Native。
     *          取消：本类型不暴露 Cancel/Close 门面，取消只能来自底层 Transmission::Cancel 或 handler 的
     *          关联 cancellation slot；入队前捕获 total cancellation，操作先 post 回载体 executor，
     *          取消交付一次 Canceled。
     *          半关闭与最终关闭者：Connector 不提供 WriteShutdown，写半关闭必须走 lowest_layer()/底层前门；
     *          本类型只 pin 载体，裸描述符的最终关闭者仍是底层 Transmission 叶子，Close 由该层执行。
     *          executor：get_executor()/操作 executor 固定为 Trans_->Executor()，即载体冷构造时的原域；
     *          完成投递在 handler 的关联 executor 上，要求单一执行域装配。
     * @note 未定义：Release() 之后本对象不保留任何所有权，后续调用会解引用空 shared_ptr，当前代码没有
     *       防御路径；「Release 即终态」是契约要求而非实现保证，留待 M13 决定处置方式。
     */
    class Connector final
    {
    public:
        using ExecutorType = Net::any_io_executor;
        using executor_type = ExecutorType;
        using TransmissionPtr = Prism::SharedTransmission;
        using lowest_layer_type = Prism::Transmission;
        using LowestLayerType = Connector;
        explicit Connector(TransmissionPtr Carrier) : Trans_(std::move(Carrier))
        {
        }
        Connector(Connector&&) noexcept = default;
        auto operator=(Connector&&) noexcept -> Connector& = default;
        [[nodiscard]] auto get_executor() const -> ExecutorType
        {
            return Trans_->Executor();
        }
        [[nodiscard]] auto Executor() const -> ExecutorType
        {
            return get_executor();
        }
        [[nodiscard]] auto lowest_layer() noexcept -> Prism::Transmission&
        {
            return *Trans_;
        }
        [[nodiscard]] auto lowest_layer() const noexcept -> const Prism::Transmission&
        {
            return *Trans_;
        }
        [[nodiscard]] auto LowestLayer() noexcept -> Connector&
        {
            return *this;
        }
        [[nodiscard]] auto LowestLayer() const noexcept -> const Connector&
        {
            return *this;
        }
        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission*
        {
            return Trans_.get();
        }
        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission*
        {
            return Trans_.get();
        }
        [[nodiscard]] auto Transmission() const -> Prism::Transmission&
        {
            return *Trans_;
        }
        [[nodiscard]] auto Release() -> TransmissionPtr
        {
            return std::move(Trans_);
        }
        /** @brief ABI方法不另建错误事实；只在最终返回时把IoResult转换成Asio签名。 */
        template <class Buffers, class Token>
        auto async_read_some(const Buffers& Sequence, Token&& Handler)
        {
            return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                Initiation<Buffers, true>{Input<Buffers>{Trans_, Sequence}}, Handler);
        }
        template <class Buffers, class Token>
        auto async_write_some(const Buffers& Sequence, Token&& Handler)
        {
            return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                Initiation<Buffers, false>{Input<Buffers>{Trans_, Sequence}}, Handler);
        }
        [[nodiscard]] auto ReadExact(std::span<std::byte> Buffer) -> Net::awaitable<IoResult>
        {
            return Trans_->ReadExact(Buffer);
        }
        [[nodiscard]] auto WriteExact(std::span<const std::byte> Buffer) -> Net::awaitable<IoResult>
        {
            return Trans_->WriteExact(Buffer);
        }

    private:
        template <class Buffers>
        struct Input final
        {
            TransmissionPtr Carrier;
            Buffers Sequence;
        };
        /** @brief 懒发起时才绑定真实 handler，并保活载体与关联执行域至回调返回。 */
        template <class Buffers, bool Reading>
        struct Initiation
        {
            Input<Buffers> Request;
            using executor_type = Net::any_io_executor;
            [[nodiscard]] auto get_executor() const -> executor_type
            {
                return Request.Carrier->Executor();
            }
            template <class Handler>
            auto operator()(Handler&& Callback) -> void
            {
                const auto Executor = Request.Carrier->Executor();
                const auto UserExecutor = Net::get_associated_executor(Callback, Executor);
                auto Bound = Net::bind_executor(UserExecutor, std::forward<Handler>(Callback));
                auto Completion =
                    Net::consign(std::move(Bound), Request.Carrier, Net::make_work_guard(UserExecutor));
                if constexpr (Reading)
                    Net::async_initiate<decltype(Completion), void(boost::system::error_code, std::size_t)>(
                        Net::co_composed<void(boost::system::error_code, std::size_t)>(ReadOperation{},
                            Executor),
                        Completion, std::move(Request));
                else
                    Net::async_initiate<decltype(Completion), void(boost::system::error_code, std::size_t)>(
                        Net::co_composed<void(boost::system::error_code, std::size_t)>(WriteOperation{},
                            Executor),
                        Completion, std::move(Request));
            }
        };
        template <class Buffers>
        struct ScatterRequest final
        {
            Input<Buffers> Data;
            std::size_t Size;
            /** @brief 借用外层组合仍存活的取消状态，覆盖子槽安装前的同步取消。 */
            Net::cancellation_state Parent;
            Net::cancellation_state Queued;

            [[nodiscard]] auto IsCanceled() const noexcept -> bool
            {
                return !!Parent.cancelled() || !!Queued.cancelled();
            }
        };
        template <class State>
        [[nodiscard]] static auto ParentCancellation(const State& Operation) noexcept
            -> Net::cancellation_state
        {
            if constexpr (requires { Operation.get_cancellation_state(); })
                return Operation.get_cancellation_state();
            return {};
        }
        /** @brief 在载体域保留多缓冲暂存区，并按真实回执复制字节与错误。 */
        struct ReadScatterOperation final
        {
            /** @brief 判断外层、排队和本次组合是否已收到取消。 */
            template <class State, class Buffers>
            [[nodiscard]] static auto IsCanceled(const State& Operation,
                const ScatterRequest<Buffers>& Request) noexcept -> bool
            {
                return Request.IsCanceled() || !!Operation.cancelled();
            }
            template <class State, class Buffers>
            auto operator()(State Operation, ScatterRequest<Buffers> Request) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                if (IsCanceled(Operation, Request))
                    co_return std::tuple{IoResult{0, {Fault::Code::Canceled}}};
                std::array<std::byte, 1024U> Inline;
                std::unique_ptr<std::byte[]> Large;
                const auto Capacity = (std::min)(Request.Size, std::size_t{64U * 1024U});
                auto* Storage = Inline.data();
                if (Capacity > Inline.size())
                {
                    Large.reset(new (std::nothrow) std::byte[Capacity]);
                    if (!Large)
                        co_return std::tuple{IoResult{0, {Fault::Code::ResourceUnavailable}}};
                    Storage = Large.get();
                }
                if (IsCanceled(Operation, Request))
                    co_return std::tuple{IoResult{0, {Fault::Code::Canceled}}};
                const auto Result =
                    co_await Request.Data.Carrier->ReadSome(std::span(Storage, Capacity), Net::deferred);
                if (Result.Bytes > Capacity)
                    co_return std::tuple{IoResult{0, {Fault::Code::InvalidArgument}}};
                if (Result.Bytes != 0)
                    Net::buffer_copy(Request.Data.Sequence, Net::buffer(Storage, Result.Bytes));
                co_return std::tuple{Result};
            }
        };
        template <class Buffers>
        struct ScatterStart final
        {
            ExecutorType Domain;
            ScatterRequest<Buffers> Request;
            Prism::Transmission::Completion Handler;
            auto operator()() -> void
            {
                if (Request.IsCanceled())
                {
                    Prism::Transmission::PostResult(Domain, std::move(Handler), {0, {Fault::Code::Canceled}});
                    return;
                }
                Prism::Transmission::Completion Routed(
                    Detail::OriginalCompletion(Domain, std::move(Handler)));
                Net::async_initiate<Prism::Transmission::Completion, void(IoResult)>(
                    Net::co_composed<void(IoResult)>(ReadScatterOperation{}, Domain), Routed,
                    std::move(Request));
            }
        };
        template <class Buffers>
        struct ScatterInitiation final
        {
            ScatterRequest<Buffers> Request;
            using executor_type = ExecutorType;
            [[nodiscard]] auto get_executor() const -> executor_type
            {
                return Request.Data.Carrier->Executor();
            }
            template <class Handler>
            auto operator()(Handler&& Callback) -> void
            {
                const auto Domain = Request.Data.Carrier->Executor();
                const auto UserExecutor = Net::get_associated_executor(Callback, Domain);
                Prism::Transmission::Completion Bound(
                    Net::bind_executor(UserExecutor, std::forward<Handler>(Callback)));
                Detail::QueuedCompletion Queued(std::move(Bound));
                Request.Queued = Queued.Cancellation();
                Prism::Transmission::Completion Ready(std::move(Queued));
                const auto Allocator = Net::get_associated_allocator(Ready);
                Net::post(Domain,
                    Net::bind_allocator(Allocator,
                        ScatterStart<Buffers>{Domain, std::move(Request), std::move(Ready)}));
            }
        };
        /** @brief 排队前捕获取消，在载体域发起多缓冲读。 */
        template <class Buffers, class Token>
        static auto ReadScatter(ScatterRequest<Buffers> Request, Token&& Handler)
        {
            return Net::async_initiate<Token, void(IoResult)>(ScatterInitiation<Buffers>{std::move(Request)},
                Handler);
        }
        struct ReadOperation final
        {
            template <class State, class Buffers>
            auto operator()(State Operation, Input<Buffers> Request) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                const auto Parent = ParentCancellation(Operation);
                co_await Net::post(Request.Carrier->Executor(), Net::deferred);
                const auto Size = Net::buffer_size(Request.Sequence);
                if (Size == 0)
                {
                    co_return std::tuple{boost::system::error_code{}, std::size_t{0}};
                }
                auto Begin = Net::buffer_sequence_begin(Request.Sequence);
                const auto End = Net::buffer_sequence_end(Request.Sequence);
                auto Next = Begin;
                ++Next;
                IoResult Result;
                if (Next == End)
                {
                    const Net::mutable_buffer Buffer(*Begin);
                    Result = co_await Request.Carrier->ReadSome(
                        std::span<std::byte>(static_cast<std::byte*>(Buffer.data()), Buffer.size()),
                        Net::deferred);
                }
                else
                {
                    Result = co_await ReadScatter(
                        ScatterRequest<Buffers>{std::move(Request), Size, Parent, {}}, Net::deferred);
                }
                co_return std::tuple{Detail::ToAsioFailure(Result.Failure), Result.Bytes};
            }
        };
        struct WriteOperation final
        {
            template <class State, class Buffers>
            auto operator()(State Operation, Input<Buffers> Request) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                // 自动取消完成会把已写出的字节替换为零；由本层返回累计进度。
                Operation.complete_if_cancelled(false);
                co_await Net::post(Request.Carrier->Executor(), Net::deferred);
                IoResult Result;
                for (auto It = Net::buffer_sequence_begin(Request.Sequence),
                          End = Net::buffer_sequence_end(Request.Sequence);
                    It != End; ++It)
                {
                    if (!!Operation.cancelled())
                    {
                        Result.Failure = {Fault::Code::Canceled};
                        break;
                    }
                    const Net::const_buffer Buffer(*It);
                    auto Part = co_await Request.Carrier->WriteExact(
                        std::span<const std::byte>(static_cast<const std::byte*>(Buffer.data()),
                            Buffer.size()),
                        Net::deferred);
                    Result.Bytes += Part.Bytes;
                    Result.Failure = Part.Failure;
                    if (Result.Failure.Failed())
                        break;
                }
                co_return std::tuple{Detail::ToAsioFailure(Result.Failure), Result.Bytes};
            }
        };
        TransmissionPtr Trans_;
    };
} // namespace Prism::Transport
