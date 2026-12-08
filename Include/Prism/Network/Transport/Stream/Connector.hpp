/** @file Connector.hpp @brief Asio唯一ABI适配；拥有描述符、关联属性和一次有界scatter缓冲。 */
#pragma once
#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/bind_allocator.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/consign.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <memory>
#include <new>
#include <span>
#include <tuple>
#include <utility>

namespace Prism::Transport
{
    /**
     * @brief 将载体 I/O 适配为 Asio 的错误码和字节数完成签名。
     * @details 底层 I/O 在载体原执行域发起。
     * @note 操作保活载体至完成；结果在处理器的关联执行域交付。
     *       关闭和半关闭由底层载体负责，Release 后不得再使用本对象。
     */
    class Connector final
    {
    public:
        /** @brief 载体执行器类型。 */
        using ExecutorType = Net::any_io_executor;
        /** @brief Asio 关联执行器类型。 */
        using executor_type = ExecutorType;
        /** @brief 共享载体句柄类型。 */
        using CarrierPtr = Prism::SharedIoTransport;
        /** @brief Asio 底层载体类型。 */
        using lowest_layer_type = Prism::IoTransport;
        /** @brief 本适配层的类型。 */
        using LowestLayerType = Connector;

        /**
         * @brief 接管载体的共享句柄。
         * @param Carrier 要适配的载体，不能为空。
         */
        explicit Connector(CarrierPtr Carrier) : Trans_(std::move(Carrier))
        {
        }

        /**
         * @brief 移交适配器持有的载体。
         * @param 1 移出载体的适配器。
         */
        Connector(Connector&&) noexcept = default;

        /**
         * @brief 移动赋值适配器持有的载体。
         * @param 1 移出载体的适配器。
         * @return 当前适配器。
         */
        auto operator=(Connector&&) noexcept -> Connector& = default;

        /**
         * @brief 获取 Asio 使用的载体执行器。
         * @return 载体的执行器句柄。
         */
        [[nodiscard]] auto get_executor() const
            -> ExecutorType
        {
            assert(Trans_ && "Connector used after Release()");
            return Trans_->Executor();
        }

        /**
         * @brief 获取载体执行器。
         * @return 载体的执行器句柄。
         */
        [[nodiscard]] auto Executor() const
            -> ExecutorType
        {
            return get_executor();
        }

        /**
         * @brief 获取 Asio 使用的底层载体。
         * @return 借用的载体引用；使用期间须保持载体存活。
         */
        [[nodiscard]] auto lowest_layer() noexcept
            -> Prism::IoTransport&
        {
            assert(Trans_ && "Connector used after Release()");
            return *Trans_;
        }

        /**
         * @brief 获取 Asio 使用的只读底层载体。
         * @return 借用的载体引用；使用期间须保持载体存活。
         */
        [[nodiscard]] auto lowest_layer() const noexcept
            -> const Prism::IoTransport&
        {
            assert(Trans_ && "Connector used after Release()");
            return *Trans_;
        }

        /**
         * @brief 获取当前适配层。
         * @return 当前对象的借用引用。
         */
        [[nodiscard]] auto LowestLayer() noexcept
            -> Connector&
        {
            return *this;
        }

        /**
         * @brief 获取当前适配层的只读引用。
         * @return 当前对象的借用引用。
         */
        [[nodiscard]] auto LowestLayer() const noexcept
            -> const Connector&
        {
            return *this;
        }

        /**
         * @brief 获取下一层载体。
         * @return 借用的载体指针；使用期间须保持载体存活。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport*
        {
            assert(Trans_ && "Connector used after Release()");
            return Trans_.get();
        }

        /**
         * @brief 获取只读的下一层载体。
         * @return 借用的载体指针；使用期间须保持载体存活。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport*
        {
            assert(Trans_ && "Connector used after Release()");
            return Trans_.get();
        }

        /**
         * @brief 获取底层载体。
         * @return 借用的载体引用；使用期间须保持载体存活。
         */
        [[nodiscard]] auto Carrier() const
            -> Prism::IoTransport&
        {
            assert(Trans_ && "Connector used after Release()");
            return *Trans_;
        }

        /**
         * @brief 移出本对象持有的载体句柄。
         * @return 移出的共享载体句柄。
         * @note 不等待已创建的操作，借用缓冲仍须按相应操作的契约保留。
         */
        [[nodiscard]] auto Release()
            -> CarrierPtr
        {
            return std::move(Trans_);
        }

        /**
         * @brief 按 Asio 接口读取一批字节。
         * @tparam Buffers 可写缓冲序列类型。
         * @tparam Token Asio 完成令牌类型。
         * @param Sequence 缓冲序列，其底层内存须保持有效至操作完成。
         * @param Handler 完成令牌，结果交付错误码和读取字节数。
         * @return 由完成令牌决定的异步结果。
         * @details 多缓冲读取的暂存区最多 64 KiB。
         */
        template <class Buffers, class Token>
        auto async_read_some(const Buffers& Sequence, Token&& Handler)
        {
            if (!ScatterCache_)
            {
                try
                {
                    ScatterCache_ = std::make_shared<Detail::ScatterCache>();
                }
                catch (...)
                {
                }
            }
            return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                Initiation<Buffers, true>{Input<Buffers>{Trans_, Sequence}, ScatterCache_}, Handler);
        }

        /**
         * @brief 按 Asio 接口写入缓冲序列。
         * @tparam Buffers 只读缓冲序列类型。
         * @tparam Token Asio 完成令牌类型。
         * @param Sequence 缓冲序列，其底层内存须保持有效且不变至操作完成。
         * @param Handler 完成令牌，结果交付错误码和已处理字节数。
         * @return 由完成令牌决定的异步结果。
         * @details 逐段写入并在失败时保留累计进度。
         */
        template <class Buffers, class Token>
        auto async_write_some(const Buffers& Sequence, Token&& Handler)
        {
            return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                Initiation<Buffers, false>{Input<Buffers>{Trans_, Sequence}}, Handler);
        }

        /**
         * @brief 等待读取指定长度的字节。
         * @param Buffer 借用的可写缓冲，保持有效至操作完成。
         * @return 等待读取结束，返回实际字节数及失败原因。
         */
        [[nodiscard]] auto ReadExact(std::span<std::byte> Buffer)
            -> Net::awaitable<IoResult>
        {
            assert(Trans_ && "Connector used after Release()");
            return Trans_->ReadExact(Buffer);
        }

        /**
         * @brief 等待写入指定长度的字节。
         * @param Buffer 借用的只读缓冲，保持有效且不变至操作完成。
         * @return 等待写入结束，返回实际字节数及失败原因。
         */
        [[nodiscard]] auto WriteExact(std::span<const std::byte> Buffer)
            -> Net::awaitable<IoResult>
        {
            assert(Trans_ && "Connector used after Release()");
            return Trans_->WriteExact(Buffer);
        }

    private:
        /**
         * @brief 保存载体和借用用户内存的缓冲序列。
         * @tparam Buffers Asio 缓冲序列类型。
         */
        template <class Buffers>
        struct Input final
        {
            /** @brief 操作期间持有的载体。 */
            CarrierPtr Carrier;
            /** @brief 按值保存的缓冲序列；其指向的内存仍由调用方保活。 */
            Buffers Sequence;
        };

        /**
         * @brief 懒发起时绑定 handler，并保活载体与关联执行域至回调返回。
         * @tparam Buffers Asio 缓冲序列类型。
         * @tparam Reading 是否发起读取，否则发起写入。
         */
        template <class Buffers, bool Reading>
        struct Initiation
        {
            /** @brief 待发起的载体及缓冲序列。 */
            Input<Buffers> Request;
            /** @brief 读取时可选复用的多缓冲暂存池。 */
            std::shared_ptr<Detail::ScatterCache> Cache{};
            /** @brief Asio 关联执行器类型。 */
            using executor_type = Net::any_io_executor;

            /**
             * @brief 获取载体执行器。
             * @return 载体的执行器句柄。
             */
            [[nodiscard]] auto get_executor() const
                -> executor_type
            {
                return Request.Carrier->Executor();
            }

            /**
             * @brief 绑定完成处理器并发起组合读写。
             * @tparam Handler 完成处理器类型。
             * @param Callback 接收错误码和字节数的处理器。
             */
            template <class Handler>
            auto operator()(Handler&& Callback)
                -> void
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
                        Completion, std::move(Request), std::move(Cache));
                else
                    Net::async_initiate<decltype(Completion), void(boost::system::error_code, std::size_t)>(
                        Net::co_composed<void(boost::system::error_code, std::size_t)>(WriteOperation{},
                            Executor),
                        Completion, std::move(Request));
            }
        };

        /**
         * @brief 保存多缓冲读取所需的请求与取消状态。
         * @tparam Buffers 可写缓冲序列类型。
         */
        template <class Buffers>
        struct ScatterRequest final
        {
            /** @brief 载体及接收读取结果的缓冲序列。 */
            Input<Buffers> Data;
            /** @brief 可选复用的多缓冲暂存池。 */
            std::shared_ptr<Detail::ScatterCache> Cache;
            /** @brief 序列总容量，单位为字节。 */
            std::size_t Size;
            /** @brief 借用外层组合仍存活的取消状态，覆盖子槽安装前的同步取消。 */
            Net::cancellation_state Parent;
            /** @brief 排队期间捕获的取消状态。 */
            Net::cancellation_state Queued;

            /**
             * @brief 检查外层或排队期间是否已取消。
             * @return 任一状态已取消时为 true，否则为 false。
             */
            [[nodiscard]] auto IsCanceled() const noexcept
                -> bool
            {
                return !!Parent.cancelled() || !!Queued.cancelled();
            }
        };

        /**
         * @brief 获取外层组合操作的取消状态。
         * @tparam State 组合操作状态类型。
         * @param Operation 同步借用的组合操作状态。
         * @return 支持查询时返回其取消状态，否则返回空状态。
         */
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
            /**
             * @brief 判断外层、排队和本次组合是否已收到取消。
             * @tparam State 当前组合操作状态类型。
             * @tparam Buffers 可写缓冲序列类型。
             * @param Operation 同步借用的当前组合状态。
             * @param Request 同步借用的多缓冲请求。
             * @return 任一状态已取消时为 true，否则为 false。
             */
            template <class State, class Buffers>
            [[nodiscard]] static auto IsCanceled(const State& Operation,
                const ScatterRequest<Buffers>& Request) noexcept
                -> bool
            {
                return Request.IsCanceled() || !!Operation.cancelled();
            }

            /**
             * @brief 读取到暂存区并将实际读取的字节复制到用户缓冲。
             * @tparam State 当前组合操作状态类型。
             * @tparam Buffers 可写缓冲序列类型。
             * @param Operation 按值持有的组合操作状态。
             * @param Request 按值持有的载体、缓冲序列和取消状态。
             */
            template <class State, class Buffers>
            auto operator()(State Operation, ScatterRequest<Buffers> Request) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                if (IsCanceled(Operation, Request))
                    co_return std::tuple{IoResult{0, {Fault::Code::Canceled}}};
                std::array<std::byte, 1024U> Inline;
                Detail::ScatterGuard Large{std::move(Request.Cache), {}};
                const auto Capacity = (std::min)(Request.Size, Detail::ScatterCache::Capacity);
                auto* Storage = Inline.data();
                if (Capacity > Inline.size())
                {
                    if (Large.Pool)
                    {
                        Large.Storage = Large.Pool->Acquire();
                    }
                    else
                    {
                        Large.Storage.reset(new (std::nothrow) std::byte[Capacity]);
                    }
                    if (!Large.Storage)
                        co_return std::tuple{IoResult{0, {Fault::Code::ResourceUnavailable}}};
                    Storage = Large.Storage.get();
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

        /**
         * @brief 在载体执行域发起多缓冲读取。
         * @tparam Buffers 可写缓冲序列类型。
         */
        template <class Buffers>
        struct ScatterStart final
        {
            /** @brief 载体执行域。 */
            ExecutorType Domain;
            /** @brief 按值持有的多缓冲请求。 */
            ScatterRequest<Buffers> Request;
            /** @brief 接收读取结果的完成处理器。 */
            Prism::IoTransport::Completion Handler;

            /** @brief 检查排队取消并发起读取或交付取消结果。 */
            auto operator()()
                -> void
            {
                if (Request.IsCanceled())
                {
                    Prism::IoTransport::PostResult(Domain, std::move(Handler), {0, {Fault::Code::Canceled}});
                    return;
                }
                Prism::IoTransport::Completion Routed(Detail::OriginalCompletion(Domain, std::move(Handler)));
                Net::async_initiate<Prism::IoTransport::Completion, void(IoResult)>(
                    Net::co_composed<void(IoResult)>(ReadScatterOperation{}, Domain), Routed,
                    std::move(Request));
            }
        };

        /**
         * @brief 绑定多缓冲读取的处理器并投递至载体执行域。
         * @tparam Buffers 可写缓冲序列类型。
         */
        template <class Buffers>
        struct ScatterInitiation final
        {
            /** @brief 等待发起的多缓冲请求。 */
            ScatterRequest<Buffers> Request;
            /** @brief Asio 关联执行器类型。 */
            using executor_type = ExecutorType;

            /**
             * @brief 获取载体执行器。
             * @return 载体的执行器句柄。
             */
            [[nodiscard]] auto get_executor() const
                -> executor_type
            {
                return Request.Data.Carrier->Executor();
            }

            /**
             * @brief 绑定处理器并排队发起多缓冲读取。
             * @tparam Handler 完成处理器类型。
             * @param Callback 接收读取结果的处理器。
             */
            template <class Handler>
            auto operator()(Handler&& Callback)
                -> void
            {
                const auto Domain = Request.Data.Carrier->Executor();
                const auto UserExecutor = Net::get_associated_executor(Callback, Domain);
                Prism::IoTransport::Completion Bound(
                    Net::bind_executor(UserExecutor, std::forward<Handler>(Callback)));
                Detail::QueuedCompletion Queued(std::move(Bound));
                Request.Queued = Queued.Cancellation();
                Prism::IoTransport::Completion Ready(std::move(Queued));
                const auto Allocator = Net::get_associated_allocator(Ready);
                Net::post(Domain,
                    Net::bind_allocator(Allocator,
                        ScatterStart<Buffers>{Domain, std::move(Request), std::move(Ready)}));
            }
        };

        /**
         * @brief 排队前捕获取消，在载体域发起多缓冲读。
         * @tparam Buffers 可写缓冲序列类型。
         * @tparam Token 完成令牌类型。
         * @param Request 按值持有的多缓冲请求。
         * @param Handler 接收读取结果的完成令牌。
         * @return 完成令牌产生的异步结果。
         */
        template <class Buffers, class Token>
        static auto ReadScatter(ScatterRequest<Buffers> Request, Token&& Handler)
        {
            return Net::async_initiate<Token, void(IoResult)>(ScatterInitiation<Buffers>{std::move(Request)},
                Handler);
        }

        /** @brief 将单缓冲或多缓冲读取适配为 Asio 完成签名。 */
        struct ReadOperation final
        {
            /**
             * @brief 在载体执行域发起读取并交付结果。
             * @tparam State 当前组合操作状态类型。
             * @tparam Buffers 可写缓冲序列类型。
             * @param Operation 按值持有的组合操作状态。
             * @param Request 按值持有的载体和缓冲序列。
             */
            template <class State, class Buffers>
            auto operator()(State Operation, Input<Buffers> Request,
                std::shared_ptr<Detail::ScatterCache> Cache) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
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
                        ScatterRequest<Buffers>{std::move(Request), std::move(Cache), Size, Parent, {}},
                        Net::deferred);
                }
                co_return std::tuple{Detail::ToAsioFailure(Result.Failure), Result.Bytes};
            }
        };

        /** @brief 按缓冲序列顺序写入并保留累计进度。 */
        struct WriteOperation final
        {
            /**
             * @brief 在载体执行域依次写入缓冲并交付结果。
             * @tparam State 当前组合操作状态类型。
             * @tparam Buffers 只读缓冲序列类型。
             * @param Operation 按值持有的组合操作状态。
             * @param Request 按值持有的载体和缓冲序列。
             */
            template <class State, class Buffers>
            auto operator()(State Operation, Input<Buffers> Request) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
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

        /** @brief 持有的底层载体；移出后为空。 */
        CarrierPtr Trans_;
        /** @brief 多缓冲读取可选复用的暂存块缓存。 */
        std::shared_ptr<Detail::ScatterCache> ScatterCache_;
    };
} // namespace Prism::Transport
