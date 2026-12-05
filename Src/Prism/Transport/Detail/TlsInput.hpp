/** @file TlsInput.hpp @brief 交付 TLS 密文；纯字节链可直写叶 socket，读始终经 Connector。 */
#pragma once

#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Detail/TlsDirect.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/Io/IoCallback.hpp>
#include <Prism/Transport/PreviewIo.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/ReplayIo.hpp>

#include <boost/asio/async_result.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace Prism::Transport::Detail
{
    /**
     * @brief 为 TLS 引擎提供密文读写及可选的叶 socket 直写。
     * @details 成员和完成处理在引擎执行域串行。
     * @note 读取经 Connector 保留预读；同次读取的字节先交付，错误在后续非空读取时交付。
     *       EOF 和重置错误保持粘滞，取消错误只交付一次；本对象不负责最终关闭。
     */
    class TlsInput final
    {
    public:
        /** @brief Asio 密文流所需的执行器类型。 */
        using executor_type = Net::any_io_executor;

        /**
         * @brief 借用引擎内的适配层并绑定执行域。
         * @param Next 借用的载体适配层，须在本对象存活期间有效。
         * @param Executor 引擎的串行执行器。
         */
        TlsInput(Connector& Next, executor_type Executor)
            : Next_(Next), Executor_(std::move(Executor)),
              Probe_(std::make_shared<DirectProbe>(Next.Carrier(), Executor_))
        {
            if (Probe_->Root->Executor().target<Net::strand<Net::any_io_executor>>())
                Probe_->Io = FindDirect(*Probe_->Root, Probe_->Leaf, Probe_->View);
        }

        /** @brief 标记适配层失效，供延迟探测检查。 */
        ~TlsInput()
        {
            Probe_->Alive.store(false, std::memory_order_release);
        }

        /**
         * @brief 禁止复制密文适配层。
         * @param 1 不可复制的适配层。
         */
        TlsInput(const TlsInput&) = delete;

        /**
         * @brief 禁止复制赋值密文适配层。
         * @param 1 不可复制的适配层。
         * @return 此操作不可调用。
         */
        auto operator=(const TlsInput&)
            -> TlsInput& = delete;

        /**
         * @brief 获取引擎的串行执行器。
         * @return 执行器副本。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type
        {
            return Executor_;
        }

        /**
         * @brief 查询是否保存直写视图。
         * @return 保存视图时为 true，否则为 false；后续预约仍可能失败。
         */
        [[nodiscard]] auto HasDirectWriteLease() const noexcept
            -> bool
        {
            return Probe_->View != nullptr;
        }

        /** @brief 原生数据面取得租约后禁止旧的延迟探测重新进入。 */
        auto SealNativeDataPlane() noexcept
            -> void
        {
            Probe_->Alive.store(false, std::memory_order_release);
        }

        /**
         * @brief 为一次 TLS 操作递归持有各直写层的活动预约。
         * @return 持有预约的对象；未启用直写或预约失败时为空。
         */
        [[nodiscard]] auto AcquireOperationLease()
            -> std::shared_ptr<void>
        {
            if (Probe_->View)
            {
                return Probe_->View->AcquireOperationLease();
            }
            return std::shared_ptr<void>{};
        }

        /**
         * @brief 将已知纯字节链升级为可撤销双向租约。
         * @param ExpectedLeaf 预期的叶载体，不能为空。
         * @return 成功返回租约；条件不满足或升级失败时为空。
         * @details 失败不消费预读。
         */
        [[nodiscard]] auto TakeDuplexLease(Reliable* ExpectedLeaf) noexcept
            -> std::unique_ptr<ByteStream>
        {
            try
            {
                if (!ExpectedLeaf || ReadFailure_ || Probe_->FallbackActive != 0 ||
                    !Probe_->Alive.load(std::memory_order_acquire))
                    return {};
                if (!Probe_->Io)
                {
                    Probe_->Leaf = nullptr;
                    Probe_->View = nullptr;
                    Probe_->Io = FindDirect(*Probe_->Root, Probe_->Leaf, Probe_->View);
                }
                if (!Probe_->View || Probe_->Leaf != ExpectedLeaf || !Probe_->View->TryUpgradeToDuplex())
                    return {};
                Probe_->View = nullptr;
                Probe_->Leaf = nullptr;
                return std::move(Probe_->Io);
            }
            catch (...)
            {
                return {};
            }
        }

        /**
         * @brief 先交付正字节密文，再在下一次非空输入交付随附错误。
         * @tparam Buffers 可写缓冲序列类型。
         * @tparam Token Asio 完成令牌类型。
         * @param Sequence 缓冲序列，其底层内存须保持有效至操作完成。
         * @param Callback 完成令牌，接收错误码和读取字节数。
         * @return 由完成令牌决定的异步结果。
         * @note 此对象须保持有效至完成处理器开始执行。
         */
        template <class Buffers, class Token>
        auto async_read_some(const Buffers& Sequence, Token&& Callback)
        {
            return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                ReadInitiation<Buffers>{this, Sequence}, Callback);
        }

        /**
         * @brief 委托写入密文，保留字节计数、错误和完成关联属性。
         * @tparam Buffers 只读缓冲序列类型。
         * @tparam Token Asio 完成令牌类型。
         * @param Sequence 缓冲序列，其底层内存须保持有效且不变至操作完成。
         * @param Callback 完成令牌，接收错误码和写入字节数。
         * @return 由完成令牌决定的异步结果。
         * @note 此对象须保持有效至完成处理器开始执行。
         */
        template <class Buffers, class Token>
        auto async_write_some(const Buffers& Sequence, Token&& Callback)
        {
            if (Probe_->View)
            {
                return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                    DirectWriteInitiation<Buffers>{this, Sequence}, Callback);
            }
            return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                WriteInitiation<Buffers>{this, Sequence}, Callback);
        }

    private:
        /** @brief 延迟直连探测的共享状态；posted 任务只持有本状态，不捕获 TlsInput 裸指针。 */
        struct DirectProbe final
        {
            /**
             * @brief 保存探测所需的载体和执行器。
             * @param Root 已由共享指针管理的根载体。
             * @param Executor 探测任务使用的执行器。
             */
            DirectProbe(IoCarrier& Root, const executor_type& Executor)
                : Root(Root.shared_from_this()), Executor(Executor)
            {
            }

            /** @brief 探测及租约期间共享持有的根载体。 */
            SharedIoCarrier Root;
            /** @brief 投递探测任务的执行器。 */
            executor_type Executor;
            /** @brief 已取得的直接字节流及其预约。 */
            std::unique_ptr<ByteStream> Io;
            /** @brief 当前直接字节流对应的借用叶载体。 */
            Reliable* Leaf{nullptr};
            /** @brief 借用的直接操作视图，由 Io 保持有效。 */
            TlsDirect* View{nullptr};
            /** @brief 当前经 Connector 发起且尚未回调的操作数。 */
            std::size_t FallbackActive{0};
            /** @brief 适配层是否仍允许延迟探测。 */
            std::atomic_bool Alive{true};
            /** @brief 是否已有探测任务排队。 */
            bool Scheduled{false};
        };

        /**
         * @brief 从已知纯字节链取得可写直接流及对应视图。
         * @param Root 同步借用的根载体。
         * @param[out] Leaf 成功时写入借用的可靠叶载体；失败时不修改。
         * @param[out] View 成功时写入由返回流保活的直接视图；失败时不修改。
         * @return 成功返回直接流；链不支持、预约失败或异常时返回空。
         */
        [[nodiscard]] static auto FindDirect(IoCarrier& Root, Reliable*& Leaf, TlsDirect*& View) noexcept
            -> std::unique_ptr<ByteStream>
        {
            try
            {
                auto* Current = &Root;
                Reliable* FoundLeaf = nullptr;
                while (Current)
                {
                    auto* Candidate = dynamic_cast<Reliable*>(Current);
                    if (Candidate)
                        FoundLeaf = Candidate;
                    const bool KnownByteLayer =
                        dynamic_cast<PreviewIo*>(Current) || dynamic_cast<ReplayIo*>(Current) || Candidate;
                    if (!KnownByteLayer)
                        return {};
                    Current = Current->NextLayer();
                }
                if (!FoundLeaf)
                    return {};
                auto Stream = Root.AcquireRelayStream();
                auto* Direct = dynamic_cast<TlsDirect*>(Stream.get());
                if (!Direct || !Direct->PrepareWriteOnlyLease())
                    return {};
                Leaf = FoundLeaf;
                View = Direct;
                return Stream;
            }
            catch (...)
            {
                return {};
            }
        }

        /** @brief 每个活动周期最多排队一次探测；成功取得 lease 后不再重复。 */
        auto ScheduleDirectProbe()
            -> void
        {
            if (Probe_->Io || Probe_->Scheduled || !Probe_->Alive.load(std::memory_order_acquire) ||
                Probe_->FallbackActive != 0)
                return;
            Probe_->Scheduled = true;
            auto State = Probe_;
            Net::post(Executor_,
                      [State]
                      {
                          State->Scheduled = false;
                          if (!State->Alive.load(std::memory_order_acquire) || State->Io ||
                              State->FallbackActive != 0)
                              return;
                          if (State->Root->Executor().target<Net::strand<Net::any_io_executor>>())
                              State->Io = FindDirect(*State->Root, State->Leaf, State->View);
                      });
        }

        /** @brief 记录一项经 Connector 发起的在途操作。 */
        auto BeginFallback() noexcept
            -> void
        {
            ++Probe_->FallbackActive;
        }

        /** @brief 结束一项 Connector 操作并尝试安排后续直连探测。 */
        auto EndFallback() noexcept
            -> void
        {
            if (Probe_->FallbackActive != 0)
                --Probe_->FallbackActive;
            ScheduleDirectProbe();
        }

        /** @brief 向关联处理器交付已保存的读取错误及零字节结果。
         * @tparam Handler 完成处理器的类型。 */
        template <class Handler>
        class ReadReady final : public AssociatedCompletion<Handler>
        {
        public:
            /**
             * @brief 保存读取错误及其完成处理器。
             * @param Callback 按值接收的完成处理器。
             * @param Error 待交付的读取错误。
             */
            ReadReady(Handler Callback, const boost::system::error_code Error)
                : AssociatedCompletion<Handler>(std::move(Callback)), Error_(Error)
            {
            }

            /** @brief 向处理器交付保存的错误和零字节。 */
            auto operator()()
                -> void
            {
                std::move(this->Handler_)(Error_, std::size_t{0});
            }

        private:
            /** @brief 待交付的读取错误。 */
            boost::system::error_code Error_;
        };

        /** @brief 处理底层读取完成结果。
         * @tparam Handler 完成处理器的类型。 */
        template <class Handler>
        class ReadCompletion final : public AssociatedCompletion<Handler>
        {
        public:
            /**
             * @brief 保存读取完成处理所需的适配层和回调。
             * @param Owner 借用的适配层，须保持有效至处理器开始执行。
             * @param Callback 按值接收的完成处理器。
             */
            ReadCompletion(TlsInput* Owner, Handler Callback)
                : AssociatedCompletion<Handler>(std::move(Callback)), Owner_(Owner)
            {
            }

            /**
             * @brief 保存随字节到达的错误并交付本次读取结果。
             * @param Error 底层读取的错误。
             * @param Bytes 底层读取的字节数。
             */
            auto operator()(boost::system::error_code Error, const std::size_t Bytes)
                -> void
            {
                if (HasTerminalBytes(Error, Bytes))
                {
                    Owner_->ReadFailure_ = Error;
                    Error.clear();
                }
                Owner_->EndFallback();
                std::move(this->Handler_)(Error, Bytes);
            }

        private:
            /** @brief 用于保存终态和结束在途操作的借用适配层。 */
            TlsInput* Owner_;
        };

        /** @brief 处理底层写入完成结果。
         * @tparam Handler 完成处理器的类型。 */
        template <class Handler>
        class WriteCompletion final : public AssociatedCompletion<Handler>
        {
        public:
            /**
             * @brief 保存写入完成处理所需的适配层和回调。
             * @param Owner 借用的适配层，须保持有效至处理器开始执行。
             * @param Callback 按值接收的完成处理器。
             */
            WriteCompletion(TlsInput* Owner, Handler Callback)
                : AssociatedCompletion<Handler>(std::move(Callback)), Owner_(Owner)
            {
            }

            /**
             * @brief 结束在途操作并转交写入结果。
             * @param Error 底层写入的错误。
             * @param Bytes 底层写入的字节数。
             */
            auto operator()(const boost::system::error_code Error, const std::size_t Bytes)
                -> void
            {
                Owner_->EndFallback();
                std::move(this->Handler_)(Error, Bytes);
            }

        private:
            /** @brief 用于结束在途操作的借用适配层。 */
            TlsInput* Owner_;
        };

        /** @brief 保存缓冲序列并发起直写操作。
         * @tparam Buffers 写入缓冲序列类型。 */
        template <class Buffers>
        struct DirectWriteInitiation
        {
            /** @brief 借用的密文适配层。 */
            TlsInput* Owner;
            /** @brief 按值保存的只读缓冲序列。 */
            Buffers Sequence;
            /** @brief Asio 发起对象所需的执行器类型。 */
            using executor_type = Net::any_io_executor;

            /**
             * @brief 获取适配层执行器。
             * @return 执行器副本。
             */
            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Owner->Executor_;
            }

            /**
             * @brief 发起叶套接字直写或退回 Connector 写入。
             * @tparam Handler 完成处理器的类型。
             * @param Callback 接收错误和字节数的完成处理器。
             */
            template <class Handler>
            auto operator()(Handler&& Callback)
                -> void
            {
                auto* View = Owner->Probe_->View;
                if (!View)
                {
                    Owner->Next_.async_write_some(Sequence, std::forward<Handler>(Callback));
                    return;
                }
                auto* Leaf = Owner->Probe_->Leaf;
                if (!Leaf->HasActiveDirectOperation())
                {
                    auto Rejected = std::forward<Handler>(Callback);
                    Net::post(Owner->Executor_, [RejectedHandler = std::move(Rejected)]() mutable
                              { RejectedHandler(Net::error::operation_aborted, std::size_t{0}); });
                    return;
                }
                Leaf->NativeSocket().async_write_some(Sequence, std::forward<Handler>(Callback));
            }
        };

        /** @brief 保存缓冲序列并发起读取操作。
         * @tparam Buffers 读取缓冲序列类型。 */
        template <class Buffers>
        struct ReadInitiation
        {
            /** @brief 借用的密文适配层。 */
            TlsInput* Owner;
            /** @brief 按值保存的可写缓冲序列。 */
            Buffers Sequence;
            /** @brief Asio 发起对象所需的执行器类型。 */
            using executor_type = Net::any_io_executor;

            /**
             * @brief 获取适配层执行器。
             * @return 执行器副本。
             */
            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Owner->Executor_;
            }

            /**
             * @brief 交付待处理终态或发起 Connector 读取。
             * @tparam Handler 完成处理器的类型。
             * @param Callback 接收错误和字节数的完成处理器。
             */
            template <class Handler>
            auto operator()(Handler&& Callback)
                -> void
            {
                if (Owner->HasPendingFailure(Sequence))
                {
                    const auto Error = Owner->ReadFailure_;
                    if (Error == Net::error::operation_aborted)
                        Owner->ReadFailure_.clear();
                    Net::post(Owner->Executor_,
                              ReadReady<std::decay_t<Handler>>(std::forward<Handler>(Callback), Error));
                    return;
                }
                Owner->BeginFallback();
                try
                {
                    Owner->Next_.async_read_some(
                        Sequence,
                        ReadCompletion<std::decay_t<Handler>>(Owner, std::forward<Handler>(Callback)));
                }
                catch (...)
                {
                    Owner->EndFallback();
                    throw;
                }
            }
        };

        /** @brief 保存缓冲序列并发起写入操作。
         * @tparam Buffers 写入缓冲序列类型。 */
        template <class Buffers>
        struct WriteInitiation
        {
            /** @brief 借用的密文适配层。 */
            TlsInput* Owner;
            /** @brief 按值保存的只读缓冲序列。 */
            Buffers Sequence;
            /** @brief Asio 发起对象所需的执行器类型。 */
            using executor_type = Net::any_io_executor;

            /**
             * @brief 获取适配层执行器。
             * @return 执行器副本。
             */
            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Owner->Executor_;
            }

            /**
             * @brief 发起 Connector 写入并在完成时释放在途计数。
             * @tparam Handler 完成处理器的类型。
             * @param Callback 接收错误和字节数的完成处理器。
             */
            template <class Handler>
            auto operator()(Handler&& Callback)
                -> void
            {
                Owner->BeginFallback();
                try
                {
                    Owner->Next_.async_write_some(
                        Sequence,
                        WriteCompletion<std::decay_t<Handler>>(Owner, std::forward<Handler>(Callback)));
                }
                catch (...)
                {
                    Owner->EndFallback();
                    throw;
                }
            }
        };

        /**
         * @brief 判断一次读取是否同时交付字节和错误。
         * @param Error 底层读取错误。
         * @param Bytes 底层读取字节数。
         * @return 字节数非零且错误存在时为 true，否则为 false。
         */
        [[nodiscard]] static auto HasTerminalBytes(const boost::system::error_code& Error,
                                                   const std::size_t Bytes) noexcept
            -> bool
        {
            return Bytes != 0 && static_cast<bool>(Error);
        }

        /**
         * @brief 判断本次非空读取是否应交付保存的错误。
         * @tparam Buffers 可写缓冲序列类型。
         * @param Sequence 调用期间检查的缓冲序列。
         * @return 已保存错误且缓冲非空时为 true，否则为 false。
         */
        template <class Buffers>
        [[nodiscard]] auto HasPendingFailure(const Buffers& Sequence) const noexcept
            -> bool
        {
            return static_cast<bool>(ReadFailure_) && Net::buffer_size(Sequence) != 0;
        }

        /** @brief 引擎持有且供常规读写借用的载体适配层。 */
        Connector& Next_;
        /** @brief 引擎和完成处理使用的串行执行器。 */
        executor_type Executor_;
        /** @brief 由适配层和延迟任务共享的直连探测状态。 */
        std::shared_ptr<DirectProbe> Probe_;
        /** @brief 随正字节到达、等待后续非空读取交付的错误。 */
        boost::system::error_code ReadFailure_;
    };

} // namespace Prism::Transport::Detail
