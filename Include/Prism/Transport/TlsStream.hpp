/**
 * @file TlsStream.hpp
 * @brief 公开 TLS 流 facade；engine、取消预约与 Asio SSL 实现留在 Transport owner 内。
 */
#pragma once

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Contract/Io/IoResult.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/associated_allocator.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/system/error_code.hpp>
#include <openssl/base.h>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <type_traits>
#include <utility>

namespace boost::asio::ssl
{
    class context;
}

namespace Prism::Transport::Detail
{
    class TlsEngine;
    struct TlsAct;
}

namespace Prism::Transport
{
    class ByteStream;
    class Reliable;
    class Encrypted;

    /**
     * @brief 拥有 TLS 引擎的公开流接口。
     * @details 异步缓冲序列只使用第一个缓冲。
     * @note 调用方须保活 TLS 上下文至本对象销毁；底层 socket 由载体关闭。
     *       写半关闭只发送本端 close_notify；完整双向关闭使用 async_shutdown。
     */
    class TlsStream final : public std::enable_shared_from_this<TlsStream>
    {
    public:
        /** @brief Asio 使用的 TLS 流执行器类型。 */
        using executor_type = Net::any_io_executor;
        /** @brief Asio 最底层接口对应的载体类型。 */
        using lowest_layer_type = Prism::IoCarrier;

        /**
         * @brief 接管下一层并创建 TLS 引擎。
         * @param Next 按值移交的载体适配层。
         * @param Context 借用的 TLS 上下文，须保持有效至本对象销毁。
         */
        TlsStream(Connector Next, Net::ssl::context& Context);

        /** @brief 销毁持有的 TLS 引擎。 */
        ~TlsStream();

        /**
         * @brief 禁止复制 TLS 流。
         * @param 1 被禁止复制的流。
         */
        TlsStream(const TlsStream&) = delete;

        /**
         * @brief 禁止复制赋值 TLS 流。
         * @param 1 被禁止复制的流。
         * @return 此操作已禁用。
         */
        auto operator=(const TlsStream&)
            -> TlsStream& = delete;

        /**
         * @brief 禁止移动 TLS 流。
         * @param 1 被禁止移动的流。
         */
        TlsStream(TlsStream&&) = delete;

        /**
         * @brief 禁止移动赋值 TLS 流。
         * @param 1 被禁止移动的流。
         * @return 此操作已禁用。
         */
        auto operator=(TlsStream&&)
            -> TlsStream& = delete;

        /**
         * @brief 获取普通 TLS 操作的活动回执。
         * @return 共享活动句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct>;

        /**
         * @brief 获取中继操作的活动回执。
         * @return 共享活动句柄。
         */
        [[nodiscard]] auto RelayActivity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct>;

        /**
         * @brief 获取接管后数据面操作的活动回执。
         * @return 共享活动句柄。
         */
        [[nodiscard]] auto DataPlaneActivity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct>;

        /**
         * @brief 查询普通 TLS 活动，不包含其他活动回执。
         * @return 普通活动空闲且未阻断时为 true，否则为 false。
         */
        [[nodiscard]] auto IsIdle() const noexcept
            -> bool;

        /**
         * @brief 获取驱动 TLS 引擎的执行器。
         * @return 引擎使用的执行器句柄。
         */
        [[nodiscard]] auto get_executor() const noexcept
            -> executor_type;

        /**
         * @brief 借用本流持有的下一层适配器。
         * @return 适配器引用，不得超过本流寿命。
         */
        [[nodiscard]] auto next_layer() noexcept
            -> Connector&;

        /**
         * @brief 借用本流持有的只读下一层适配器。
         * @return 适配器引用，不得超过本流寿命。
         */
        [[nodiscard]] auto next_layer() const noexcept
            -> const Connector&;

        /**
         * @brief 借用下层载体。
         * @return 载体引用；调用方须确保载体在使用期间存活。
         */
        [[nodiscard]] auto lowest_layer() noexcept
            -> Prism::IoCarrier&;

        /**
         * @brief 借用引擎持有的 SSL 句柄。
         * @return 借用指针，不得超过本流寿命。
         */
        [[nodiscard]] auto native_handle() noexcept
            -> SSL*;

        /**
         * @brief 读取一批 TLS 明文字节。
         * @param Input 借用的可写缓冲，保持有效至 Handler 返回。
         * @param Handler 接收字节数和领域及原生失败原因。
         */
        auto ReadSome(std::span<std::byte> Input, Prism::IoCarrier::Completion Handler)
            -> void;

        /**
         * @brief 写入一批 TLS 明文字节。
         * @param Input 借用的只读缓冲，保持有效且不变至 Handler 返回。
         * @param Handler 接收字节数和领域及原生失败原因。
         */
        auto WriteSome(std::span<const std::byte> Input, Prism::IoCarrier::Completion Handler)
            -> void;

        /**
         * @brief 请求发送本端 TLS close_notify。
         * @param Handler 接收操作结果；成功后读取方向仍可用。
         */
        auto WriteShutdown(Prism::IoCarrier::Completion Handler)
            -> void;

        /**
         * @brief 在中继独占期读取 TLS 明文。
         * @param Input 借用的可写缓冲，保持有效至操作完成。
         * @return 等待读取结束，返回字节数及失败原因。
         * @details 每个方向同时最多一项操作。
         * @note 调用方须已接管底层 I/O，并保活生命周期和方向预约至实际操作退出。
         */
        [[nodiscard]] auto ReadRelay(std::span<std::byte> Input)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 在中继独占期写入 TLS 明文。
         * @param Input 借用的只读缓冲，保持有效且不变至操作完成。
         * @return 等待写入结束，返回字节数及失败原因。
         * @details 每个方向同时最多一项操作。
         * @note 调用方须保活生命周期和方向预约至实际操作退出。
         */
        [[nodiscard]] auto WriteRelay(std::span<const std::byte> Input)
            -> Net::awaitable<Prism::IoResult>;

        /**
         * @brief 在中继独占期发送本端 TLS close_notify。
         * @return 等待半关闭结束；成功无值，失败时返回原因。
         * @note 调用方须保活生命周期和方向预约至实际操作退出。
         */
        [[nodiscard]] auto WriteShutdownRelay()
            -> Net::awaitable<Prism::IoCarrier::ControlResult>;

        /**
         * @brief 通过 Asio 令牌读取 TLS 明文。
         * @tparam Buffers 可写缓冲序列类型。
         * @tparam Token Asio 完成令牌类型。
         * @param Input 借用首个缓冲，其内存须保持有效至完成。
         * @param Handler 接收错误码和读取字节数的完成令牌。
         * @return 完成令牌产生的异步结果。
         */
        template <class Buffers, class Token>
        auto async_read_some(const Buffers& Input, Token&& Handler)
        {
            const auto Buffer = FirstMutableBuffer(Input);
            return InitiateAsio<true>(
                std::forward<Token>(Handler),
                [Buffer](std::shared_ptr<TlsStream> Owner, Prism::IoCarrier::Completion Completion)
                { Owner->StartReadSome(std::move(Owner), Buffer, std::move(Completion)); });
        }

        /**
         * @brief 通过 Asio 令牌写入 TLS 明文。
         * @tparam Buffers 只读缓冲序列类型。
         * @tparam Token Asio 完成令牌类型。
         * @param Input 借用首个缓冲，其内存须保持有效且不变至完成。
         * @param Handler 接收错误码和写入字节数的完成令牌。
         * @return 完成令牌产生的异步结果。
         */
        template <class Buffers, class Token>
        auto async_write_some(const Buffers& Input, Token&& Handler)
        {
            const auto Buffer = FirstConstBuffer(Input);
            return InitiateAsio<true>(
                std::forward<Token>(Handler),
                [Buffer](std::shared_ptr<TlsStream> Owner, Prism::IoCarrier::Completion Completion)
                { Owner->StartWriteSome(std::move(Owner), Buffer, std::move(Completion)); });
        }

        /**
         * @brief 发起 TLS 握手。
         * @tparam Token Asio 完成令牌类型。
         * @param Side 客户端或服务端握手角色。
         * @param Handler 接收错误码的完成令牌。
         * @return 完成令牌产生的异步结果。
         */
        template <class Token>
        auto async_handshake(Net::ssl::stream_base::handshake_type Side, Token&& Handler)
        {
            return InitiateAsio<false>(
                std::forward<Token>(Handler),
                [Side](std::shared_ptr<TlsStream> Owner, Prism::IoCarrier::Completion Completion)
                { Owner->StartHandshake(std::move(Owner), Side, std::move(Completion)); });
        }

        /**
         * @brief 发起完整的 TLS 双向关闭。
         * @tparam Token Asio 完成令牌类型。
         * @param Handler 接收错误码的完成令牌。
         * @return 完成令牌产生的异步结果。
         * @details 底层 socket 的最终关闭仍由载体负责。
         */
        template <class Token>
        auto async_shutdown(Token&& Handler)
        {
            return InitiateAsio<false>(
                std::forward<Token>(Handler),
                [](std::shared_ptr<TlsStream> Owner, Prism::IoCarrier::Completion Completion)
                { Owner->StartShutdown(std::move(Owner), std::move(Completion)); });
        }

        /**
         * @brief 发送本端 close_notify，成功后反向读取仍可继续。
         * @tparam Token Asio 完成令牌类型。
         * @param Handler 接收错误码的完成令牌。
         * @return 完成令牌产生的异步结果。
         */
        template <class Token>
        auto AsyncWriteShutdown(Token&& Handler)
        {
            return InitiateAsio<false>(
                std::forward<Token>(Handler),
                [](std::shared_ptr<TlsStream> Owner, Prism::IoCarrier::Completion Completion)
                { Owner->StartWriteShutdown(std::move(Owner), std::move(Completion)); });
        }

    private:
        friend class RelaySess;
        friend class Encrypted;
        friend struct Detail::TlsAct;

        /**
         * @brief 在 TLS 串行域一次性认领已握手的引擎。
         * @return 成功认领时为 true，状态或执行域不满足要求时为 false。
         */
        [[nodiscard]] auto ClaimHandshake() noexcept
            -> bool;

        /**
         * @brief 封止并排空旧活动，再创建 TLS 数据面。
         * @param Leaf 按值持有的底层可靠载体。
         * @return 等待激活结束；成功返回字节流，失败返回原因。
         * @note 失败不保证撤销已执行的封止。
         */
        [[nodiscard]] auto ActivateSealedDataPlane(std::shared_ptr<Reliable> Leaf)
            -> Net::awaitable<std::expected<std::unique_ptr<ByteStream>, Fault::Failure>>;

        /**
         * @brief 在 TLS 执行域开启不可回退的数据面交接并创建字节流。
         * @param Stream 按值持有的 TLS 流。
         * @param Leaf 按值持有的底层可靠载体。
         * @return 等待创建结束；成功返回字节流，失败返回原因。
         */
        [[nodiscard]] static auto BuildSealedDataPlane(std::shared_ptr<TlsStream> Stream,
                                                       std::shared_ptr<Reliable> Leaf)
            -> Net::awaitable<std::expected<std::unique_ptr<ByteStream>, Fault::Failure>>;

        /**
         * @brief 取得引擎和下层预约并构造 TLS 数据面。
         * @param Leaf 按值持有的底层可靠载体。
         * @return 成功返回字节流；状态、预约或构造失败时返回原因。
         */
        [[nodiscard]] auto AcquireDataPlaneImpl(std::shared_ptr<Reliable> Leaf)
            -> std::expected<std::unique_ptr<ByteStream>, Fault::Failure>;

        /**
         * @brief 将领域失败转换为 Asio 错误码。
         * @param Failure 待转换的失败。
         * @return 对应的 Asio 错误码。
         */
        [[nodiscard]] static auto ToAsioError(const Prism::Fault::Failure& Failure)
            -> boost::system::error_code;

        /**
         * @brief 向指定执行器投递 TLS 完成结果。
         * @param QueueExecutor 排队使用的执行器。
         * @param Handler 按值接收的完成处理器。
         * @param Result 待交付的字节数和失败。
         */
        static auto PostAsioResult(executor_type QueueExecutor, Prism::IoCarrier::Completion Handler,
                                   Prism::IoResult Result)
            -> void;

        /**
         * @brief 将 TLS 结果适配为 Asio 完成处理器的参数。
         * @tparam Handler 持有的完成处理器类型。
         * @tparam IncludeBytes 是否允许向处理器交付字节数。
         */
        template <class Handler, bool IncludeBytes>
        class AbiCompletion final
        {
        public:
            /** @brief Asio 关联执行器类型。 */
            using executor_type = Net::associated_executor_t<Handler>;
            /** @brief Asio 关联分配器类型。 */
            using allocator_type = Net::associated_allocator_t<Handler>;
            /** @brief Asio 关联取消槽类型。 */
            using cancellation_slot_type = Net::associated_cancellation_slot_t<Handler>;

            /**
             * @brief 接管完成处理器。
             * @param Callback 按值持有的处理器。
             */
            explicit AbiCompletion(Handler Callback) : Handler_(std::move(Callback))
            {
            }

            /**
             * @brief 返回处理器的关联执行器。
             * @return 关联执行器。
             */
            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Net::get_associated_executor(Handler_);
            }

            /**
             * @brief 返回处理器的关联分配器。
             * @return 关联分配器。
             */
            [[nodiscard]] auto get_allocator() const noexcept
                -> allocator_type
            {
                return Net::get_associated_allocator(Handler_);
            }

            /**
             * @brief 返回处理器的关联取消槽。
             * @return 关联取消槽。
             */
            [[nodiscard]] auto get_cancellation_slot() const noexcept
                -> cancellation_slot_type
            {
                return Net::get_associated_cancellation_slot(Handler_);
            }

            /**
             * @brief 转换结果并调用持有的完成处理器。
             * @param Result TLS 操作的字节数和失败。
             */
            auto operator()(Prism::IoResult Result)
                -> void
            {
                const auto Error = TlsStream::ToAsioError(Result.Failure);
                if constexpr (IncludeBytes)
                {
                    if constexpr (std::is_invocable_v<Handler, boost::system::error_code, std::size_t>)
                    {
                        std::move(Handler_)(Error, Result.Bytes);
                    }
                    else
                    {
                        std::move(Handler_)(Error);
                    }
                }
                else
                {
                    std::move(Handler_)(Error);
                }
            }

        private:
            /** @brief 待调用的完成处理器。 */
            Handler Handler_;
        };

        /**
         * @brief 保存 Asio 异步发起所需的 owner 和操作。
         * @tparam SignatureIncludesBytes 完成签名是否包含字节数。
         * @tparam AdapterIncludesBytes 结果适配是否包含字节数。
         * @tparam Start TLS 操作的发起函数类型。
         */
        template <bool SignatureIncludesBytes, bool AdapterIncludesBytes, class Start>
        struct Initiation
        {
            /** @brief 发起操作期间持有的 TLS 流。 */
            std::shared_ptr<TlsStream> Owner;
            /** @brief 用户处理器没有关联执行器时使用的执行器。 */
            Net::any_io_executor Fallback;
            /** @brief 发起具体 TLS 操作的函数。 */
            Start Operation;
            /** @brief Asio 发起对象的关联执行器类型。 */
            using executor_type = Net::any_io_executor;

            /**
             * @brief 获取备用执行器。
             * @return 发起对象保存的执行器。
             */
            [[nodiscard]] auto get_executor() const noexcept
                -> executor_type
            {
                return Fallback;
            }

            /**
             * @brief 绑定完成处理器并发起 TLS 操作。
             * @tparam Handler 完成处理器类型。
             * @param Callback 接收操作结果的完成处理器。
             */
            template <class Handler>
            auto operator()(Handler&& Callback)
                -> void
            {
                const auto UserExecutor = Net::get_associated_executor(Callback, Fallback);
                auto Bound = Net::bind_executor(UserExecutor, std::forward<Handler>(Callback));
                Prism::IoCarrier::Completion Completion(
                    AbiCompletion<decltype(Bound), AdapterIncludesBytes>(std::move(Bound)));
                if (!Owner)
                {
                    TlsStream::PostAsioResult(Fallback, std::move(Completion),
                                              {0, {Prism::Fault::Code::InvalidArgument}});
                    return;
                }
                Operation(std::move(Owner), std::move(Completion));
            }
        };

        /**
         * @brief 按完成签名使用 Asio 令牌发起 TLS 操作。
         * @tparam SignatureIncludesBytes 完成签名是否包含字节数。
         * @tparam AdapterIncludesBytes 结果适配是否包含字节数。
         * @tparam Token 完成令牌类型。
         * @tparam Start TLS 操作的发起函数类型。
         * @param Handler 接收操作结果的完成令牌。
         * @param Operation 发起具体 TLS 操作的函数。
         * @return 完成令牌产生的异步结果。
         */
        template <bool SignatureIncludesBytes, bool AdapterIncludesBytes = SignatureIncludesBytes,
                  class Token, class Start>
        auto InitiateAsio(Token&& Handler, Start Operation)
        {
            auto InitiationValue = Initiation<SignatureIncludesBytes, AdapterIncludesBytes, Start>{
                weak_from_this().lock(), get_executor(), std::move(Operation)};
            if constexpr (SignatureIncludesBytes)
            {
                return Net::async_initiate<Token, void(boost::system::error_code, std::size_t)>(
                    std::move(InitiationValue), Handler);
            }
            else
            {
                return Net::async_initiate<Token, void(boost::system::error_code)>(std::move(InitiationValue),
                                                                                   Handler);
            }
        }

        /**
         * @brief 借用可写缓冲序列中的第一个缓冲。
         * @tparam Buffers 可写缓冲序列类型。
         * @param Input 同步借用的缓冲序列。
         * @return 借用的字节视图；序列为空时返回空视图。
         */
        template <class Buffers>
        [[nodiscard]] static auto FirstMutableBuffer(const Buffers& Input) noexcept
            -> std::span<std::byte>
        {
            const auto Begin = Net::buffer_sequence_begin(Input);
            if (Begin == Net::buffer_sequence_end(Input))
                return {};
            const auto Buffer = *Begin;
            return {static_cast<std::byte*>(Buffer.data()), Buffer.size()};
        }

        /**
         * @brief 借用只读缓冲序列中的第一个缓冲。
         * @tparam Buffers 只读缓冲序列类型。
         * @param Input 同步借用的缓冲序列。
         * @return 借用的字节视图；序列为空时返回空视图。
         */
        template <class Buffers>
        [[nodiscard]] static auto FirstConstBuffer(const Buffers& Input) noexcept
            -> std::span<const std::byte>
        {
            const auto Begin = Net::buffer_sequence_begin(Input);
            if (Begin == Net::buffer_sequence_end(Input))
                return {};
            const auto Buffer = *Begin;
            return {static_cast<const std::byte*>(Buffer.data()), Buffer.size()};
        }

        /**
         * @brief 通过引擎发起明文读取。
         * @param Owner 按值持有的 TLS 流。
         * @param Input 借用的可写缓冲，须保持有效至完成处理器调用。
         * @param Handler 接收读取结果的完成处理器。
         */
        auto StartReadSome(std::shared_ptr<TlsStream> Owner, std::span<std::byte> Input,
                           Prism::IoCarrier::Completion Handler)
            -> void;

        /**
         * @brief 通过引擎发起明文写入。
         * @param Owner 按值持有的 TLS 流。
         * @param Input 借用的只读缓冲，须保持有效且不变至完成处理器调用。
         * @param Handler 接收写入结果的完成处理器。
         */
        auto StartWriteSome(std::shared_ptr<TlsStream> Owner, std::span<const std::byte> Input,
                            Prism::IoCarrier::Completion Handler)
            -> void;

        /**
         * @brief 通过引擎发起写半关闭。
         * @param Owner 按值持有的 TLS 流。
         * @param Handler 接收半关闭结果的完成处理器。
         */
        auto StartWriteShutdown(std::shared_ptr<TlsStream> Owner, Prism::IoCarrier::Completion Handler)
            -> void;

        /**
         * @brief 通过引擎发起 TLS 握手。
         * @param Owner 按值持有的 TLS 流。
         * @param Side 客户端或服务端握手角色。
         * @param Handler 接收握手结果的完成处理器。
         */
        auto StartHandshake(std::shared_ptr<TlsStream> Owner, Net::ssl::stream_base::handshake_type Side,
                            Prism::IoCarrier::Completion Handler)
            -> void;

        /**
         * @brief 通过引擎发起 TLS 双向关闭。
         * @param Owner 按值持有的 TLS 流。
         * @param Handler 接收关闭结果的完成处理器。
         */
        auto StartShutdown(std::shared_ptr<TlsStream> Owner, Prism::IoCarrier::Completion Handler)
            -> void;

        /** @brief TLS 协议引擎及其操作状态。 */
        std::unique_ptr<Detail::TlsEngine> Engine_;
    };
} // namespace Prism::Transport
