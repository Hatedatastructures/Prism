/**
 * @file WsOwner.hpp
 * @brief WebSocket 会话连接的握手、帧和关闭入口。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>

#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/ConnClose.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/ConnFrame.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/Handshake.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/Session.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/ConnStream.hpp>
#include <Prism/Protocols/Ws/Detail/Connection/Transport.hpp>
#include <Prism/Transport/ActOwner.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <vector>

namespace Prism::Ws::Detail
{

    namespace Net = boost::asio;

    /**
     * @class WsOwner
     * @brief WebSocket 会话连接（IoCarrier 装饰器）。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class WsOwner : public Prism::IoCarrier
    {
    private:
        /**
         * @brief 从已拥有的上游传输取得连接 executor。
         * @param Upstream 同步借用的上游共享 owner。
         * @return 上游 executor；空传输返回空 executor。
         */
        static auto SelectExecutor(const SharedIoCarrier& Upstream)
            -> Net::any_io_executor
        {
            if (!Upstream)
            {
                return {};
            }
            return Upstream->Executor();
        }

    public:
        /**
         * @brief 单条 WebSocket 消息允许的最大载荷字节数。
         */
        static constexpr std::size_t MaxFramePayload = ConnFrame<Memory>::MaxFramePayload;

        /**
         * @brief 会话内存策略类型。
         */
        using MemoryType = Memory;

        /**
         * @brief 接管上游并建立 WebSocket 连接状态。
         * @param Upstream 底层传输共享 owner，移交给连接。
         * @param Bytes 与传输同生命周期的 BytePool 共享 owner，移交给会话。
         * @param Client 客户端视角；客户端发送的帧需要掩码。
         * @details executor 继承自 Upstream。
         */
        explicit WsOwner(SharedIoCarrier Upstream, std::shared_ptr<Prism::Memory::BytePool> Bytes,
                             bool Client)
            : Prism::IoCarrier(SelectExecutor(Upstream)),
              Session_(std::move(Upstream), std::move(Bytes), Client),
              Activity_(CreateActivity(Prism::IoCarrier::Activity(), Session_)), Transport_(Session_),
              Close_(Session_, *this), Frame_(Session_, Transport_, Close_),
              Stream_(Session_, Frame_, Close_), Handshake_(Session_, Transport_)
        {
        }

        /**
         * @brief 禁止复制连接及其借用状态。
         * @param 1 不可复制的连接。
         */
        WsOwner(const WsOwner&) = delete;

        /**
         * @brief 禁止复制赋值连接及其借用状态。
         * @param 1 不可复制的连接。
         * @return 此赋值操作被禁用，不产生结果。
         */
        auto operator=(const WsOwner&)
            -> WsOwner& = delete;

        /**
         * @brief 返回连接当前使用的执行器。
         * @return 会话持有的执行器；没有上游时返回空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Session_.Executor();
        }

        /**
         * @brief 返回本层与已接收下层的组合活动回执。
         * @return 保持本层操作、控制动作和下层活动的共享回执。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        /**
         * @brief 客户端发送 Upgrade 请求并校验 101 响应。
         * @param Key 客户端密钥，借用至协程结束。
         * @param Host 请求的 Host 字段值，借用至协程结束。
         * @return 等待握手结束；成功无值，失败返回错误。
         * @note 失败时调用方仍负责关闭及排空。
         */
        [[nodiscard]] auto WriteHandshake(std::string_view Key, std::string_view Host)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            PrepareHandshake();
            return Handshake_.WriteHandshake(Key, Host);
        }

        /**
         * @brief 服务端读取 Upgrade 请求并发送 101 响应。
         * @param[out] Key 接收请求密钥，借用至协程结束；响应发送失败时也可能已写入。
         * @param ExpectedPath 非空时要求匹配的路径，借用至协程结束。
         * @param ExpectedHost 非空时要求匹配的 Host，借用至协程结束。
         * @return 等待握手结束；成功无值，失败返回错误。
         * @note 失败时调用方仍负责关闭及排空。
         */
        [[nodiscard]] auto ReadHandshake(std::string& Key, std::string_view ExpectedPath = {},
                                         std::string_view ExpectedHost = {})
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            PrepareHandshake();
            return Handshake_.ReadHandshake(Key, ExpectedPath, ExpectedHost);
        }

        /**
         * @brief 启动一次已解帧应用数据的部分读取。
         * @param[out] Buffer 调用方读取缓冲，须有效至 Handler 开始执行。
         * @param Handler 在连接执行器接收一次读取结果。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WsReadWork>(
                WsRead{std::static_pointer_cast<WsOwner>(IoCarrier::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 启动一次应用数据写入并编码为 binary 帧。
         * @param Buffer 调用方只读缓冲，须有效且保持不变至 Handler 开始执行。
         * @param Handler 在连接执行器接收一次写入结果。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Initiate<WsWriteWork>(
                WsWrite{std::static_pointer_cast<WsOwner>(IoCarrier::shared_from_this()), Buffer},
                std::move(Handler));
        }

        /**
         * @brief 发送有序 WebSocket close 帧并保留读取方向。
         * @param Handler 在连接执行器接收一次半关闭结果；成功表示 close 帧已完整发送。
         * @details 已有关闭发送在途时报告 Blocked。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Stream_.StartWriteShutdown(IoCarrier::shared_from_this(), std::move(Handler));
        }

        /**
         * @brief 交付底层关闭命令。
         * @details Activity 排空后才完成退栈。
         * @return 成功只表示关闭命令已受理；失败时返回控制错误。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Close_.Close();
        }

        /**
         * @brief 只取消底层挂起操作，保留连接状态。
         * @return 成功只表示取消命令已受理；失败时返回控制错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Close_.Cancel();
        }

        /**
         * @brief 借用下一层载体用于导航。
         * @return 非拥有指针；未持有上游时为空。Release 移出共享 owner 后，
         *         此指针是否继续有效取决于其他 owner。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier* override
        {
            return Close_.NextLayer();
        }

        /**
         * @brief 只读借用下一层载体用于导航。
         * @return 非拥有指针；未持有上游时为空。Release 移出共享 owner 后，
         *         此指针是否继续有效取决于其他 owner。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier* override
        {
            return Close_.NextLayer();
        }

        /**
         * @brief 在本层及下层活动退休后移交上游。
         * @return 活动已退休时返回持有的上游；未退休或上游为空时返回空。
         * @note 调用方须先排空活动并确认退休。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            if (!Activity_->IsRetired())
                return {};
            return Close_.Release();
        }

        /**
         * @brief 获取握手生成的 Sec-WebSocket-Accept。
         * @return 对握手保存值的只读引用；重新握手或对象销毁后失效。
         */
        [[nodiscard]] auto Accept() const noexcept
            -> const std::string&
        {
            return Handshake_.Accept();
        }

    private:
        /**
         * @brief 把基类操作预约与本连接实际接收的下层 owner 组合为单一物理回执。
         * @param Parent 本层 IoCarrier 操作与控制预约的 owner。
         * @param Session 保存本连接已接管下层 owner 的状态，仅在调用期间借用。
         * @return 聚合本层前门及下层真实 owner 的活动回执。
         */
        [[nodiscard]] static auto CreateActivity(std::shared_ptr<Prism::Contract::CarrAct> Parent,
                                                 const Session<Memory>& Session)
            -> std::shared_ptr<Prism::Contract::CarrAct>
        {
            std::vector<std::shared_ptr<Prism::Contract::CarrAct>> Children;
            if (auto Upstream = Session.Underlying())
            {
                Children.push_back(Upstream->Activity());
            }
            return Prism::Transport::MakeActivityGroup(std::move(Parent), std::move(Children));
        }

        /** @brief 持有 WebSocket 读取的流所有者并借用目标缓冲区。 */
        struct WsRead final
        {
            /** @brief 保持本次读取期间连接存活。 */
            std::shared_ptr<WsOwner> Owner;
            /** @brief 调用方读取缓冲，须有效至 Handler 开始执行。 */
            std::span<std::byte> Buffer;
        };

        /** @brief 持有 WebSocket 写入的流所有者并借用待写缓冲区。 */
        struct WsWrite final
        {
            /** @brief 保持本次写入期间连接存活。 */
            std::shared_ptr<WsOwner> Owner;
            /** @brief 调用方只读缓冲，须有效且保持不变至 Handler 开始执行。 */
            std::span<const std::byte> Buffer;
        };

        /** @brief 在流执行器启动一次 WebSocket 读取。 */
        struct WsReadWork final
        {
            /**
             * @brief 执行组合读取并交付一次结果。
             * @tparam State Boost.Asio 组合操作状态类型。
             * @param[in,out] Operation 组合操作的执行状态。
             * @param Input 按值持有的连接 owner 与借用缓冲。
             */
            template <class State>
            auto operator()(State Operation, WsRead Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                const auto Result = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->Stream_.ReadPartial(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在流执行器启动一次 WebSocket 写入。 */
        struct WsWriteWork final
        {
            /**
             * @brief 执行组合写入并交付一次结果。
             * @tparam State Boost.Asio 组合操作状态类型。
             * @param[in,out] Operation 组合操作的执行状态。
             * @param Input 按值持有的连接 owner 与借用缓冲。
             */
            template <class State>
            auto operator()(State Operation, WsWrite Input) const
                -> void
            {
                Prism::IoCarrier::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(
                    Input.Owner->Executor(), Input.Owner->Stream_.WritePartial(Input.Buffer, Error),
                    Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };

        /**
         * @brief 使用连接执行器启动组合 I/O 操作。
         * @tparam Work 组合操作的工作类型。
         * @tparam Input 按值保存的连接 owner 与借用缓冲类型。
         * @param Value 按值移入组合操作的输入。
         * @param Handler 接收一次 I/O 结果的完成器。
         */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 清除关闭、分片和流适配状态以开始新握手。
         */
        auto PrepareHandshake()
            -> void
        {
            Close_.Reset();
            Frame_.Reset();
            Stream_.Reset();
        }

        /** @brief WebSocket 会话状态与资源所有者类型。 */
        using Session = Prism::Ws::Detail::Session<Memory>;
        /** @brief WebSocket 底层读写所有者类型。 */
        using Transport = Prism::Ws::Detail::Transport<Memory>;
        /** @brief WebSocket 关闭控制所有者类型。 */
        using CloseOwner = ConnClose<Memory>;
        /** @brief WebSocket 帧编解码所有者类型。 */
        using Frame = ConnFrame<Memory>;
        /** @brief WebSocket 应用数据流所有者类型。 */
        using Stream = ConnStream<Memory>;
        /** @brief WebSocket HTTP Upgrade 握手所有者类型。 */
        using Handshake = Prism::Ws::Detail::Handshake<Memory>;

        /** @brief 保存上游、字节池和握手关闭状态。 */
        Session Session_;
        /** @brief 聚合本层操作与下游真实 owner 的活动回执。 */
        std::shared_ptr<Prism::Contract::CarrAct> Activity_;
        /** @brief 借用会话的底层读写状态。 */
        Transport Transport_;
        /** @brief 借用会话与本连接的关闭控制状态。 */
        CloseOwner Close_;
        /** @brief 借用会话、传输与关闭状态执行帧编解码。 */
        Frame Frame_;
        /** @brief 借用会话、帧与关闭状态适配应用数据流。 */
        Stream Stream_;
        /** @brief 借用会话与传输执行 HTTP Upgrade 握手。 */
        Handshake Handshake_;
    };

    static_assert(Prism::IoCarrierLike<WsOwner<>>);

} // namespace Prism::Ws::Detail
