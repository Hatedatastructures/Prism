/**
 * @file Session.hpp
 * @brief WebSocket 连接状态、上游和字节池。
 * @note 实例非线程安全，应在同一协程或线程内使用。
 */
#pragma once

#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoAdapter.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/WebSocket/FrameGate.hpp>

#include <boost/asio/any_io_executor.hpp>

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace Prism::Ws::Detail
{

    /** @brief WebSocket 状态实现使用的 Boost.Asio 命名别名。 */
    namespace Net = boost::asio;

    /**
     * @class Session
     * @brief WebSocket 连接状态与底层传输所有者。
     * @tparam Memory 调用方装配 WebSocket 会话使用的 PMR 内存限制。
     */
    template <Prism::Memory::Restrict Memory>
    class Session final
    {
    public:
        /**
         * @brief 接管底层载体的共享所有权并建立 WebSocket 会话状态。
         * @param Upstream 底层传输共享 owner；executor 由此继承。
         * @param Bytes 同一连接生命周期的有界字节池共享 owner。
         * @param Client 客户端视角为 true，服务端视角为 false；客户端发送帧需要掩码。
         */
        explicit Session(SharedIoTransport Upstream, std::shared_ptr<Prism::Memory::BytePool> Bytes,
            bool Client)
            : NextLayer_(std::move(Upstream)), Bytes_(std::move(Bytes)), Client_(Client)
        {
            if (NextLayer_)
            {
                FrameWriter_ = std::make_shared<FrameGate>(NextLayer_->Executor());
                Plane_ = std::make_shared<Prism::Transport::IoAdapter>(NextLayer_);
            }
        }

        /**
         * @brief 禁止复制连接状态及其共享 owner。
         * @param 1 不可复制的连接状态。
         */
        Session(const Session&) = delete;

        /**
         * @brief 禁止复制赋值连接状态。
         * @param 1 不可复制的连接状态。
         * @return 此赋值操作被禁用。
         */
        auto operator=(const Session&) -> Session& = delete;

        /**
         * @brief 返回底层载体提供的执行器。
         * @return 存在底层载体时返回其执行器，否则返回默认空执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 返回可修改的底层载体导航视图。
         * @return 非拥有指针；失效时机与 NextLayer_ 的共享所有权一致。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport*
        {
            return NextLayer_.get();
        }

        /**
         * @brief 返回只读的底层载体导航视图。
         * @return 非拥有指针；失效时机与 NextLayer_ 的共享所有权一致。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport*
        {
            return NextLayer_.get();
        }

        /**
         * @brief 复制底层载体的共享所有权。
         * @return 指向当前底层载体的共享 owner；未配置时为空。
         */
        [[nodiscard]] auto Underlying() const
            -> SharedIoTransport
        {
            return NextLayer_;
        }

        /**
         * @brief 标记关闭、移除数据面并移交底层载体 owner。
         * @return 被移出的底层共享 owner；尚未配置时为空。
         * @details 同时清除握手完成标志并封止写方向。
         */
        [[nodiscard]] auto Release()
            -> SharedIoTransport
        {
            MarkClosed(true);
            Plane_.reset();
            return std::move(NextLayer_);
        }

        /**
         * @brief 查询当前是否持有底层载体。
         * @return NextLayer_ 非空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasUpstream() const noexcept
            -> bool
        {
            return NextLayer_ != nullptr;
        }

        /**
         * @brief 查询当前是否持有连接字节池。
         * @return Bytes_ 非空时返回 true，否则返回 false。
         */
        [[nodiscard]] auto HasBytes() const noexcept
            -> bool
        {
            return Bytes_ != nullptr;
        }

        /**
         * @brief 借用连接生命周期内的字节池 owner。
         * @return 对 Bytes_ 的 const 引用；下次替换或对象销毁后失效。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> const std::shared_ptr<Prism::Memory::BytePool>&
        {
            return Bytes_;
        }

        /**
         * @brief 非阻塞尝试立即获取连接唯一帧写入权。
         * @return 无竞争且未关闭时返回许可，否则返回空。
         */
        [[nodiscard]] auto TryAcquireFrameWriter() noexcept
            -> std::optional<FramePermit>
        {
            if (!FrameWriter_)
            {
                return std::nullopt;
            }
            return FrameWriter_->TryAcquire();
        }

        /**
         * @brief 等待连接唯一帧写入权。
         * @return 等待获取结束；成功返回持至销毁的许可，无门闩返回 InvalidArgument，
         *         关闭或等待失败时返回相应失败。
         */
        [[nodiscard]] auto AcquireFrameWriter()
            -> Net::awaitable<std::expected<FramePermit, Prism::Fault::Failure>>
        {
            if (!FrameWriter_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            co_return co_await FrameWriter_->Acquire();
        }

        /** @brief 最终关闭时封止写入并唤醒所有排队帧写者。 */
        auto CloseFrameWriter() noexcept
            -> void
        {
            if (FrameWriter_)
            {
                FrameWriter_->Close();
            }
        }

        /**
         * @brief 查询构造时选定的客户端或服务端视角。
         * @return 客户端视角返回 true，服务端视角返回 false。
         */
        [[nodiscard]] auto IsClient() const noexcept
            -> bool
        {
            return Client_;
        }

        /**
         * @brief 返回连接当前持有的数据面。
         * @return 非拥有指针；未附加数据面时为空，失效时机与 Plane_ 一致。
         */
        [[nodiscard]] auto Plane() const noexcept
            -> Prism::Transport::ByteStream*
        {
            return Plane_.get();
        }

        /**
         * @brief 移交握手后已激活的数据面。
         * @param Plane 按值移交的数据面 owner；随后由本会话持有。
         * @details 调用条件由外层保证，不在本方法再次检查。
         */
        auto AttachPlane(std::shared_ptr<Prism::Transport::ByteStream> Plane) noexcept
            -> void
        {
            Plane_ = std::move(Plane);
        }

        /**
         * @brief 查询 WebSocket 握手是否已完成。
         * @return 最近状态为握手完成时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsHandshaken() const noexcept
            -> bool
        {
            return Handshaken_;
        }

        /**
         * @brief 查询连接是否已标记关闭。
         * @return 最近状态为关闭时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool
        {
            return Closed_;
        }

        /**
         * @brief 写方向是否已封止。
         * @return 写方向已封止时返回 true，否则返回 false。
         * @details 仅读取终态不封止写方向。
         */
        [[nodiscard]] auto WriteClosed() const noexcept
            -> bool
        {
            return WriteClosed_;
        }

        /**
         * @brief 借用最近生成的握手 Accept 值。
         * @return 对 Accept_ 的 const 引用；开始握手、替换值或销毁后失效。
         */
        [[nodiscard]] auto Accept() const noexcept
            -> const std::string&
        {
            return Accept_;
        }

        /** @brief 清除握手、关闭和写关闭状态，准备新握手。 */
        auto BeginHandshake()
            -> void
        {
            Handshaken_ = false;
            Closed_ = false;
            WriteClosed_ = false;
            Accept_.clear();
        }

        /**
         * @brief 保存握手 Accept 值并标记握手成功。
         * @param Accept 按值移交的 Accept 值，随后由本会话持有。
         */
        auto MarkHandshaken(std::string Accept)
            -> void
        {
            Accept_ = std::move(Accept);
            Handshaken_ = true;
            Closed_ = false;
            WriteClosed_ = false;
        }

        /**
         * @brief 标记连接关闭并选择是否同时重置握手状态。
         * @param ResetHandshake 为 true 时清除握手完成状态并封止写方向，
         *        为 false 时只记录连接关闭。
         */
        auto MarkClosed(bool ResetHandshake) noexcept
            -> void
        {
            Closed_ = true;
            if (ResetHandshake)
            {
                Handshaken_ = false;
                WriteClosed_ = true;
            }
        }

    private:
        /** @brief 持有 WebSocket 下层传输；会话构造后通常非空。 */
        SharedIoTransport NextLayer_;
        /** @brief 持有当前数据面；构造时可为适配器，握手后可为激活面。 */
        std::shared_ptr<Prism::Transport::ByteStream> Plane_;
        /** @brief 持有连接生命周期的有界字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes_;
        /** @brief 持有最近握手响应的 Accept 值。 */
        std::string Accept_;
        /** @brief 客户端视角为 true，服务端视角为 false。 */
        bool Client_{false};
        /** @brief 最近握手是否成功完成。 */
        bool Handshaken_{false};
        /** @brief 连接是否已标记关闭。 */
        bool Closed_{false};
        /** @brief 写方向是否已封止；读取终态不会自行置位。 */
        bool WriteClosed_{false};
        /** @brief 串行化完整 WebSocket 帧写入的门闩。 */
        std::shared_ptr<FrameGate> FrameWriter_;
    };

} // namespace Prism::Ws::Detail
