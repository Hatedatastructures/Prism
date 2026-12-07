/**
 * @file Client.hpp
 * @brief XHTTP Stream-one 客户端状态机。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Http/V2/Detail/WirePump.hpp>
#include <Prism/Protocols/Transport/Xhttp/Detail/Retirement.hpp>
#include <Prism/Protocols/Transport/Xhttp/SplitIo/ClientTls.hpp>
#include <Prism/Protocols/Transport/Xhttp/SplitIo/Types.hpp>
#include <Prism/Protocols/Transport/Xhttp/StreamIo/Io.hpp>
#include <Prism/Protocols/Transport/Xhttp/WireWriter.hpp>

#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <exception>
#include <memory>

namespace Prism::Xhttp::Detail
{
    /** @brief 持有 Stream-one 客户端的协议流和生命周期状态。 */
    struct CliState final
    {
        /** @brief 承载 HTTP/2 会话的加密传输。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;

        /** @brief 管理 HTTP/2 流和帧的会话。 */
        SharedH2Session Session;
        /** @brief 序列化并写出 HTTP/2 帧的驱动器。 */
        std::shared_ptr<h2detail::WirePump> Wire;
        /** @brief 承载 Stream-one 数据流的传输。 */
        std::shared_ptr<StreamIo> Transport;
        /** @brief 通知等待方服务端响应结果的通道。 */
        std::shared_ptr<ResponseChannel> Response;
        /** @brief 通知等待方驱动任务完成的通道。 */
        std::shared_ptr<DriverCompletionChannel> DriverDone;
        /** @brief 会话驱动任务是否已经启动。 */
        bool DriverStarted{false};
        /** @brief 会话驱动任务是否已经完成。 */
        bool DriverCompleted{false};
        /** @brief 是否已经请求关闭会话。 */
        std::atomic_bool Closing{false};

        /**
         * @brief 检查传输是否记录了关闭失败。
         * @return 传输存在且记录了失败时为 true，否则为 false。
         */
        [[nodiscard]] auto HasCloseFailure() const noexcept
            -> bool
        {
            return Transport && Transport->CloseFailure().Failed();
        }

        /**
         * @brief 读取传输记录的关闭结果。
         * @return 传输的关闭失败值；传输不存在时返回成功值。
         */
        [[nodiscard]] auto CloseFailureValue() const noexcept
            -> Prism::Fault::Failure
        {
            if (Transport)
            {
                return Transport->CloseFailure();
            }
            return {};
        }

        /**
         * @brief 关闭客户端各层并等待排空。
         * @return 等待排空尝试结束，交付物理退休状态及首个错误。
         */
        [[nodiscard]] auto CloseAndDrain()
            -> Net::awaitable<FactoryRetirementReceipt>
        {
            return Detail::CloseAndDrainState(*this);
        }
    };
} // namespace Prism::Xhttp::Detail

#include <Prism/Protocols/Transport/Xhttp/Detail/AcceptLink.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail
{

    /** @brief 保存客户端响应头事件；头字段须有效至同步处理返回。 */
    struct ClientHeadersEvent final
    {
        /** @brief 事件所属的 HTTP/2 流标识。 */
        std::int32_t StreamId;
        /** @brief 同步回调期间借用的响应头字段。 */
        const h2::HeaderList& Headers;
        /** @brief 该 HEADERS 帧是否结束响应流。 */
        bool EndStream;
    };

    /**
     * @brief 在客户端会话执行域关闭各层资源。
     * @param State 要关闭的客户端状态；不能为空。
     * @return 首个实际关闭失败；仅本地取消时返回成功。
     * @details 先封止写方，再按层关闭。
     */
    auto CloseClientOwnerOnExecutor(const std::shared_ptr<CliState>& State) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 在加密传输执行域发起客户端关闭。
     * @param WeakState 会话状态的弱引用，不延长其生命周期。
     * @return 状态不存在时返回成功；重复调用返回已记录结果；首次调用返回关闭首因。
     * @details 只有首次调用会关闭各层资源。
     */
    auto CloseClientOwner(const std::weak_ptr<CliState>& WeakState) noexcept
        -> Prism::Fault::Failure;

    /**
     * @brief 刷新客户端控制的 HTTP/2 帧。
     * @param State 持有 wire 写泵的客户端状态；不能为空。
     * @return 等待控制帧刷新结束；成功无值，失败时返回原因。
     */
    [[nodiscard]] auto FlushClientFrames(const std::shared_ptr<CliState>& State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    /**
     * @brief 结束指定 HTTP/2 流的发送方向。
     * @param WeakState 会话状态的弱引用，不延长其生命周期。
     * @param StreamId 要结束发送方向的流标识。
     * @return 等待 END_STREAM 处理结束；状态已不存在时返回 BrokenPipe 类失败。
     */
    auto FinishClientStream(const std::weak_ptr<CliState>& WeakState, const std::int32_t StreamId)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    /**
     * @brief 处理匹配流的响应头并交付接受状态。
     * @param WeakState 会话状态的弱引用，不延长其生命周期。
     * @param Event 同步使用的响应头事件。
     */
    auto HandleClientHeaders(const std::weak_ptr<CliState>& WeakState, const ClientHeadersEvent& Event)
        -> void;

    /**
     * @brief 将匹配流收到的 DATA 交给传输缓冲。
     * @param WeakState 会话状态的弱引用，不延长其生命周期。
     * @param StreamId 收到数据的 HTTP/2 流标识。
     * @param Data 只借用到本次同步调用返回的 DATA 载荷。
     */
    auto HandleClientData(const std::weak_ptr<CliState>& WeakState, const std::int32_t StreamId,
        std::span<const std::byte> Data)
        -> void;

    /**
     * @brief 将匹配流的 EOF 或 reset 传给读取方向。
     * @param WeakState 会话状态的弱引用，不延长其生命周期。
     * @param Closure 远端结束或重置接收方向的事件。
     */
    auto HandleClientClose(const std::weak_ptr<CliState>& WeakState, const h2::StreamReceiveClosure& Closure)
        -> void;

    /**
     * @brief 驱动客户端会话直到读写终态和关闭完成。
     * @param State 按值保活的客户端状态。
     * @return 等待驱动结束；结果通过传输和响应通道交付，协程本身无返回值。
     */
    auto RunClientDriver(std::shared_ptr<CliState> State)
        -> Net::awaitable<void>;

    /** @brief 记录客户端驱动的失败原因和本地关闭完成状态。 */
    struct ClientDriverOutcome final
    {
        /** @brief 驱动交付的首个失败或终态。 */
        Prism::Fault::Failure Failure;
        /** @brief 驱动是否应作为失败结束。 */
        bool Failed{false};
        /** @brief 驱动是否因本地关闭而正常结束。 */
        bool LocalCloseCompletion{false};
    };

    /**
     * @brief 持续读取并处理客户端 HTTP/2 帧。
     * @param State 按值保活的客户端状态。
     * @param[out] Buffer 读取复用的缓冲，协程结束前由本协程持有。
     * @param[out] Outcome 接收驱动终态和过程失败。
     * @return 等待会话达到读取终态或发生非本地失败。
     */
    [[nodiscard]] auto DriveClientSession(const std::shared_ptr<CliState>& State, std::span<std::byte> Buffer,
        ClientDriverOutcome& Outcome)
        -> Net::awaitable<void>;

    /**
     * @brief 创建并接线客户端 HTTP/2 状态。
     * @param Encrypted 按值接管的加密传输。
     * @param Endpoint 按值接管的激活数据面。
     * @return 新建并持有全部客户端资源的共享状态。
     */
    [[nodiscard]] auto MakeClientState(std::shared_ptr<Prism::Transport::Encrypted> Encrypted,
        std::shared_ptr<Prism::Transport::ByteStream> Endpoint)
        -> std::shared_ptr<CliState>;

    /**
     * @brief 记录失败原因并等待客户端状态退休尝试。
     * @param Retirement 持有客户端状态的退休控制器。
     * @param Cause 要优先保留的失败原因。
     * @return 等待本轮退休结束；返回首因或资源尚未退休的 Blocked。
     */
    [[nodiscard]] auto RetireClientState(RetireCtrl<CliState>& Retirement, Prism::Fault::Failure Cause)
        -> Net::awaitable<Prism::Fault::Failure>;

    /**
     * @brief 完成客户端驱动并发布异常终态。
     * @param State 驱动期间保活的客户端状态。
     * @param Exception 驱动协程异常；正常完成时为空。
     */
    auto CompleteClientDriver(const std::shared_ptr<CliState>& State, std::exception_ptr Exception)
        -> void;

    /**
     * @brief 在客户端执行器上后台启动驱动协程。
     * @param State 按值保活并交给驱动协程的客户端状态。
     */
    auto StartClientDriver(const std::shared_ptr<CliState>& State)
        -> void;

    /**
     * @brief 同步提交 Stream client 的 HTTP/2 设置与请求头。
     * @param State 持有 HTTP/2 会话和加密传输的状态；不转移所有权。
     * @param Cfg 请求配置；只在本次同步调用中读取。
     * @param Host 请求 authority；只借用到头字段构建完成。
     * @return 成功返回空值；stream 打开失败时保留完整 HTTP/2 Failure。
     * @note 在会话执行器上同步调用；POST 保留本地写方向。
     */
    [[nodiscard]] auto OpenClientStream(const std::shared_ptr<CliState>& State, const Config& Cfg,
        std::string_view Host)
        -> std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 等待服务端接受流或在三十秒后退休客户端。
     * @param State 持有响应通道和传输的客户端状态。
     * @param Retirement 失败时执行退休的客户端控制器。
     * @return 等待响应结束；成功返回接受载体，超时、通道失败或拒绝时返回失败。
     */
    [[nodiscard]] auto WaitClientResponse(const std::shared_ptr<CliState>& State,
        RetireCtrl<CliState>& Retirement)
        -> Net::awaitable<FactoryResult>;

    /**
     * @brief 在已准备的准入块内建立 TLS、HTTP/2 与数据面。
     * @param Request 按值持有的连接输入，协程期间保持存活。
     * @param Admission 调用方持有的准入块，协程期间保持有效。
     * @param Retirement 调用方持有的退休控制器，协程期间保持有效。
     * @return 等待建连与响应；成功返回接受载体，失败返回首个原因。
     */
    [[nodiscard]] auto ConnectStreamCore(ClientConnectRequest Request,
        Prism::Contract::InboundAdmission& Admission, RetireCtrl<CliState>& Retirement)
        -> Net::awaitable<FactoryResult>;

    /**
     * @brief 准备准入后建立 XHTTP Stream-one 客户端。
     * @param Request 按值接管的底层载体和连接配置。
     * @return 等待准入及建连结束；成功返回接受载体，失败返回首个原因。
     * @details 异常时依次退休准入块和客户端状态。
     */
    [[nodiscard]] auto ConnectStream(ClientConnectRequest Request)
        -> Net::awaitable<FactoryResult>;

} // namespace Prism::Xhttp::Detail
