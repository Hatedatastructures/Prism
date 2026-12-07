/**
 * @file Client.hpp
 * @brief XHTTP Stream-up 与 Packet-up 客户端状态机。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Protocols/Transport/Xhttp/Detail/Retirement.hpp>
#include <Prism/Protocols/Transport/Xhttp/SplitIo/ClientTls.hpp>
#include <Prism/Protocols/Transport/Xhttp/SplitIo/Io.hpp>
#include <Prism/Protocols/Transport/Xhttp/SplitIo/Types.hpp>
#include <Prism/Protocols/Transport/Xhttp/WireWriter.hpp>

#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>

namespace Prism::Xhttp::Detail
{
    /** @brief 持有 Split 客户端的协议流和生命周期状态。 */
    struct SplitCli final
    {
        /** @brief 承载 HTTP/2 会话的加密传输。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;
        /** @brief 管理 HTTP/2 流和帧的会话。 */
        SharedH2Session Session;
        /** @brief 序列化 HTTP/2 wire 输出的写入器。 */
        std::shared_ptr<WireWriter> Wire;
        /** @brief 已创建的双向 split 传输。 */
        std::shared_ptr<SplitIo> Transport;
        /** @brief 通知等待方服务端响应结果的通道。 */
        std::shared_ptr<ResponseChannel> Response;
        /** @brief 通知等待方驱动任务完成的通道。 */
        std::shared_ptr<DriverCompletionChannel> DriverDone;
        /** @brief 此会话使用的 XHTTP 配置。 */
        Config Cfg;
        /** @brief 请求中使用的服务端 authority。 */
        std::string Host;
        /** @brief 关联上传与下载请求的会话标识。 */
        std::string SessionId;
        /** @brief 上传 HTTP/2 流标识；负值表示尚未设置。 */
        std::int32_t UploadStream{-1};
        /** @brief 下载 HTTP/2 流标识；负值表示尚未设置。 */
        std::int32_t DownloadStream{-1};
        /** @brief 下一个 Packet-up 请求使用的序号。 */
        std::uint64_t NextSequence{0};
        /** @brief 会话驱动任务是否已经启动。 */
        bool DriverStarted{false};
        /** @brief 会话驱动任务是否已经完成。 */
        bool DriverCompleted{false};
        /** @brief 关闭或退休过程中记录的首个失败。 */
        Prism::Fault::Failure CloseFailure;
        /** @brief 客户端 owner 是否已开始关闭流程。 */
        bool CloseStarted{false};
        /** @brief 是否已经请求关闭会话。 */
        std::atomic_bool Closing{false};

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
#include <Prism/Protocols/Transport/Xhttp/SplitIo/Path.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Xhttp::Detail
{

    /**
     * @brief 收集并写出客户端 HTTP/2 待发送帧。
     * @param State 借用的非空客户端状态，须有效至协程结束。
     * @return 等待写入结束；无待发数据或写入成功时成功，否则返回写入错误。
     */
    [[nodiscard]] auto FlushSplitClient(const std::shared_ptr<SplitCli>& State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    /** @brief 通过弱引用的加密传输写出 Split 客户端帧。 */
    struct SplitClientWireWriter final
    {
        /** @brief 不延长加密传输生命周期的弱引用。 */
        std::weak_ptr<Prism::Transport::Encrypted> Encrypted;

        /**
         * @brief 写出一段客户端帧字节。
         * @param Data 借用的字节，须保持有效且不变至协程结束。
         * @return 等待完整写出；传输不存在、写入失败或短写时返回错误。
         */
        [[nodiscard]] auto operator()(std::span<const std::byte> Data) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return Run(Encrypted, Data);
        }

        /**
         * @brief 锁定加密传输并写出一段帧字节。
         * @param Encrypted 加密传输的弱引用。
         * @param Data 借用的字节，须保持有效且不变至协程结束。
         * @return 等待完整写出；传输不存在、写入失败或短写时返回错误。
         */
        [[nodiscard]] static auto Run(std::weak_ptr<Prism::Transport::Encrypted> Encrypted,
            std::span<const std::byte> Data)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };

    /** @brief 通过弱引用的客户端状态提交上传数据。 */
    struct SplitClientUploadWriter final
    {
        /** @brief 不延长客户端状态生命周期的弱引用。 */
        std::weak_ptr<SplitCli> State;

        /**
         * @brief 提交客户端上传字节。
         * @param Data 借用的字节，须保持有效且不变至协程结束。
         * @return 等待提交及写出结束；成功无值，失败返回错误。
         */
        [[nodiscard]] auto operator()(std::span<const std::byte> Data) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return Run(State, Data);
        }

        /**
         * @brief 锁定客户端状态并按当前模式发送上传字节。
         * @param State 客户端状态的弱引用。
         * @param Data 借用的字节，须保持有效且不变至协程结束。
         * @return 等待提交及写出结束；成功无值，失败返回错误。
         */
        [[nodiscard]] static auto Run(std::weak_ptr<SplitCli> State, std::span<const std::byte> Data)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };

    /**
     * @brief 请求取消并关闭客户端底层资源。
     * @param WeakState 客户端状态的弱引用。
     * @return 返回已记录的首个关闭失败；状态已销毁或无失败时返回成功。
     */
    auto CloseSplitClientOwner(const std::weak_ptr<SplitCli>& WeakState) noexcept
        -> Prism::Fault::Failure;

    /** @brief 通过弱引用请求关闭 Split 客户端状态。 */
    struct SplitClientCloseHandler final
    {
        /** @brief 不延长客户端状态生命周期的弱引用。 */
        std::weak_ptr<SplitCli> State;

        /**
         * @brief 请求关闭客户端底层资源。
         * @return 返回关闭请求记录的失败，或成功值。
         */
        auto operator()() const
            -> Prism::Fault::Failure
        {
            return CloseSplitClientOwner(State);
        }
    };

    /** @brief 检查 Split 客户端下载流的响应头并通知接入结果。 */
    struct SplitClientHeadersObserver final
    {
        /** @brief 不延长客户端状态生命周期的弱引用。 */
        std::weak_ptr<SplitCli> State;

        /**
         * @brief 检查下载流响应状态并尝试通知等待方。
         * @param StreamId 响应头所属的 HTTP/2 流标识。
         * @param Headers 同步借用的响应头字段。
         * @param 3 未使用的流结束标志。
         */
        auto operator()(const std::int32_t StreamId, const h2::HeaderList& Headers, const bool) const
            -> void;
    };

    /** @brief 同步处理真实 download stream 的 FIN/RST，不强持 client owner。 */
    struct SplitClientStreamCloseObserver final
    {
        /** @brief 不延长客户端状态生命周期的弱引用。 */
        std::weak_ptr<SplitCli> State;

        /**
         * @brief 将下载流 FIN 或错误通知传输。
         * @param Closure 同步借用的流关闭信息。
         */
        auto operator()(const h2::StreamReceiveClosure& Closure) const
            -> void;
    };

    /** @brief 向 Split 客户端下载传输交付收到的数据。 */
    struct SplitClientDataObserver final
    {
        /** @brief 不延长客户端状态生命周期的弱引用。 */
        std::weak_ptr<SplitCli> State;

        /**
         * @brief 向下载传输交付对应流的数据。
         * @param StreamId 数据所属的 HTTP/2 流标识。
         * @param Data 同步借用的帧数据。
         */
        auto operator()(const std::int32_t StreamId, const std::span<const std::byte> Data) const
            -> void;
    };

    /** @brief 保存 Split 客户端连接输入；TLS 上下文须在连接结束前有效。 */
    struct SplitClientConnectRequest final
    {
        /** @brief 按值持有的原始底层传输。 */
        SharedIoTransport Raw;
        /** @brief 借用的 TLS 上下文，须有效至连接结束。 */
        Net::ssl::context& SslContext;
        /** @brief 客户端使用的 XHTTP 配置。 */
        Config Cfg;
        /** @brief TLS 与 HTTP/2 请求使用的主机名。 */
        std::string Host;
    };

    /** @brief XHTTP Split 客户端状态构造的完整 owning 输入。 */
    struct SplitClientStateRequest final
    {
        /** @brief 按值移交的加密流。 */
        Prism::Transport::Encrypted::SharedStream Stream;
        /** @brief 按值移交的 XHTTP 配置。 */
        Config Configuration;
        /** @brief 请求使用的服务端 authority。 */
        std::string Host;
    };

    /**
     * @brief 请求关闭客户端传输或其底层 owner。
     * @param State 同步借用的非空客户端状态。
     */
    auto CloseSplitClient(const std::shared_ptr<SplitCli>& State)
        -> void;

    /**
     * @brief 创建客户端会话、传输和回调状态。
     * @param Request 按值移交的加密流、配置和主机名。
     * @return 新建客户端状态的共享句柄。
     */
    [[nodiscard]] auto MakeSplitClientState(SplitClientStateRequest Request)
        -> std::shared_ptr<SplitCli>;

    /**
     * @brief 创建客户端上传及下载 HTTP/2 流。
     * @param State 同步借用的非空客户端状态。
     * @return 所需流均已创建时成功；创建失败时返回错误。
     * @note 在会话执行域调用；外层 owner 负责排空和关闭。
     */
    [[nodiscard]] auto OpenSplitClientStreams(const std::shared_ptr<SplitCli>& State)
        -> std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 驱动客户端读取、处理和写出 HTTP/2 帧。
     * @param State 按值持有的非空客户端状态。
     * @return 等待驱动循环退出；结果通过状态和通道交付。
     */
    [[nodiscard]] auto RunSplitClientDriver(std::shared_ptr<SplitCli> State)
        -> Net::awaitable<void>;

    /**
     * @brief 处理驱动异常并尝试通知驱动完成。
     * @param State 同步借用的非空客户端状态。
     * @param Exception 驱动协程异常，可为空。
     */
    auto CompleteSplitClientDriver(const std::shared_ptr<SplitCli>& State, std::exception_ptr Exception)
        -> void;

    /**
     * @brief 在加密传输执行器上启动客户端驱动。
     * @param State 同步借用的非空客户端状态；协程和回调另行持有。
     */
    auto StartSplitClientDriver(const std::shared_ptr<SplitCli>& State)
        -> void;

    /**
     * @brief 尝试退休客户端状态并保留失败原因。
     * @param Retirement 退休控制器，须有效至协程结束。
     * @param Cause 原始失败原因。
     * @return 等待退休尝试结束后返回控制器交付的失败值。
     */
    [[nodiscard]] auto RetireSplitClientState(RetireCtrl<SplitCli>& Retirement, Prism::Fault::Failure Cause)
        -> Net::awaitable<Prism::Fault::Failure>;

    /**
     * @brief 等待下载流响应并交付客户端传输。
     * @param State 借用的非空客户端状态，须有效至协程结束。
     * @param Retirement 退休控制器，须有效至协程结束。
     * @return 等待响应；接受时返回传输，超时、拒绝或读取失败时尝试退休并返回错误。
     */
    [[nodiscard]] auto WaitSplitClientResponse(const std::shared_ptr<SplitCli>& State,
        RetireCtrl<SplitCli>& Retirement)
        -> Net::awaitable<FactoryResult>;

    /**
     * @brief 建立 TLS、创建客户端状态并等待下载响应。
     * @param Request 按值接收的连接输入；其中 TLS 上下文须保持有效。
     * @param Admission 入站资源交接 owner，须有效至协程结束。
     * @param Retirement 客户端退休控制器，须有效至协程结束。
     * @return 等待连接结束；成功返回传输，失败返回错误并处理已接管资源。
     */
    [[nodiscard]] auto ConnectSplitCore(SplitClientConnectRequest Request,
        Prism::Contract::InboundAdmission& Admission, RetireCtrl<SplitCli>& Retirement)
        -> Net::awaitable<FactoryResult>;

    /**
     * @brief 准备入站资源并建立 Split 客户端传输。
     * @param Request 按值接收的连接输入；其中 TLS 上下文须保持有效。
     * @return 等待连接结束；成功返回传输，失败返回错误。
     */
    [[nodiscard]] auto ConnectSplit(SplitClientConnectRequest Request)
        -> Net::awaitable<FactoryResult>;

} // namespace Prism::Xhttp::Detail
