/**
 * @file Server.hpp
 * @brief XHTTP Stream-up 与 Packet-up 服务端状态机。
 * @details 管理上传、下载及 Packet-up 请求。
 */

#pragma once

#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Protocols/Xhttp/Detail/Retirement.hpp>
#include <Prism/Protocols/Xhttp/SplitIo/Io.hpp>
#include <Prism/Protocols/Xhttp/SplitIo/Path.hpp>
#include <Prism/Protocols/Xhttp/SplitIo/Types.hpp>
#include <Prism/Protocols/Xhttp/WireWriter.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace Prism::Xhttp::Detail
{
    /** @brief 通知服务端接入结果与失败原因的通道。 */
    using SplitReadyChannel =
        Net::experimental::channel<void(boost::system::error_code, Prism::Fault::Failure, bool)>;

    /**
     * @struct SplitSrv
     * @brief 持有 split 传输 的 HTTP/2 stream、driver 与缓冲状态。
     */
    struct SplitSrv final
    {
        /** @brief 承载 HTTP/2 会话的加密传输。 */
        std::shared_ptr<Prism::Transport::Encrypted> Encrypted;
        /** @brief 管理 HTTP/2 流和帧的会话。 */
        SharedH2Session Session;
        /** @brief 序列化 HTTP/2 wire 输出的写入器。 */
        std::shared_ptr<WireWriter> Wire;
        /** @brief 通知接入方是否准备完成的通道。 */
        std::shared_ptr<SplitReadyChannel> Ready;
        /** @brief 通知等待方驱动任务完成的通道。 */
        std::shared_ptr<DriverCompletionChannel> DriverDone;
        /** @brief 已创建的双向 split 传输。 */
        std::shared_ptr<SplitIo> Transport;
        /** @brief 此会话使用的 XHTTP 配置。 */
        Config Cfg;
        /** @brief 关联上传与下载请求的会话标识。 */
        std::string SessionId;
        /** @brief 上传 HTTP/2 流标识；负值表示尚未设置。 */
        std::int32_t UploadStream{-1};
        /** @brief 下载 HTTP/2 流标识；负值表示尚未设置。 */
        std::int32_t DownloadStream{-1};
        /** @brief 会话驱动任务是否已经启动。 */
        bool DriverStarted{false};
        /** @brief 会话驱动任务是否已经完成。 */
        bool DriverCompleted{false};
        /** @brief 驱动路径记录的失败原因。 */
        Prism::Fault::Failure DriverFailure;
        /** @brief 上传流是否已结束。 */
        bool UploadEnded{false};
        /** @brief 是否已经尝试发送接入准备结果。 */
        bool ReadySignaled{false};
        /** @brief 传输创建前暂存的上传数据。 */
        std::vector<std::vector<std::byte>> PendingUpload;
        /** @brief 传输创建前暂存的上传字节总数。 */
        std::size_t PendingUploadBytes{0};
        /** @brief 按流标识暂存的 Packet-up 请求体。 */
        std::map<std::int32_t, std::vector<std::byte>> PacketBodies;
        /** @brief 暂存的 Packet-up 请求体总字节数。 */
        std::size_t PacketBodiesBytes{0};
        /** @brief 关闭或退休过程中记录的首个失败。 */
        Prism::Fault::Failure CloseFailure;
        /** @brief 是否已经请求关闭会话。 */
        std::atomic_bool Closing{false};

        /**
         * @brief 关闭服务端各层并等待排空。
         * @return 等待排空尝试结束，交付物理退休状态和首个错误。
         */
        [[nodiscard]] auto CloseAndDrain()
            -> Net::awaitable<FactoryRetirementReceipt>;
    };
} // namespace Prism::Xhttp::Detail

#include <algorithm>
#include <array>
#include <span>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Xhttp::Detail
{

    /**
     * @brief 收集并写出服务端 HTTP/2 待发送帧。
     * @param State 借用的非空服务端状态，须有效至协程结束。
     * @return 等待写入结束；无待发数据或写入成功时成功，否则返回写入错误。
     */
    [[nodiscard]] auto FlushSplitSession(const std::shared_ptr<SplitSrv>& State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    /** @brief 将服务端下行数据提交到 Split 会话。 */
    struct SplitServerUploadWriter final
    {
        /** @brief 不延长服务端状态生命周期的弱引用。 */
        std::weak_ptr<SplitSrv> State;

        /**
         * @brief 提交下行数据并等待写入推进。
         * @param Data 待写字节，须保持有效且不变至协程结束。
         * @return 等待提交结束，失败时返回对应错误。
         */
        [[nodiscard]] auto operator()(std::span<const std::byte> Data) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            return Run(State, Data);
        }

        /**
         * @brief 锁定服务端状态并发送下行字节。
         * @param State 服务端状态的弱引用。
         * @param Data 借用的字节，须保持有效且不变至协程结束。
         * @return 等待提交及写出结束；成功无值，失败返回错误。
         */
        [[nodiscard]] static auto Run(std::weak_ptr<SplitSrv> State, std::span<const std::byte> Data)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;
    };

    /**
     * @brief 请求取消并关闭服务端底层资源。
     * @param WeakState 服务端状态的弱引用。
     * @return 已记录的首个关闭失败；状态已销毁或无失败时返回成功。
     */
    auto CloseSplitServerOwner(const std::weak_ptr<SplitSrv>& WeakState) noexcept
        -> Prism::Fault::Failure;

    /** @brief 通过弱引用请求关闭 Split 服务端状态。 */
    struct SplitServerCloseHandler final
    {
        /** @brief 不延长服务端状态生命周期的弱引用。 */
        std::weak_ptr<SplitSrv> State;

        /**
         * @brief 请求关闭服务端底层资源。
         * @return 返回关闭请求记录的失败，或成功值。
         */
        auto operator()() const
            -> Prism::Fault::Failure
        {
            return CloseSplitServerOwner(State);
        }
    };

    /** @brief 保存 Split 请求头处理输入；头字段须有效至同步处理返回。 */
    struct SplitServerHeaderInput final
    {
        /** @brief 按值持有的服务端状态。 */
        std::shared_ptr<SplitSrv> State;
        /** @brief 请求头所属的 HTTP/2 流标识。 */
        std::int32_t StreamId{0};
        /** @brief 同步处理期间借用的请求头字段。 */
        const h2::HeaderList& Headers;
        /** @brief 请求头是否同时结束请求流。 */
        bool EndStream{false};
    };

    /**
     * @brief 最多尝试一次通知服务端接入结果。
     * @param State 同步借用的非空服务端状态。
     * @param Accepted 是否接受接入。
     * @param Failure 随结果交付的失败值。
     */
    auto SignalSplitReady(const std::shared_ptr<SplitSrv>& State, const bool Accepted,
        Prism::Fault::Failure Failure)
        -> void;

    /**
     * @brief 将上传数据交给传输，或复制到待处理队列。
     * @param State 同步借用的非空服务端状态。
     * @param Data 同步借用的上传字节。
     */
    auto PushSplitServerData(const std::shared_ptr<SplitSrv>& State, std::span<const std::byte> Data)
        -> void;

    /**
     * @brief 构造 Split 响应头字段。
     * @param Status 同步借用并复制的 HTTP 状态文本。
     * @param EndStream 当前实现未使用的结束标志。
     * @return 包含状态、内容类型和缓存策略的头字段。
     */
    [[nodiscard]] auto MakeSplitResponse(const std::string_view Status, const bool EndStream)
        -> h2::HeaderList;

    /**
     * @brief 记录控制路径失败并请求关闭服务端资源。
     * @param State 同步借用的非空服务端状态。
     * @param Failure 待记录的失败；成功值转为协议错误。
     */
    auto FailSplitServerControl(const std::shared_ptr<SplitSrv>& State, Prism::Fault::Failure Failure)
        -> void;

    /**
     * @brief 为不匹配的请求提交 404 响应头。
     * @param State 同步借用的非空服务端状态。
     * @param StreamId 需要拒绝的 HTTP/2 流标识。
     */
    auto RejectSplitRequest(const std::shared_ptr<SplitSrv>& State, const std::int32_t StreamId)
        -> void;

    /**
     * @brief 在下载流可用时创建传输并交付暂存上传数据。
     * @param State 同步借用的非空服务端状态。
     */
    auto BindSplitServerTransport(const std::shared_ptr<SplitSrv>& State)
        -> void;

    /**
     * @brief 匹配服务端请求头并建立上传或下载流。
     * @param Input 按值接收的状态和流信息；头字段在调用期间有效。
     */
    auto HandleSplitServerHeaders(SplitServerHeaderInput Input)
        -> void;

    /**
     * @brief 交付流式上传数据或暂存 Packet-up 请求体。
     * @param State 同步借用的非空服务端状态。
     * @param StreamId 数据所属的 HTTP/2 流标识。
     * @param Data 同步借用的帧数据。
     */
    auto HandleSplitServerData(const std::shared_ptr<SplitSrv>& State, const std::int32_t StreamId,
        std::span<const std::byte> Data)
        -> void;

    /**
     * @brief 处理上传或下载流的接收方向结束事件。
     * @param State 同步借用的非空服务端状态。
     * @param Closure 同步借用的流关闭信息。
     */
    auto HandleSplitServerClose(const std::shared_ptr<SplitSrv>& State,
        const h2::StreamReceiveClosure& Closure)
        -> void;

    /**
     * @brief 驱动服务端读取、处理和写出 HTTP/2 帧。
     * @param State 按值持有的非空服务端状态。
     * @return 等待驱动循环及结束处理退出；结果通过状态和通道交付。
     */
    [[nodiscard]] auto RunSplitServerDriver(std::shared_ptr<SplitSrv> State)
        -> Net::awaitable<void>;

} // namespace Prism::Xhttp::Detail
