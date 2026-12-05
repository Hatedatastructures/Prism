/**
 * @file SplitSrv.hpp
 * @brief XHTTP Stream-up 与 Packet-up 服务端的共享 owning 状态。
 * @details 接入、帧回调和驱动共用同一执行器。
 */
#pragma once

#include <Prism/Protocols/Xhttp/Detail/SessShared.hpp>
#include <Prism/Protocols/Xhttp/Detail/RetireCtrl.hpp>
#include <Prism/Protocols/Xhttp/Detail/Split/SplitIo.hpp>
#include <Prism/Protocols/Xhttp/Detail/WireWriter.hpp>
#include <Prism/Transport/Encrypted.hpp>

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
     * @brief 持有 split carrier 的 HTTP/2 stream、driver 与缓冲状态。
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
        /** @brief 按流标识暂存的 Packet-up 请求体。 */
        std::map<std::int32_t, std::vector<std::byte>> PacketBodies;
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
