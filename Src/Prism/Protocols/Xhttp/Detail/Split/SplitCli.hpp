/**
 * @file SplitCli.hpp
 * @brief XHTTP Split 客户端的生命周期状态 owner。
 * @details 管理上传、下载和各层关闭回执。
 */
#pragma once

#include <Prism/Protocols/Xhttp/Detail/SessShared.hpp>
#include <Prism/Protocols/Xhttp/Detail/RetireCtrl.hpp>
#include <Prism/Protocols/Xhttp/Detail/Split/SplitIo.hpp>
#include <Prism/Protocols/Xhttp/Detail/WireWriter.hpp>
#include <Prism/Transport/Encrypted.hpp>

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
