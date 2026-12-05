/**
 * @file MuxInterop.hpp
 * @brief 应用级 mux 互操作客户端共用的传输和关闭辅助。
 * @details 提供数据交换及连接收尾辅助。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Mux/Smux/Smux.hpp>
#include <Prism/Protocols/Mux/Yamux/Yamux.hpp>
#include <Prism/Protocols/Mux/StreamTx.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Transport/IoCarrier.hpp>

namespace Prism::Testing::Integration::Mux
{
    namespace Net = boost::asio;

    /** @brief 保存互操作测试目标的主机和端口。 */
    struct HostPort final
    {
        /** @brief 测试目标主机名或地址文本。 */
        std::string Host;

        /** @brief 测试目标端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 标识应用级 mux 互操作测试使用的多路复用模式。 */
    enum class MuxMode : std::uint8_t
    {
        /** @brief Prism SMUX 模式，wire 值为零。 */
        Smux,

        /** @brief Prism YAMUX 模式，wire 值为一。 */
        Yamux,

        /** @brief HTTP/2 特殊 mux 模式，wire 值为二。 */
        H2Mux,
    };

    /**
     * @brief 将精确模式名解析为 mux 模式。
     * @param Value 区分大小写的模式名。
     * @return 名称匹配时返回对应模式，否则返回空值。
     */
    [[nodiscard]] inline auto ParseMuxMode(std::string_view Value)
        -> std::optional<MuxMode>
    {
        if (Value == "Smux") return MuxMode::Smux;
        if (Value == "Yamux") return MuxMode::Yamux;
        if (Value == "H2Mux") return MuxMode::H2Mux;
        return std::nullopt;
    }

    /** @brief 提供 Mux 传输测试的目标、模式和分段载荷。 */
    struct MuxTransferRequest final
    {
        /** @brief 互操作请求的目标主机和端口。 */
        HostPort Target;

        /** @brief 要写入连接 envelope 的 mux 模式。 */
        MuxMode Mode{MuxMode::Smux};

        /** @brief 第一条流发送并校验的首段负载。 */
        std::vector<std::byte> FirstPayload;

        /** @brief 第二条流发送并校验的首段负载。 */
        std::vector<std::byte> SecondPayload;

        /** @brief 第一条流关闭后第二条流继续发送的负载。 */
        std::vector<std::byte> ContinuationPayload;
    };

    /**
     * @brief 按测试协议编码目标地址、端口和借用负载。
     * @param Target 支持 IPv4、IPv6 或不超过 255 字节域名的目标。
     * @param Payload 追加到编码结果的借用负载。
     * @return 成功时返回拥有型请求，目标不可编码时返回空 vector。
     */
    [[nodiscard]] inline auto BuildMuxRequest(
        const HostPort &Target,
        std::span<const std::byte> Payload)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result{std::byte{0}, std::byte{0}};
        boost::system::error_code Error;
        const auto Address = Net::ip::make_address(Target.Host, Error);
        if (!Error && Address.is_v4())
        {
            Result.push_back(std::byte{1});
            for (const auto Byte : Address.to_v4().to_bytes())
                Result.push_back(std::byte{Byte});
        }
        else if (!Error && Address.is_v6())
        {
            Result.push_back(std::byte{4});
            for (const auto Byte : Address.to_v6().to_bytes())
                Result.push_back(std::byte{Byte});
        }
        else if (!Target.Host.empty() && Target.Host.size() <= 255U)
        {
            Result.push_back(std::byte{3});
            Result.push_back(std::byte{static_cast<unsigned char>(Target.Host.size())});
            for (const auto Byte : Target.Host)
                Result.push_back(std::byte{static_cast<unsigned char>(Byte)});
        }
        else return {};
        Result.push_back(std::byte{static_cast<unsigned char>(Target.Port >> 8U)});
        Result.push_back(std::byte{static_cast<unsigned char>(Target.Port)});
        Result.insert(Result.end(), Payload.begin(), Payload.end());
        return Result;
    }

    /**
     * @brief 循环写入直到借用缓冲全部分段提交。
     * @param Transport 非空载体，须有效至等待结束。
     * @param Bytes 调用方只读缓冲，借用至等待结束。
     * @return 所有字节成功写入时返回 true；空载体、错误或零进度返回 false。
     */
    [[nodiscard]] inline auto WriteAll(
        Prism::SharedIoCarrier Transport,
        std::span<const std::byte> Bytes)
        -> Net::awaitable<bool>
    {
        if (!Transport) co_return false;
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            const auto Written = co_await Transport->WriteSome(Bytes.subspan(Offset));
            if (Written.Failure.Failed() || Written.Bytes == 0 || Written.Bytes > Bytes.size() - Offset) co_return false;
            Offset += Written.Bytes;
        }
        co_return true;
    }

    /**
     * @brief 循环读取直到填满借用输出缓冲。
     * @param Transport 非空载体，须有效至等待结束。
     * @param Bytes 接收目标缓冲，借用至等待结束。
     * @return 所有字节成功读取时返回 true；空载体、错误或零进度返回 false。
     */
    [[nodiscard]] inline auto ReadExact(
        Prism::SharedIoCarrier Transport,
        std::span<std::byte> Bytes)
        -> Net::awaitable<bool>
    {
        if (!Transport) co_return false;
        std::size_t Offset = 0;
        while (Offset < Bytes.size())
        {
            const auto Read = co_await Transport->ReadSome(Bytes.subspan(Offset));
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > Bytes.size() - Offset) co_return false;
            Offset += Read.Bytes;
        }
        co_return true;
    }

    /**
     * @brief 单次读取并检查载体是否返回 EOF。
     * @param Transport 非空载体，须有效至等待结束。
     * @return 读取零字节且结果码为 Eof 时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto ReadEof(
        Prism::SharedIoCarrier Transport)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 1> Buffer{};
        const auto Read = co_await Transport->ReadSome(Buffer);
        co_return Read.Bytes == 0 && Read.Failure.Code == Prism::Fault::Code::Eof;
    }

    /**
     * @brief 精确读取指定长度并比较预期内容。
     * @param Transport 非空共享载体，须有效至等待结束。
     * @param Expected 调用方只读预期内容，借用至等待结束。
     * @return 精确读取成功且内容完全相同时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto ReadAndCompare(
        const Prism::SharedIoCarrier &Transport,
        std::span<const std::byte> Expected)
        -> Net::awaitable<bool>
    {
        std::vector<std::byte> Actual(Expected.size(), std::byte{0});
        if (!co_await ReadExact(Transport, Actual)) co_return false;
        co_return std::equal(Actual.begin(), Actual.end(), Expected.begin(), Expected.end());
    }

    /**
     * @brief 读取并检查目标是否接受首个 mux 请求。
     * @param Transport 非空共享载体，须有效至等待结束。
     * @return 精确读取一个字节且该字节为零时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto ReadAdmission(
        const Prism::SharedIoCarrier &Transport)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 1> Status{};
        co_return co_await ReadExact(Transport, Status) && Status.front() == std::byte{0};
    }

    /**
     * @brief 先等待 mux session 关闭，再取消、关闭并排空 raw 载体。
     * @tparam Client 提供可选 Session() 的 mux 客户端类型。
     * @param Mux 可空的 mux 客户端共享所有者。
     * @param Raw 可空的 raw 载体共享所有者。
     * @return 所有存在的关闭阶段均成功时返回 true，任一阶段失败或抛异常时返回 false。
     */
    template <typename Client>
    [[nodiscard]] inline auto CloseMux(
        std::shared_ptr<Client> Mux,
        Prism::SharedIoCarrier Raw)
        -> Net::awaitable<bool>
    {
        bool Closed = true;
        if (Mux)
        {
            try
            {
                if (const auto Session = Mux->Session())
                    if (!co_await Session->Close())
                        Closed = false;
            }
            catch (...)
            {
                Closed = false;
            }
        }
        if (Raw)
        {
            const auto Cancelled = Raw->Cancel();
            const auto CloseResult = Raw->Close();
            if (!Cancelled || !CloseResult) Closed = false;
            const auto Drained = co_await Raw->Activity()->Drain();
            if (!Drained) Closed = false;
        }
        co_return Closed;
    }

    /**
     * @brief 通过通用 mux 客户端执行两流交换并关闭载体。
     * @tparam Client 默认构造且提供 Connect、OpenStream、Session 和 IsOpen 的客户端类型。
     * @param Connection 非空公共载体，连接移交给 mux 后由 Raw 所有者保有。
     * @param Request 按值持有的目标、模式和负载。
     * @return 所有交换、关闭和最终 IsOpen 检查均成功时返回 true，否则返回 false。
     */
    template <typename Client>
    [[nodiscard]] inline auto RunMuxClient(
        Prism::SharedIoCarrier Connection,
        MuxTransferRequest Request)
        -> Net::awaitable<bool>
    {
        const std::array<std::byte, 2> Envelope{
            std::byte{0}, std::byte{static_cast<std::uint8_t>(Request.Mode)}};
        const auto Raw = Connection;
        auto Mux = std::make_shared<Client>();
        bool Succeeded = false;
        try
        {
            do
            {
                if (!co_await WriteAll(Connection, Envelope) ||
                    !Mux->Connect(std::move(Connection))) break;
                auto First = co_await Mux->OpenStream();
                auto Second = co_await Mux->OpenStream();
                if (!First || !Second) break;
                const auto FirstRequest = BuildMuxRequest(Request.Target, Request.FirstPayload);
                if (FirstRequest.empty() || !co_await WriteAll(First, FirstRequest) ||
                    !co_await ReadAdmission(First) ||
                    !co_await ReadAndCompare(First, Request.FirstPayload)) break;
                const auto SecondRequest = BuildMuxRequest(Request.Target, Request.SecondPayload);
                if (SecondRequest.empty() || !co_await WriteAll(Second, SecondRequest) ||
                    !co_await ReadAdmission(Second) ||
                    !co_await ReadAndCompare(Second, Request.SecondPayload)) break;
                if (!co_await First->WriteShutdown()) break;
                if (!co_await ReadEof(First)) break;
                if (!co_await WriteAll(Second, Request.ContinuationPayload) ||
                    !co_await ReadAndCompare(Second, Request.ContinuationPayload)) break;
                if (!co_await Second->WriteShutdown()) break;
                if (!co_await ReadEof(Second)) break;
                Succeeded = true;
            } while (false);
        }
        catch (...) { Succeeded = false; }
        const auto Closed = co_await CloseMux(Mux, Raw);
        co_return Succeeded && Closed && !Mux->IsOpen();
    }

    /** @brief 驱动 HTTP/2 Mux 客户端及其读循环和关闭。 */
    class H2MuxClient final : public std::enable_shared_from_this<H2MuxClient>
    {
    public:
        /**
         * @brief 建立 HTTP/2 客户端状态和通知通道。
         * @param Raw 非空公共载体，须由调用方保持有效并由客户端最终关闭。
         */
        explicit H2MuxClient(Prism::SharedIoCarrier Raw)
            : Raw_(std::move(Raw)),
              Session_(std::make_shared<Prism::Http2::Session>(Raw_->Executor(), false)),
              Notify_(Raw_->Executor(), 32), DriverDone_(Raw_->Executor(), 1)
        {
        }

        /**
         * @brief 绑定弱引用头、数据和流关闭回调。
         * @details 回调只在调用期间借用头和数据，并复制到接收状态。
         */
        auto BindCallbacks()
            -> void
        {
            const auto Weak = weak_from_this();
            Session_->OnHeaders = [Weak](const std::int32_t Id,
                                         const Prism::Http2::HeaderList &Headers,
                                         const bool EndStream)
            {
                if (const auto Self = Weak.lock()) Self->HandleHeaders(Id, Headers, EndStream);
            };
            Session_->OnData = [Weak](const std::int32_t Id, std::span<const std::byte> Data)
            {
                if (const auto Self = Weak.lock())
                {
                    Self->Rx_[Id].insert(Self->Rx_[Id].end(), Data.begin(), Data.end());
                    (void)Self->Notify_.try_send(boost::system::error_code{});
                }
            };
            Session_->OnStreamClose = [Weak](const Prism::Http2::StreamReceiveClosure &Closure)
            {
                if (const auto Self = Weak.lock())
                {
                    Self->StreamClosures_.insert_or_assign(Closure.StreamId, Closure);
                    (void)Self->Notify_.try_send(boost::system::error_code{});
                }
            };
        }

        /**
         * @brief 幂等启动单独的 HTTP/2 读取驱动。
         * @details 驱动由共享自身保活，完成时关闭状态通道。
         */
        auto Start()
            -> void
        {
            if (DriverStarted_) return;
            DriverStarted_ = true;
            const auto Self = shared_from_this();
            Net::co_spawn(Raw_->Executor(), RunDriver(Self),
                [Self](std::exception_ptr Failure)
                {
                    Self->DriverFailed_ = static_cast<bool>(Failure);
                    Self->DriverFinished_ = true;
                    (void)Self->DriverDone_.try_send(boost::system::error_code{});
                });
        }

        /**
         * @brief 提交客户端 SETTINGS 并立即冲刷编码结果。
         * @return 等待设置编码和所有当前帧写入结束；任一步失败返回 false。
         */
        [[nodiscard]] auto SendSettings()
            -> Net::awaitable<bool>
        {
            Session_->SendSettings();
            co_return co_await Flush();
        }

        /**
         * @brief 在客户端 HTTP/2 会话打开请求 stream 并 flush 初始帧。
         * @param Headers 头列表，须保持有效至会话完成同步编码。
         * @return 等待初始帧冲刷尝试；成功返回流编号，打开或冲刷失败返回错误。
         * @details 原始载体由调用方最终关闭。
         * @note client 须保持有效至等待结束。
         */
        [[nodiscard]] auto OpenStream(const Prism::Http2::HeaderList &Headers)
            -> Net::awaitable<std::expected<std::int32_t, Prism::Fault::Failure>>
        {
            const auto Id = Session_->OpenStream(Headers, false);
            if (!Id) co_return std::unexpected(Id.error());
            if (!co_await Flush())
                co_return std::unexpected(
                    Prism::Fault::Failure{Prism::Fault::Code::IoError});
            co_return *Id;
        }

        /**
         * @brief 按 16 KiB 上限提交数据并推进 HTTP/2 写循环。
         * @param Id 目标 stream 编号。
         * @param Data 调用方只读负载，借用至等待结束。
         * @param EndStream 最后一个分块提交后结束发送方向。
         * @return 所有分块被接受且每次冲刷成功时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SendData(
            const std::int32_t Id,
            std::span<const std::byte> Data,
            const bool EndStream)
            -> Net::awaitable<bool>
        {
            std::size_t Offset = 0;
            bool EmptySubmitted = false;
            while (Offset < Data.size() || !EmptySubmitted)
            {
                const auto Count = (std::min)(std::size_t{16U * 1024U}, Data.size() - Offset);
                const auto Chunk = Data.subspan(Offset, Count);
                const auto Last = Offset + Count == Data.size();
                auto Status = Session_->SubmitData(Id, Chunk, EndStream && Last);
                while (Status == Prism::Http2::SubmitDataStatus::Blocked)
                {
                    if (!co_await Flush()) co_return false;
                    const auto Writable = co_await Session_->AwaitWritable(Id, Count);
                    if (!Writable) co_return false;
                    Status = Session_->SubmitData(Id, Chunk, EndStream && Last);
                }
                if (Status != Prism::Http2::SubmitDataStatus::Accepted) co_return false;
                Offset += Count;
                EmptySubmitted = true;
                if (!co_await Flush()) co_return false;
            }
            co_return true;
        }

        /**
         * @brief 从 stream 接收缓存精确复制指定字节数。
         * @param Id 目标 stream 编号。
         * @param Output 调用方输出缓冲，借用至等待结束。
         * @return 收齐全部字节时返回 true；流关闭、连接终止或通道错误返回 false。
         */
        [[nodiscard]] auto ReadExact(
            const std::int32_t Id,
            std::span<std::byte> Output)
            -> Net::awaitable<bool>
        {
            std::size_t Offset = 0;
            while (Offset < Output.size())
            {
                auto &Pending = Rx_[Id];
                if (!Pending.empty())
                {
                    const auto Count = (std::min)(Output.size() - Offset, Pending.size());
                    std::copy_n(Pending.begin(), Count,
                        Output.begin() + static_cast<std::ptrdiff_t>(Offset));
                    Pending.erase(Pending.begin(), Pending.begin() + static_cast<std::ptrdiff_t>(Count));
                    Offset += Count;
                    continue;
                }
                if (StreamClosures_.contains(Id) || ConnectionClosed_ || TerminalError_)
                    co_return false;
                boost::system::error_code Error;
                co_await Notify_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
                if (ConnectionClosed_ || TerminalError_ || Error) co_return false;
            }
            co_return true;
        }

        /**
         * @brief 从 stream 精确读取并比较预期内容。
         * @param Id 目标 stream 编号。
         * @param Expected 调用方只读预期内容，借用至等待结束。
         * @return 精确读取成功且内容一致时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReadAndCompare(
            const std::int32_t Id,
            std::span<const std::byte> Expected)
            -> Net::awaitable<bool>
        {
            std::vector<std::byte> Actual(Expected.size(), std::byte{0});
            if (!co_await ReadExact(Id, Actual)) co_return false;
            co_return std::equal(Actual.begin(), Actual.end(), Expected.begin(), Expected.end());
        }

        /**
         * @brief 等待指定 stream 的首批响应头。
         * @param Id 目标 stream 编号。
         * @return 已见 :status 200 且未随头结束流时返回 true，否则返回 false。
         */
        [[nodiscard]] auto WaitHeaders(const std::int32_t Id)
            -> Net::awaitable<bool>
        {
            while (!HeadersSeen_.contains(Id))
            {
                if (ConnectionClosed_ || TerminalError_) co_return false;
                boost::system::error_code Error;
                co_await Notify_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
                if (ConnectionClosed_ || TerminalError_ || Error) co_return false;
            }
            co_return HeadersValid_[Id];
        }

        /**
         * @brief 从 stream 读取并检查接受状态字节。
         * @param Id 目标 stream 编号。
         * @return 精确读取一个字节且该字节为零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReadAdmission(const std::int32_t Id)
            -> Net::awaitable<bool>
        {
            std::array<std::byte, 1> Status{};
            co_return co_await ReadExact(Id, Status) && Status.front() == std::byte{0};
        }

        /**
         * @brief 等待指定 stream 的首个关闭事件。
         * @param Id 目标 stream 编号。
         * @return 关闭原因为正常 EndStream 且无终止错误时返回 true，否则返回 false。
         */
        [[nodiscard]] auto WaitClosed(const std::int32_t Id)
            -> Net::awaitable<bool>
        {
            while (!StreamClosures_.contains(Id))
            {
                if (ConnectionClosed_ || TerminalError_) co_return false;
                boost::system::error_code Error;
                co_await Notify_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
                if (ConnectionClosed_ || TerminalError_ || Error) co_return false;
            }
            const auto Iterator = StreamClosures_.find(Id);
            co_return !TerminalError_ && Iterator != StreamClosures_.end() &&
                Iterator->second.Kind == Prism::Http2::StreamReceiveClosureKind::EndStream &&
                Iterator->second.ErrorCode == Prism::Http2::ErrorNoError;
        }

        /**
         * @brief 发送 GOAWAY、关闭 raw 载体并等待读取驱动退栈。
         * @return 等待会话发帧、raw 关闭、驱动退出和 activity 排空；全部成功时返回 true。
         * @details 连接已终止时跳过 GOAWAY，但仍执行资源关闭。
         */
        [[nodiscard]] auto Close()
            -> Net::awaitable<bool>
        {
            bool Closed = true;
            try
            {
                if (!ConnectionClosed_ && !TerminalError_)
                {
                    Session_->SendGoaway(0, 0);
                    (void)co_await Flush();
                }
            }
            catch (...) { Closed = false; }
            const auto Shutdown = co_await Raw_->WriteShutdown();
            const auto Cancelled = Raw_->Cancel();
            const auto CloseResult = Raw_->Close();
            if (!Shutdown || !Cancelled || !CloseResult) Closed = false;
            try { co_await WaitDriverFinished(); } catch (...) { Closed = false; }
            const auto DrainResult = co_await Raw_->Activity()->Drain();
            if (!DrainResult || DriverFailed_) Closed = false;
            co_return Closed;
        }

        /**
         * @brief 查询 raw 载体和 HTTP/2 连接状态。
         * @return raw 仍开放且未观察连接终止时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsOpen() const noexcept
            -> bool
        { return Raw_->IsOpen() && !ConnectionClosed_; }

    private:
        /**
         * @brief 运行绑定共享客户端的读取驱动。
         * @param Self 驱动运行期间保持客户端存活的共享所有者。
         * @return 等待读取循环结束；异常被转换为连接终止状态。
         */
        static auto RunDriver(std::shared_ptr<H2MuxClient> Self)
            -> Net::awaitable<void>
        {
            try { co_await Self->ReadLoop(); }
            catch (...) { Self->MarkConnectionClosed(std::make_error_code(std::errc::io_error)); }
        }

        /**
         * @brief 记录响应头并通知等待者。
         * @param Id 收到响应头的 stream 编号。
         * @param Headers 回调期间借用的响应头列表。
         * @param EndStream 本批头是否结束接收流。
         */
        auto HandleHeaders(const std::int32_t Id,
                           const Prism::Http2::HeaderList &Headers,
                           const bool EndStream)
            -> void
        {
            bool StatusOk = false;
            for (const auto &Header : Headers)
            {
                if (Header.Name == ":status") { StatusOk = Header.Value == "200"; break; }
            }
            HeadersSeen_[Id] = true;
            HeadersValid_[Id] = StatusOk && !EndStream;
            (void)Notify_.try_send(boost::system::error_code{});
        }

        /**
         * @brief 幂等发布连接终止状态并关闭通知通道。
         * @param Error 首个可记录的终止错误；空值表示正常关闭。
         */
        auto MarkConnectionClosed(const std::error_code &Error)
            -> void
        {
            if (Error && !TerminalError_) TerminalError_ = Error;
            if (ConnectionClosed_) return;
            ConnectionClosed_ = true;
            Notify_.close();
        }

        /**
         * @brief 收集并写完全部当前可编码的 HTTP/2 帧。
         * @return 所有非空帧成功写入时返回 true，收集或写入失败时返回 false。
         */
        [[nodiscard]] auto Flush()
            -> Net::awaitable<bool>
        {
            std::vector<std::byte> Output;
            while (Session_->Collect(Output))
            {
                if (Output.empty() || !co_await WriteAll(Raw_, Output)) co_return false;
                Output.clear();
            }
            co_return true;
        }

        /**
         * @brief 持续读取 raw 数据并喂给 HTTP/2 会话。
         * @return 在载体关闭、连接终止、读取异常或协议错误后结束。
         */
        auto ReadLoop()
            -> Net::awaitable<void>
        {
            std::array<std::byte, 16384> Buffer{};
            while (Raw_->IsOpen() && !ConnectionClosed_)
            {
                const auto Read = co_await Raw_->ReadSome(Buffer);
                if (Read.Bytes > Buffer.size())
                {
                    MarkConnectionClosed(std::make_error_code(std::errc::message_size));
                    co_return;
                }
                if (Read.Bytes == 0)
                {
                    MarkConnectionClosed(Prism::Fault::ToNative(Read.Failure));
                    co_return;
                }
                std::error_code FeedError;
                if (!Session_->Feed(std::span<const std::byte>(Buffer.data(), Read.Bytes), FeedError))
                {
                    std::error_code CloseError = FeedError;
                    if (!CloseError)
                    {
                        CloseError = std::make_error_code(std::errc::protocol_error);
                    }
                    MarkConnectionClosed(CloseError);
                    co_return;
                }
                (void)Notify_.try_send(boost::system::error_code{});
                if (Read.Failure.Failed())
                {
                    MarkConnectionClosed(Prism::Fault::ToNative(Read.Failure));
                    co_return;
                }
            }
            MarkConnectionClosed({});
        }

        /**
         * @brief 等待帧循环真实 completion；连接关闭状态不替代协程退栈。
         * @return 等待驱动完成通知；已启动且尚未完成时必须等待。
         */
        auto WaitDriverFinished()
            -> Net::awaitable<void>
        {
            if (DriverStarted_ && !DriverFinished_)
            {
                co_await DriverDone_.async_receive(Net::use_awaitable);
            }
        }

        /** @brief HTTP/2 会话和 activity 使用的公共 raw 载体。 */
        Prism::SharedIoCarrier Raw_;

        /** @brief 客户端 HTTP/2 协议会话。 */
        std::shared_ptr<Prism::Http2::Session> Session_;

        /** @brief 容量 32 的状态变更通知通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Notify_;

        /** @brief 容量 1 的读取驱动完成通知通道。 */
        Net::experimental::channel<void(boost::system::error_code)> DriverDone_;

        /** @brief 按 stream 保存已接收但尚未消费的数据。 */
        std::unordered_map<std::int32_t, std::vector<std::byte>> Rx_;

        /** @brief 按 stream 标记是否已观察到响应头。 */
        std::unordered_map<std::int32_t, bool> HeadersSeen_;

        /** @brief 按 stream 保存响应头校验结果。 */
        std::unordered_map<std::int32_t, bool> HeadersValid_;

        /** @brief 按 stream 保存首个关闭事件。 */
        std::unordered_map<std::int32_t, Prism::Http2::StreamReceiveClosure> StreamClosures_;

        /** @brief 读取驱动记录的首个终止错误。 */
        std::error_code TerminalError_;

        /** @brief 是否已发布连接终止状态。 */
        bool ConnectionClosed_{false};

        /** @brief 是否已启动读取驱动。 */
        bool DriverStarted_{false};

        /** @brief 读取驱动是否已真实完成。 */
        bool DriverFinished_{false};

        /** @brief 读取驱动 completion 是否携带异常。 */
        bool DriverFailed_{false};
    };

    /**
     * @brief 驱动 HTTP/2 特殊 mux 客户端完成两流交换和关闭。
     * @param Connection 非空公共载体，由创建的 H2MuxClient 使用。
     * @param Request 按值持有的目标、模式和负载。
     * @return 所有交换、关闭和最终 IsOpen 检查均成功时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto RunH2MuxClient(
        Prism::SharedIoCarrier Connection,
        MuxTransferRequest Request)
        -> Net::awaitable<bool>
    {
        const std::array<std::byte, 2> Envelope{std::byte{0}, std::byte{2}};
        if (!co_await WriteAll(Connection, Envelope))
        {
            Connection->Close();
            co_return false;
        }
        auto Client = std::make_shared<H2MuxClient>(Connection);
        Client->BindCallbacks();
        Client->Start();
        bool Succeeded = false;
        try
        {
            do
            {
                if (!co_await Client->SendSettings()) break;
                const Prism::Http2::HeaderList Headers{
                    {":method", "POST"}, {":path", "/"}, {":scheme", "https"},
                    {":authority", Request.Target.Host}};
                const auto FirstOpened = co_await Client->OpenStream(Headers);
                const auto SecondOpened = co_await Client->OpenStream(Headers);
                if (!FirstOpened || !SecondOpened) break;
                const auto FirstId = *FirstOpened;
                const auto SecondId = *SecondOpened;
                const auto FirstRequest = BuildMuxRequest(Request.Target, Request.FirstPayload);
                if (FirstRequest.empty() || !co_await Client->SendData(FirstId, FirstRequest, false) ||
                    !co_await Client->WaitHeaders(FirstId) || !co_await Client->ReadAdmission(FirstId) ||
                    !co_await Client->ReadAndCompare(FirstId, Request.FirstPayload)) break;
                const auto SecondRequest = BuildMuxRequest(Request.Target, Request.SecondPayload);
                if (SecondRequest.empty() || !co_await Client->SendData(SecondId, SecondRequest, false) ||
                    !co_await Client->WaitHeaders(SecondId) || !co_await Client->ReadAdmission(SecondId) ||
                    !co_await Client->ReadAndCompare(SecondId, Request.SecondPayload)) break;
                if (!co_await Client->SendData(FirstId, {}, true) || !co_await Client->WaitClosed(FirstId)) break;
                if (!co_await Client->SendData(SecondId, Request.ContinuationPayload, false) ||
                    !co_await Client->ReadAndCompare(SecondId, Request.ContinuationPayload)) break;
                if (!co_await Client->SendData(SecondId, {}, true) || !co_await Client->WaitClosed(SecondId)) break;
                Succeeded = true;
            } while (false);
        }
        catch (...) { Succeeded = false; }
        const auto Closed = co_await Client->Close();
        co_return Succeeded && Closed && !Client->IsOpen();
    }
}
