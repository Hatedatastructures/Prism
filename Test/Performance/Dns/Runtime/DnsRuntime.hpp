/**
 * @file DnsRuntime.hpp
 * @brief DNS fake server/runtime 所有者，供 DNS preflight 与 coalescer 所有者复用。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include "DnsPerf.hpp"

namespace DnsPerf
{
    namespace Net = boost::asio;
    namespace Dns = Prism::Network::Dns;
    /** @brief DNS 场景用于同步事件的通道。 */
    using GateChannel = Net::experimental::channel<void(boost::system::error_code)>;
    /** @brief DNS 解析器配置类型。 */
    using Config = Prism::Network::Dns::Config;
    /**
     * @brief 向字节序列追加大端 16 位数。
     * @param[in,out] Output 接收字节的容器。
     * @param Value 待写入的数值。
     */
    inline auto PutU16(std::vector<std::uint8_t>& Output, std::uint16_t Value)
        -> void;

    /**
     * @brief 将布尔事实转换为性能报告字段。
     * @param Value 待输出的布尔值。
     * @return 真返回 yes，假返回 no。
     */
    [[nodiscard]] inline auto YesNo(const bool Value) noexcept
        -> const char*
    {
        if (Value)
        {
            return "yes";
        }
        return "no";
    }

    /**
     * @brief 将预检结果转换为性能报告字段。
     * @param Value 预检是否通过。
     * @return 通过返回 pass，否则返回 fail。
     */
    [[nodiscard]] inline auto PassFail(const bool Value) noexcept
        -> const char*
    {
        if (Value)
        {
            return "pass";
        }
        return "fail";
    }

    /** @brief 用于预检对齐分配的 64 字节对齐载荷。 */
    struct alignas(64) DnsAlignedProbe final
    {
        /** @brief 用于对齐分配预检的字节载荷。 */
        std::array<std::byte, 64> Bytes{};
    };

    /** @brief 通过 promise 最多发布一次准备或失败结果。 */
    struct ReadySignal final
    {
        /** @brief 向等待方交付准备或失败结果的 promise。 */
        std::promise<bool> Promise;
        /** @brief 是否已经尝试发布过结果。 */
        std::atomic<bool> Published{false};

        /**
         * @brief 至多尝试一次发布准备结果。
         * @param Value 准备成功时为 true，否则为 false。
         * @note promise 设置异常被忽略，且不会再次尝试。
         */
        auto Publish(const bool Value) noexcept
            -> void
        {
            if (Published.exchange(true, std::memory_order_acq_rel))
            {
                return;
            }
            try
            {
                Promise.set_value(Value);
            }
            catch (...)
            {
            }
        }
    };

    /** @brief 保存 DNS 性能场景的错误类别、数值和描述。 */
    struct ErrorInfo final
    {
        /** @brief 错误类别名称；无错误时为 none。 */
        std::string Category{"none"};
        /** @brief 错误类别内的数值。 */
        int Value{0};
        /** @brief 错误描述；无错误时为 none。 */
        std::string Message{"none"};
    };

    /** @brief 提供回环 DNS 应答和观测；服务及观察事件循环须覆盖相关异步任务。 */
    class PerfDnsServer : public std::enable_shared_from_this<PerfDnsServer>
    {
    public:
        /**
         * @brief 创建绑定回环地址和临时端口的 UDP 服务端。
         * @param IoContext 服务端事件循环，须活至服务任务结束。
         */
        explicit PerfDnsServer(Net::io_context& IoContext)
            : Ex_(IoContext.get_executor()),
              Udp_(IoContext, Net::ip::udp::endpoint(Net::ip::make_address("127.0.0.1"), 0))
        {
            boost::system::error_code ErrorCode;
            Udp_.set_option(Net::socket_base::receive_buffer_size(212992), ErrorCode);
        }

        /**
         * @brief 启动接收循环并在可选通知中发布准备结果。
         * @param Ready 可选的准备通知；按值捕获供启动及循环使用。
         * @note 发起前须由 shared_ptr 持有本对象；同步端口查询或取得自身 owner 的异常可能传播。
         */
        auto Start(const std::shared_ptr<ReadySignal>& Ready = {})
            -> void
        {
            Port_ = Udp_.local_endpoint().port();
            auto self = shared_from_this();
            try
            {
                Net::co_spawn(
                    Ex_, [self, Ready]() { return self->Loop(Ready); },
                    [Ready](std::exception_ptr Failure)
                    {
                        if (Failure && Ready)
                        {
                            Ready->Publish(false);
                        }
                    });
            }
            catch (...)
            {
                if (Ready)
                {
                    Ready->Publish(false);
                }
            }
        }

        /**
         * @brief 读取启动时保存的 UDP 端口。
         * @return 已保存的端口；尚未启动时为零。
         */
        [[nodiscard]] auto Port() const
            -> std::uint16_t
        {
            return Port_;
        }

        /** @brief 关闭 UDP 套接字并尝试唤醒首个响应等待；不等待所有发送任务结束。 */
        void Close()
        {
            boost::system::error_code ErrorCode;
            Udp_.close(ErrorCode);
            if (FirstResponseGate_)
            {
                (void)FirstResponseGate_->try_send(boost::system::error_code{});
            }
        }

        /**
         * @brief 启用首个响应的门控。
         * @param Gate 按值接收的可选门控通道；为空时不等待。
         */
        void HoldFirstResponse(std::shared_ptr<GateChannel> Gate)
        {
            HoldFirstResponse_ = true;
            FirstResponseGate_ = std::move(Gate);
        }

        /**
         * @brief 为收到的查询配置跨事件循环通知。
         * @param Observer 借用的事件循环，须活至服务不再投递通知。
         * @param Signal 按值接收的通知通道；为空时不投递。
         */
        void ObserveQueries(Net::io_context& Observer, std::shared_ptr<GateChannel> Signal)
        {
            Observer_ = &Observer;
            QuerySignal_ = std::move(Signal);
        }

        /**
         * @brief 为成功发送的响应配置跨事件循环通知。
         * @param Observer 借用的事件循环，须活至服务不再投递通知。
         * @param Signal 按值接收的通知通道；为空时不投递。
         */
        void ObserveResponses(Net::io_context& Observer, std::shared_ptr<GateChannel> Signal)
        {
            ResponseObserver_ = &Observer;
            ResponseSignal_ = std::move(Signal);
        }

        /**
         * @brief 设置后续响应是否省略应答记录。
         * @param Empty 为 true 时发送空应答，否则包含测试地址。
         */
        void SetEmptyAnswer(const bool Empty)
        {
            EmptyAnswer_ = Empty;
        }

        /**
         * @brief 读取接收的有效长度查询数。
         * @return 至少包含 DNS 首部的接收次数。
         */
        [[nodiscard]] auto QueryCount() const noexcept
            -> std::size_t
        {
            return QueryCount_.load(std::memory_order_acquire);
        }

        /**
         * @brief 读取发送未报告错误的响应数。
         * @return UDP 发送操作未报告错误的次数。
         */
        [[nodiscard]] auto ResponseCount() const noexcept
            -> std::size_t
        {
            return ResponseCount_.load(std::memory_order_acquire);
        }

    private:
        /**
         * @brief 向指定端点发送一份 DNS 响应并在成功时发布观测。
         * @param Output 按值持有至发送结束的响应字节。
         * @param Sender 按值接收的目标端点。
         * @return 等待发送尝试结束；发送错误被忽略，不增加成功计数。
         */
        auto SendResponse(std::vector<std::uint8_t> Output, const Net::ip::udp::endpoint Sender)
            -> Net::awaitable<void>
        {
            const auto Self = shared_from_this();
            boost::system::error_code SendError;
            co_await Self->Udp_.async_send_to(Net::buffer(Output), Sender,
                Net::redirect_error(Net::use_awaitable, SendError));
            if (!SendError)
            {
                Self->ResponseCount_.fetch_add(1, std::memory_order_release);
                if (Self->ResponseObserver_ && Self->ResponseSignal_)
                {
                    const auto Signal = Self->ResponseSignal_;
                    Net::post(*Self->ResponseObserver_,
                        [Signal] { (void)Signal->try_send(boost::system::error_code{}); });
                }
            }
        }

        /**
         * @brief 接收查询并派发响应，关闭或接收错误时结束。
         * @param Ready 借用的可选准备通知句柄，须保持有效至协程结束。
         * @return 等待接收循环退出；短于 DNS 首部的报文也会终止循环。
         * @note 响应通过 detached 任务发送；循环退出本身不证明所有发送任务已退出。
         */
        auto Loop(const std::shared_ptr<ReadySignal>& Ready)
            -> Net::awaitable<void>
        {
            if (Ready)
            {
                Ready->Publish(true);
            }
            std::vector<std::uint8_t> Buffer(4096);
            Net::ip::udp::endpoint Sender;
            for (;;)
            {
                boost::system::error_code ErrorCode;
                const auto Count = co_await Udp_.async_receive_from(Net::buffer(Buffer), Sender,
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                // 已取消客户端的 ICMP 不可达只影响该端点，服务端继续接收其他合法查询。
                if (ErrorCode == Net::error::connection_reset && Udp_.is_open())
                    continue;
                if (ErrorCode || Count < 12)
                {
                    std::fprintf(stderr, "dns-fake-receive-close error=%s/%d/%s count=%zu\n",
                        ErrorCode.category().name(), ErrorCode.value(), ErrorCode.message().c_str(), Count);
                    co_return;
                }
                QueryCount_.fetch_add(1, std::memory_order_release);
                if (Observer_ && QuerySignal_)
                {
                    const auto Signal = QuerySignal_;
                    Net::post(*Observer_, [Signal] { (void)Signal->try_send(boost::system::error_code{}); });
                }
                // 问题段结束
                std::size_t Offset = 12;
                while (Offset < static_cast<std::size_t>(Count) && Buffer[Offset] != 0)
                {
                    Offset += static_cast<std::size_t>(Buffer[Offset]) + 1;
                }
                const auto QEnd = Offset + 5;
                if (QEnd > static_cast<std::size_t>(Count))
                {
                    continue;
                }
                std::vector<std::uint8_t> Output;
                PutU16(Output, static_cast<std::uint16_t>((Buffer[0] << 8) | Buffer[1]));
                PutU16(Output, 0x8180u);
                PutU16(Output, 1);
                PutU16(Output, static_cast<std::uint16_t>(!EmptyAnswer_));
                PutU16(Output, 0);
                PutU16(Output, 0);
                Output.insert(Output.end(), Buffer.begin() + 12,
                    Buffer.begin() + static_cast<std::ptrdiff_t>(QEnd));
                if (!EmptyAnswer_)
                {
                    PutU16(Output, 0xC00Cu);
                    PutU16(Output, 1);
                    PutU16(Output, 1);
                    Output.insert(Output.end(), {0, 0, 0, 60, 0, 4, 1, 2, 3, 4});
                }
                if (HoldFirstResponse_ && !FirstResponseHeld_ && FirstResponseGate_)
                {
                    FirstResponseHeld_ = true;
                    boost::system::error_code GateError;
                    co_await FirstResponseGate_->async_receive(
                        Net::redirect_error(Net::use_awaitable, GateError));
                    if (GateError)
                    {
                        co_return;
                    }
                }
                // 响应写入期间继续排空接收队列，避免大量 loopback UDP 客户端在等待发送完成时溢出接收缓冲。
                Net::co_spawn(Ex_, SendResponse(std::move(Output), Sender), Net::detached);
            }
        }

        /** @brief 服务端接收和发送使用的执行器。 */
        Net::any_io_executor Ex_;
        /** @brief 接收查询并发送响应的 UDP 套接字。 */
        Net::ip::udp::socket Udp_;
        /** @brief 启动时保存的监听端口。 */
        std::uint16_t Port_{0};
        /** @brief 借用的查询通知事件循环。 */
        Net::io_context* Observer_{nullptr};
        /** @brief 可选的查询通知通道。 */
        std::shared_ptr<GateChannel> QuerySignal_;
        /** @brief 借用的响应通知事件循环。 */
        Net::io_context* ResponseObserver_{nullptr};
        /** @brief 可选的响应通知通道。 */
        std::shared_ptr<GateChannel> ResponseSignal_;
        /** @brief 可选的首个响应门控通道。 */
        std::shared_ptr<GateChannel> FirstResponseGate_;
        /** @brief 接收的有效长度查询数。 */
        std::atomic<std::size_t> QueryCount_{0};
        /** @brief 发送未报告错误的响应数。 */
        std::atomic<std::size_t> ResponseCount_{0};
        /** @brief 是否启用首响应门控。 */
        bool HoldFirstResponse_{false};
        /** @brief 首响应是否已进入门控。 */
        bool FirstResponseHeld_{false};
        /** @brief 是否构造空应答。 */
        bool EmptyAnswer_{false};
    };

    /** @brief 持有回环 DNS 服务、事件循环和运行线程。 */
    class DnsRuntime final
    {
    public:
        /** @brief 创建回环 DNS 服务和其事件循环。 */
        DnsRuntime() : Server_(std::make_shared<PerfDnsServer>(ServerIo_))
        {
        }

        /**
         * @brief 启动服务事件循环线程并等待准备通知。
         * @return 两秒内收到成功通知时为 true；超时或通知失败时请求停止并返回 false。
         * @note 只应在尚未启动和停止前调用一次；线程创建等异常可传播。
         */
        auto Start()
            -> bool
        {
            const auto Ready = std::make_shared<ReadySignal>();
            auto ReadyFuture = Ready->Promise.get_future();
            Server_->Start(Ready);
            Thread_ = std::thread([this] { ServerIo_.run(); });
            Started_ = true;
            if (ReadyFuture.wait_for(std::chrono::seconds(2)) != std::future_status::ready)
            {
                Stop();
                return false;
            }
            if (!ReadyFuture.get())
            {
                Stop();
                return false;
            }
            return true;
        }

        /** @brief 请求停止服务并等待运行线程退出。 */
        ~DnsRuntime()
        {
            Stop();
        }

        /** @brief 最多一次投递服务关闭并等待运行线程退出；未启动时仅记录已停止。 */
        void Stop()
        {
            if (Stopped_)
            {
                return;
            }
            Stopped_ = true;
            if (!Started_)
            {
                return;
            }
            Net::post(ServerIo_, [Server = Server_] { Server->Close(); });
            if (Thread_.joinable())
            {
                Thread_.join();
            }
        }

        /**
         * @brief 借用服务端共享句柄。
         * @return 对象内句柄的只读引用，有效期不超过本运行时。
         */
        [[nodiscard]] auto Server() const
            -> const std::shared_ptr<PerfDnsServer>&
        {
            return Server_;
        }

        /**
         * @brief 借用服务端事件循环。
         * @return 本对象内的事件循环引用，有效期不超过本运行时。
         */
        [[nodiscard]] auto IoContext()
            -> Net::io_context&
        {
            return ServerIo_;
        }

    private:
        /** @brief 服务端运行的事件循环。 */
        Net::io_context ServerIo_;
        /** @brief 共享持有的回环 DNS 服务。 */
        std::shared_ptr<PerfDnsServer> Server_;
        /** @brief 运行服务事件循环的线程。 */
        std::thread Thread_;
        /** @brief 是否已创建运行线程。 */
        bool Started_{false};
        /** @brief 是否已执行停止入口。 */
        bool Stopped_{false};
    };

    /**
     * @brief 将标准错误码转换为报告字段。
     * @param Error 待转换的错误码。
     * @return 无错误时为默认字段，否则返回类别、数值和描述。
     */
    [[nodiscard]] inline auto MakeErrorInfo(const std::error_code Error)
        -> ErrorInfo
    {
        if (!Error)
            return {};
        return {std::string(Error.category().name()), Error.value(), Error.message()};
    }

    /**
     * @brief 将领域失败映射为报告错误字段。
     * @param Failure 待转换的失败值。
     * @return 转换后的类别、数值和描述。
     */
    [[nodiscard]] inline auto MakeErrorInfo(const Prism::Fault::Failure Failure)
        -> ErrorInfo
    {
        return MakeErrorInfo(Prism::Fault::ToNative(Failure));
    }

    /**
     * @brief 将异常指针转换为报告错误字段。
     * @param Failure 待检查的异常指针；可为空。
     * @return 空指针返回默认字段；系统、标准或其他异常分别返回相应描述。
     */
    [[nodiscard]] inline auto MakeExceptionInfo(const std::exception_ptr& Failure)
        -> ErrorInfo
    {
        if (!Failure)
            return {};
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::system_error& Error)
        {
            return MakeErrorInfo(Error.code());
        }
        catch (const boost::system::system_error& Error)
        {
            return {Error.code().category().name(), Error.code().value(), Error.code().message()};
        }
        catch (const std::exception& Error)
        {
            return {"std", 0, Error.what()};
        }
        catch (...)
        {
            return {"unknown", 0, "non-standard exception"};
        }
    }

    /**
     * @brief 判断标准错误码是否匹配本测试的取消条件。
     * @param Error 待检查的错误码。
     * @return 匹配标准取消码或 Asio 取消数值时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsCancellationCode(const std::error_code Error) noexcept
        -> bool
    {
        return Error == std::make_error_code(std::errc::operation_canceled) ||
            Error.value() == static_cast<int>(boost::asio::error::operation_aborted);
    }

    /**
     * @brief 判断领域失败是否匹配本测试的取消条件。
     * @param Failure 待检查的失败值。
     * @return 领域码为取消或原生错误匹配取消条件时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsCancellationCode(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Code == Prism::Fault::Code::Canceled ||
            IsCancellationCode(Prism::Fault::ToNative(Failure));
    }

    /**
     * @brief 判断异常是否携带取消错误。
     * @param Failure 待检查的异常指针；可为空。
     * @return 标准或 Boost 系统异常匹配取消时为 true，其他情况为 false。
     */
    [[nodiscard]] inline auto IsCancellationException(const std::exception_ptr& Failure) noexcept
        -> bool
    {
        if (!Failure)
        {
            return false;
        }
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::system_error& Error)
        {
            return IsCancellationCode(Error.code());
        }
        catch (const boost::system::system_error& Error)
        {
            return Error.code() == Net::error::operation_aborted ||
                Error.code() ==
                boost::system::errc::make_error_condition(boost::system::errc::operation_canceled);
        }
        catch (...)
        {
            return false;
        }
    }

    /**
     * @brief 计算固定 DNS coalescer 工作负载描述的哈希。
     * @return 固定输入对应的 64 位哈希值。
     */
    [[nodiscard]] inline auto TraceHash() noexcept
        -> std::uint64_t
    {
        constexpr std::string_view Trace =
            "dns-coalescer-v2|qtype=A|waiters=5|flights=2000|rounds=5|owners=1,2,4|"
            "same-domain.perf.example.com|isolated=isolated.%zu.perf.example.com";
        std::uint64_t Hash = 1469598103934665603ULL;
        for (const auto Character : Trace)
        {
            Hash ^= static_cast<std::uint8_t>(Character);
            Hash *= 1099511628211ULL;
        }
        return Hash;
    }

    /**
     * @brief 读取单调时钟的纳秒计数。
     * @return 自单调时钟纪元起的纳秒数，转换为无符号值。
     */
    inline auto NowNs()
        -> std::uint64_t
    {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    /**
     * @brief 按网络字节序追加一个 16 位值。
     * @param[in,out] Output 接收两个大端字节的输出缓冲。
     * @param Value 要编码的无符号 16 位值。
     */
    inline auto PutU16(std::vector<std::uint8_t>& Output, const std::uint16_t Value)
        -> void
    {
        Output.push_back(static_cast<std::uint8_t>(Value >> 8));
        Output.push_back(static_cast<std::uint8_t>(Value & 0xFF));
    }

    /**
     * @brief 驱动 DNS 测试协程并在其完成时停止事件循环。
     * @tparam Awaitable 协程类型。
     * @param IoContext 同步借用的事件循环。
     * @param Coroutine 按值接收的协程。
     * @note 完成异常在 run 返回后重新抛出；事件循环提前停止时不能证明协程已结束。
     */
    template <typename Awaitable>
    auto RunDnsCoroutine(Net::io_context& IoContext, Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, std::move(Coroutine),
            [&Failure, &IoContext](std::exception_ptr ErrorValue)
            {
                Failure = std::move(ErrorValue);
                IoContext.stop();
            });
        IoContext.run();
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 驱动 DNS 测试协程直至事件循环自然返回。
     * @tparam Awaitable 协程类型。
     * @param IoContext 同步借用的事件循环。
     * @param Coroutine 按值接收的协程。
     * @return run 返回且完成回调未报告异常时为 true，否则为 false；不单独证明回调已执行。
     */
    template <typename Awaitable>
    [[nodiscard]] inline auto RunDnsCoroutineNatural(Net::io_context& IoContext, Awaitable Coroutine)
        -> bool
    {
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, std::move(Coroutine),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        IoContext.run();
        return !Failure;
    }

    /** @brief 指定解析器配置；借用的 DNS 服务须在生成配置期间有效。 */
    struct ResolverConfigRequest final
    {
        /** @brief 生成配置时同步借用的 DNS 服务。 */
        const PerfDnsServer& Server;
        /** @brief 是否启用解析缓存。 */
        bool CacheEnabled{false};
        /** @brief 缓存条目数上限。 */
        std::size_t MaxCacheEntries{10000};
        /** @brief 缓存默认存活时间。 */
        std::chrono::seconds CacheTtl{120};
        /** @brief 配置中的 TTL 上限。 */
        std::chrono::seconds TtlMax{86400};
    };

    /**
     * @brief 为回环 DNS 服务生成解析器配置。
     * @param Request 调用期间借用的服务和缓存选项。
     * @return 配置值；使用服务已保存端口并关闭 IPv6 查询。
     */
    [[nodiscard]] inline auto MakeResolverConfig(const ResolverConfigRequest& Request)
        -> Config
    {
        Config Value;
        Prism::Network::Dns::Server Upstream;
        Upstream.Address = "127.0.0.1";
        Upstream.Port = Request.Server.Port();
        Upstream.TimeoutMs = 2000;
        Value.Servers.push_back(std::move(Upstream));
        Value.DisableIpv6 = true;
        Value.CacheEnabled = Request.CacheEnabled;
        Value.MaxCacheEntries = Request.MaxCacheEntries;
        Value.CacheTtl = Request.CacheTtl;
        Value.TtlMax = static_cast<std::uint32_t>(Request.TtlMax.count());
        return Value;
    }
} // namespace DnsPerf
