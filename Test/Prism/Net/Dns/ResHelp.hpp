/**
 * @file ResHelp.hpp
 * @brief DNS 解析器测试共用的查询、取消和本地服务端夹具。
 */
#pragma once

#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Net/Dns/Detail/MaintOwner.hpp>
#include <Prism/Net/Dns/Detail/ResFault.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>

#include <chrono>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#include <gtest/gtest.h>

namespace
{
    namespace Net = boost::asio;
    using ResolveFailure = Prism::Fault::Failure;
    using ResolveResult = std::expected<Prism::Network::Dns::AddrList, ResolveFailure>;
    using GateChannel = Net::experimental::channel<void(boost::system::error_code)>;
    using Prism::Network::Dns::Config;

    /**
     * @brief 将解析结果写入地址和失败输出。
     * @param Outcome 按值接收的解析结果。
     * @param[out] Addresses 成功时接收地址，失败时清空。
     * @param[out] Failure 失败时接收错误，成功时清空。
     */
    auto CaptureResolveResult(ResolveResult Outcome, std::vector<Net::ip::address>& Addresses,
                              ResolveFailure& Failure)
        -> void
    {
        Addresses.clear();
        if (!Outcome)
        {
            Failure = Outcome.error();
            return;
        }
        Failure = {};
        Addresses.assign(Outcome->begin(), Outcome->end());
    }

    /**
     * @brief 将解析结果写入失败输出。
     * @param Outcome 按值接收的解析结果。
     * @param[out] Failure 失败时接收错误，成功时清空。
     */
    auto CaptureResolveResult(ResolveResult Outcome, ResolveFailure& Failure)
        -> void
    {
        if (!Outcome)
        {
            Failure = Outcome.error();
            return;
        }
        Failure = {};
    }

    /** @brief 借用解析生命周期场景的所有者、输入和结果。 */
    struct ResolveLifetimeRequest final
    {
        /** @brief 用于投递结束标记的事件循环。 */
        Net::io_context& Ioc;
        /** @brief 等待解析完成后释放的解析器所有者。 */
        std::unique_ptr<Prism::Network::Dns::Resolver>& Owner;
        /** @brief 等待解析完成后释放的域名输入。 */
        std::unique_ptr<std::string>& Input;
        /** @brief 接收解析失败状态的输出。 */
        ResolveFailure& Failure;
        /** @brief 接收解析地址的输出。 */
        std::vector<Net::ip::address>& Addresses;
        /** @brief 记录解析返回次数的输出。 */
        int& Completions;
        /** @brief 接收已投递事件循环标记的输出。 */
        bool& ExecutorDrained;
    };

    /**
     * @brief 解析后释放输入和解析器，并投递事件循环标记。
     * @param Request 测试状态引用，须保持有效至协程及已投递标记结束。
     * @return 等待解析和标记投递，不等待标记执行。
     */
    auto ResolveLifetimeProbe(ResolveLifetimeRequest Request)
        -> Net::awaitable<void>
    {
        CaptureResolveResult(co_await Request.Owner->AsyncResolve(*Request.Input), Request.Addresses,
                             Request.Failure);
        ++Request.Completions;
        Request.Owner.reset();
        Request.Input.reset();
        Net::post(Request.Ioc, [&ExecutorDrained = Request.ExecutorDrained] { ExecutorDrained = true; });
        co_return;
    }

    /** @brief 为维护协程测试提供缓存清理桩。 */
    struct MaintenanceProbeCache
    {
        /** @brief 空实现，满足维护循环的缓存清理接口。 */
        void EvictExpired()
        {
        }
    };

    /** @brief 为维护协程测试提供合并查询清理桩。 */
    struct MaintenanceProbeCoalescer
    {
        /** @brief 空实现，满足维护循环的合并查询清理接口。 */
        void FlushCleanup()
        {
        }
    };

    /** @brief 为维护协程测试提供计时器桩。 */
    struct MaintenanceProbeTimer
    {
        /**
         * @brief 忽略维护周期设置。
         * @param 1 测试不使用的周期。
         */
        void expires_after(std::chrono::seconds)
        {
        }

        /**
         * @brief 提供立即完成的计时器等待桩。
         * @param 1 测试不使用的完成令牌。
         * @return 等待桩立即结束。
         */
        auto async_wait(auto)
            -> Net::awaitable<void>
        {
            co_return;
        }
    };

    /** @brief 为维护协程测试提供上游连接清理桩。 */
    struct MaintenanceProbeUpstream
    {
        /** @brief 空实现，满足维护循环的上游清理接口。 */
        void ClearIdleConns()
        {
        }
    };

    /** @brief 组合维护协程测试所需的状态和各组件桩。 */
    struct MaintenanceProbeState
    {
        /** @brief 控制维护循环是否继续的共享标记。 */
        std::shared_ptr<std::atomic<bool>> Alive_{std::make_shared<std::atomic<bool>>(false)};
        /** @brief 不等待真实时间的维护计时器桩。 */
        MaintenanceProbeTimer MaintenanceTimer_;
        /** @brief 缓存清理桩。 */
        MaintenanceProbeCache Cache_;
        /** @brief 合并查询清理桩。 */
        MaintenanceProbeCoalescer Coalescer_;
        /** @brief 上游连接清理桩。 */
        std::shared_ptr<MaintenanceProbeUpstream> Upstream_ = std::make_shared<MaintenanceProbeUpstream>();
    };

    /** @brief 保存取消场景的解析输入和结果。 */
    struct ResolverCancellationProbe final
    {
        /** @brief 借用的解析器，使用期间须保持有效。 */
        Prism::Network::Dns::Resolver* ResolverOwner{nullptr};
        /** @brief 本次要解析的域名。 */
        std::string Domain;
        /** @brief 解析成功时记录的地址。 */
        std::vector<Net::ip::address> Addresses;
        /** @brief 解析或异常映射得到的失败状态。 */
        ResolveFailure Error;
        /** @brief 解析正常返回时记录结果是否有值。 */
        bool Completed{false};
    };

    /**
     * @brief 执行一次解析并将结果或异常映射写入探针。
     * @param Probe 探针的共享指针及其非空解析器，须保持有效至协程结束。
     * @return 等待解析或异常处理结束。
     */
    auto RunResolverCancellationProbe(const std::shared_ptr<ResolverCancellationProbe>& Probe)
        -> Net::awaitable<void>
    {
        try
        {
            auto Outcome = co_await Probe->ResolverOwner->AsyncResolve(Probe->Domain);
            Probe->Completed = Outcome.has_value();
            CaptureResolveResult(std::move(Outcome), Probe->Addresses, Probe->Error);
        }
        catch (const boost::system::system_error& Error)
        {
            Probe->Error = Prism::Network::Dns::Detail::ResolverFailureFromBoost(Error.code());
        }
        catch (...)
        {
            Probe->Error = ResolveFailure{Prism::Fault::Code::IoError, {}};
        }
    }

    /**
     * @brief 判断异常是否表示操作取消。
     * @param Failure 调用期间借用的异常指针，可为空。
     * @return Boost 或标准取消错误返回 true，其他异常或空指针返回 false。
     */
    [[nodiscard]] auto IsCancellationFailure(const std::exception_ptr& Failure) noexcept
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
        catch (const boost::system::system_error& Error)
        {
            return Error.code() == boost::asio::error::operation_aborted;
        }
        catch (const std::system_error& Error)
        {
            return Error.code() == std::make_error_code(std::errc::operation_canceled);
        }
        catch (...)
        {
            return false;
        }
    }

    /** @brief 记录解析取消协程的异常并通知等待方。 */
    struct ResolverCancellationCompletion final
    {
        /** @brief 接收异常映射结果的共享探针。 */
        std::shared_ptr<ResolverCancellationProbe> Probe;
        /** @brief 用于通知等待方的共享通道。 */
        std::shared_ptr<GateChannel> Done;

        /**
         * @brief 记录协程异常并尝试发送完成通知。
         * @param Failure 协程交付的异常指针，可为空。
         */
        auto operator()(std::exception_ptr Failure) const
            -> void
        {
            if (Failure)
            {
                if (IsCancellationFailure(Failure))
                {
                    Probe->Error = ResolveFailure{Prism::Fault::Code::Canceled,
                                                  std::make_error_code(std::errc::operation_canceled)};
                }
                else
                {
                    Probe->Error = ResolveFailure{Prism::Fault::Code::IoError, {}};
                }
                Probe->Completed = false;
            }
            (void)Done->try_send(boost::system::error_code{});
        }
    };

    /** @brief 按值接收维护状态的协程函数指针。 */
    using MaintenanceFunction = Net::awaitable<void> (*)(std::shared_ptr<MaintenanceProbeState>);
    static_assert(
        std::is_same_v<decltype(&Prism::Network::Dns::Detail::MaintenanceLoop<MaintenanceProbeState>),
                       MaintenanceFunction>,
        "MaintenanceLoop must own its State shared_ptr by value");

    /**
     * @brief 重启事件循环并驱动由工厂创建的协程。
     * @tparam A 返回协程的可调用对象类型。
     * @param Ioc 驱动测试的事件循环。
     * @param Coro 协程工厂，执行期间由共享对象持有。
     */
    template <typename A>
    auto RunCoro(Net::io_context& Ioc, A Coro)
        -> void
    {
        std::exception_ptr Exception;
        auto KeepAlive = std::make_shared<A>(std::move(Coro));
        Net::co_spawn(
            Ioc, [KeepAlive]() -> Net::awaitable<void> { co_await (*KeepAlive)(); },
            [&](std::exception_ptr e)
            {
                Exception = e;
                Ioc.stop();
            });
        Ioc.restart(); // 清除上一次 stop() 状态，使后续 run() 真正执行新协程
        Ioc.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }
} // namespace

using Prism::Network::Dns::Resolver;
using Prism::Network::Dns::Server;
using Prism::Network::Dns::StalePolicy;

/** @brief 本地回环 UDP DNS 测试服务端，记录查询和响应次数。 */
class MiniDnsServer : public std::enable_shared_from_this<MiniDnsServer>
{
public:
    /** @brief 指定本地 DNS 服务端对查询的处理方式。 */
    enum class Behavior
    {
        /** @brief 返回固定地址记录，TTL 由构造参数指定。 */
        Answer,
        /** @brief A 和 AAAA 地址记录使用不同 TTL。 */
        MixedAnswer,
        /** @brief 返回 NXDOMAIN 和零条应答。 */
        NxDomain,
        /** @brief 收到查询后不发送应答。 */
        Silent,
    };

    /**
     * @brief 创建绑定回环临时端口的 DNS 测试服务端。
     * @param Ioc 驱动接收和发送的事件循环。
     * @param Mode 查询的应答方式。
     * @param TtlSeconds 固定地址记录的 TTL，单位为秒。
     */
    MiniDnsServer(Net::io_context& Ioc, const Behavior Mode, const std::uint32_t TtlSeconds = 60)
        : Ex_(Ioc.get_executor()), Behavior_(Mode), TtlSec_(TtlSeconds),
          Udp_(Ioc, Net::ip::udp::endpoint(Net::ip::make_address("127.0.0.1"), 0))
    {
    }

    /** @brief 记录监听地址并启动接收循环；调用前须由共享指针持有。 */
    auto Start()
        -> void
    {
        Port_ = Udp_.local_endpoint().port();
        Addr_ = Udp_.local_endpoint().address().to_string();
        auto Self = shared_from_this();
        Net::co_spawn(Ex_, [Self]() { return Self->Loop(); }, Net::detached);
    }

    /**
     * @brief 构造指向当前服务端的解析器上游配置。
     * @return 已记录的地址和端口；应在 Start 后调用。
     */
    [[nodiscard]] auto MakeConfig() const
        -> Server
    {
        Server Result;
        Result.Address = Addr_;
        Result.Port = Port_;
        return Result;
    }

    /**
     * @brief 查询已接收的 DNS 消息数。
     * @return 长度至少为 DNS 头大小的已接收消息数。
     */
    [[nodiscard]] auto QueryCount() const
        -> std::size_t
    {
        return QueryCount_;
    }

    /**
     * @brief 查询发送成功的 DNS 应答数。
     * @return 底层发送未报告错误的应答次数。
     */
    [[nodiscard]] auto ResponseCount() const
        -> std::size_t
    {
        return ResponseCount_;
    }

    /** @brief 请求关闭套接字并放行首个应答的等待，不等待接收循环退出。 */
    auto Close()
        -> void
    {
        Stopped_ = true;
        boost::system::error_code Error;
        Udp_.close(Error);
        if (FirstResponseGate_)
        {
            (void)FirstResponseGate_->try_send(boost::system::error_code{});
        }
    }

    /**
     * @brief 在发送首个响应前等待信号。
     * @param Gate 测试使用的共享信号通道。
     */
    auto HoldFirstResponse(std::shared_ptr<GateChannel> Gate)
        -> void
    {
        HoldFirstResponse_ = true;
        FirstResponseGate_ = std::move(Gate);
    }

    /**
     * @brief 将查询通知投递到指定事件循环。
     * @param Observer 借用的事件循环，须保持有效至接受循环结束。
     * @param Signal 接收通知的共享通道；发送可能失败。
     */
    auto ObserveQueries(Net::io_context& Observer, std::shared_ptr<GateChannel> Signal)
        -> void
    {
        QueryObserver_ = &Observer;
        QuerySignal_ = std::move(Signal);
    }

private:
    /**
     * @brief 按网络字节序追加 16 位整数。
     * @param[in,out] Output 接收字节的缓冲。
     * @param Value 待编码的整数。
     */
    static auto PutU16(std::vector<std::uint8_t>& Output, const std::uint16_t Value)
        -> void
    {
        Output.push_back(static_cast<std::uint8_t>(Value >> 8));
        Output.push_back(static_cast<std::uint8_t>(Value & 0xFF));
    }

    /**
     * @brief 按网络字节序追加 32 位整数。
     * @param[in,out] Output 接收字节的缓冲。
     * @param Value 待编码的整数。
     */
    static auto PutU32(std::vector<std::uint8_t>& Output, const std::uint32_t Value)
        -> void
    {
        Output.push_back(static_cast<std::uint8_t>(Value >> 24));
        Output.push_back(static_cast<std::uint8_t>((Value >> 16) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>((Value >> 8) & 0xFF));
        Output.push_back(static_cast<std::uint8_t>(Value & 0xFF));
    }

    /**
     * @brief 接收本地 DNS 查询并按配置生成应答。
     * @return 等待接收循环因关闭、接收错误或应答门闩错误结束。
     */
    auto Loop()
        -> Net::awaitable<void>
    {
        std::vector<std::uint8_t> buf(4096);
        Net::ip::udp::endpoint sender;
        for (;;)
        {
            boost::system::error_code ec;
            const auto n = co_await Udp_.async_receive_from(Net::buffer(buf), sender,
                                                            Net::redirect_error(Net::use_awaitable, ec));
            // UDP 对端已取消时的 ICMP 不可达不能终止仍服务其他请求的测试 server。
            if (ec == Net::error::connection_reset && !Stopped_)
                continue;
            if (ec == Net::error::operation_aborted && Stopped_)
                co_return;
            if (ec || Stopped_ || n < 12)
            {
                std::fprintf(stderr, "dns-mini-receive-close error=%s/%d/%s count=%zu\n",
                             ec.category().name(), ec.value(), ec.message().c_str(), n);
                co_return;
            }
            ++QueryCount_;
            if (QueryObserver_ && QuerySignal_)
            {
                const auto Signal = QuerySignal_;
                Net::post(*QueryObserver_, [Signal] { (void)Signal->try_send(boost::system::error_code{}); });
            }
            if (Behavior_ == Behavior::Silent)
            {
                continue;
            }
            // 定位问题段结束（QNAME + QTYPE + QCLASS）
            std::size_t off = 12;
            while (off < static_cast<std::size_t>(n) && buf[off] != 0)
            {
                off += static_cast<std::size_t>(buf[off]) + 1;
            }
            const auto QEnd = off + 5;
            if (QEnd > static_cast<std::size_t>(n))
            {
                continue;
            }
            const bool Nx = Behavior_ == Behavior::NxDomain;
            const auto QueryType = static_cast<std::uint16_t>((buf[off + 1] << 8) | buf[off + 2]);
            const bool Aaaa = QueryType == 28;
            const bool Full = Behavior_ == Behavior::Answer || Behavior_ == Behavior::MixedAnswer;
            std::vector<std::uint8_t> out;
            PutU16(out, static_cast<std::uint16_t>((buf[0] << 8) | buf[1])); // 回显 Id
            std::uint16_t ResponseFlags = 0x8180u;
            if (Nx)
            {
                ResponseFlags |= 0x0003u;
            }
            PutU16(out, ResponseFlags); // QR|RD|RA (+Rcode=3)
            PutU16(out, 1);
            std::uint16_t AnswerCount = 0;
            if (Full)
            {
                AnswerCount = 1;
            }
            PutU16(out, AnswerCount);
            PutU16(out, 0);
            PutU16(out, 0);
            out.insert(out.end(), buf.begin() + 12, buf.begin() + static_cast<std::ptrdiff_t>(QEnd));
            if (Full)
            {
                PutU16(out, 0xC00Cu); // 压缩指针指向问题段名字
                std::uint16_t RecordType = 1;
                if (Aaaa)
                {
                    RecordType = 28;
                }
                PutU16(out, RecordType); // type A / AAAA
                PutU16(out, 1);          // class IN
                std::uint32_t Ttl = TtlSec_;
                if (Behavior_ == Behavior::MixedAnswer)
                {
                    Ttl = 60u;
                    if (Aaaa)
                    {
                        Ttl = 1u;
                    }
                }
                PutU32(out, Ttl);
                if (Aaaa)
                {
                    PutU16(out, 16);
                    // 使用文档保留地址，避免把未指定地址 :: 混入地址族合并测试。
                    out.insert(out.end(), {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
                }
                else
                {
                    PutU16(out, 4); // rdlength
                    out.insert(out.end(), {1, 2, 3, 4});
                }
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
            co_await Udp_.async_send_to(Net::buffer(out), sender,
                                        Net::redirect_error(Net::use_awaitable, ec));
            if (!ec)
            {
                ++ResponseCount_;
            }
        }
    }

    /** @brief 驱动服务端接收循环的执行器。 */
    Net::any_io_executor Ex_;
    /** @brief 查询应答方式。 */
    Behavior Behavior_;
    /** @brief 固定地址记录的 TTL，单位为秒。 */
    std::uint32_t TtlSec_{60};
    /** @brief 绑定本地回环端口的 UDP 套接字。 */
    Net::ip::udp::socket Udp_;
    /** @brief Start 时记录的监听端口。 */
    std::uint16_t Port_{0};
    /** @brief Start 时记录的监听地址。 */
    std::string Addr_;
    /** @brief 借用的查询通知事件循环，可为空。 */
    Net::io_context* QueryObserver_{nullptr};
    /** @brief 接收查询通知的共享通道。 */
    std::shared_ptr<GateChannel> QuerySignal_;
    /** @brief 放行首个应答的共享通道。 */
    std::shared_ptr<GateChannel> FirstResponseGate_;
    /** @brief 已接收的有效长度消息数。 */
    std::size_t QueryCount_{0};
    /** @brief 底层发送成功的应答数。 */
    std::size_t ResponseCount_{0};
    /** @brief 是否启用首个应答的等待。 */
    bool HoldFirstResponse_{false};
    /** @brief 是否已进入首个应答等待。 */
    bool FirstResponseHeld_{false};
    /** @brief 是否已请求停止接收。 */
    bool Stopped_{false};
};
