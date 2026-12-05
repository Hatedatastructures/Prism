/**
 * @file ServerHelp.hpp
 * @brief DNS 回环测试服务器的任务所有者与关闭收束器。
 * @details 调用方负责关闭监听端和活动连接。
 */
#pragma once

#include <TestSupport/Tls/TlsServer.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <memory>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /**
     * @brief 保活并收束一个 DNS 测试服务器的异步任务。
     * @details 访问须串行化，任务结束前保持组有效。
     */
    class DnsServerTaskGroup final
    {
    public:
        /**
         * @brief 使用指定执行器创建任务组及完成通知通道。
         * @param Executor 任务与通知使用的执行器；其上下文须活到任务退栈。
         */
        explicit DnsServerTaskGroup(Net::any_io_executor Executor)
            : Executor_(std::move(Executor)), Completion_(Executor_, std::numeric_limits<std::size_t>::max())
        {
        }

        /**
         * @brief 启动服务器任务并在完成回调中持有其所有者。
         * @param Owner 服务器所有者，须使任务组在回调结束前保持有效。
         * @param Operation 待执行的服务器协程。
         */
        auto Spawn(std::shared_ptr<void> Owner, Net::awaitable<void> Operation)
            -> void
        {
            ++ActiveTasks_;
            Net::co_spawn(Executor_, std::move(Operation),
                          [Owner = std::move(Owner), this](std::exception_ptr Failure)
                          {
                              if (Failure && !FirstFailure_)
                              {
                                  FirstFailure_ = std::move(Failure);
                              }
                              --ActiveTasks_;
                              (void)Completion_.try_send(boost::system::error_code{});
                          });
        }

        /**
         * @brief 等待任务组中的活动任务结束。
         * @return 任务计数归零后完成；首个任务异常或接收异常向调用方传播。
         * @details 调用前关闭监听端和活动连接。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<void>
        {
            while (ActiveTasks_ != 0)
            {
                (void)co_await Completion_.async_receive(Net::use_awaitable);
            }
            if (FirstFailure_)
            {
                std::rethrow_exception(FirstFailure_);
            }
            co_return;
        }

    private:
        /** @brief 运行服务器任务及其完成回调的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 任务结束时唤醒排空等待者的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Completion_;
        /** @brief 已启动且完成回调尚未执行的任务数。 */
        std::size_t ActiveTasks_{0};
        /** @brief 首个已完成任务报告的异常。 */
        std::exception_ptr FirstFailure_;
    };

    /**
     * @brief 拥有回环 TLS acceptor 并跟踪 TlsServer 连接任务的 DNS 测试夹具。
     * @details Close 只关闭监听端。
     * @note 调用方须使已接受连接结束，再等待 Drain。
     */
    class DnsTlsTestServer final : public std::enable_shared_from_this<DnsTlsTestServer>
    {
    public:
        /**
         * @brief 绑定回环临时端口并准备有限连接的 TLS 服务。
         * @param IoContext 监听和任务执行上下文，须活到任务退栈。
         * @param MaxConnections 顺序处理的连接数量上限。
         * @param Responder 按值接收的可选应答器。
         */
        DnsTlsTestServer(Net::io_context& IoContext, const int MaxConnections,
                         Prism::Testing::Tls::TlsResponder Responder)
            : Acceptor_(IoContext, Net::ip::tcp::endpoint(Net::ip::make_address("127.0.0.1"), 0)),
              Tasks_(IoContext.get_executor()), MaxConnections_(MaxConnections),
              Responder_(std::move(Responder))
        {
        }

        /** @brief 启动 TLS 服务协程，并由任务组保持夹具存活。 */
        auto Start()
            -> void
        {
            Tasks_.Spawn(shared_from_this(),
                         Prism::Testing::Tls::TlsServer::Run(Acceptor_, MaxConnections_, Responder_));
        }

        /**
         * @brief 获取回环 acceptor 当前端口。
         * @return 本地监听端口。
         */
        [[nodiscard]] auto Port() const
            -> std::uint16_t
        {
            return Acceptor_.local_endpoint().port();
        }

        /** @brief 请求关闭监听端点，忽略关闭错误。 */
        auto Close()
            -> void
        {
            boost::system::error_code ErrorCode;
            Acceptor_.close(ErrorCode);
        }

        /**
         * @brief 等待 TlsServer 及其当前 TLS 连接任务完成。
         * @return 任务组排空后完成；任务异常向调用方传播。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<void>
        {
            co_await Tasks_.Drain();
        }

    private:
        /** @brief 回环监听端。 */
        Net::ip::tcp::acceptor Acceptor_;
        /** @brief 保活并收束服务器协程的任务组。 */
        DnsServerTaskGroup Tasks_;
        /** @brief 允许顺序处理的连接数量。 */
        int MaxConnections_;
        /** @brief 交给 TLS 服务器的可选应答器。 */
        Prism::Testing::Tls::TlsResponder Responder_;
    };

    /**
     * @brief 驱动场景根协程，并在事件循环退出后传播异常。
     * @tparam OperationType 根协程类型。
     * @param IoContext 测试场景唯一的异步执行上下文。
     * @param Operation 场景根协程；须关闭并 Drain 自己启动的服务器。
     */
    template <typename OperationType>
    auto RunCoro(Net::io_context& IoContext, OperationType Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, std::move(Operation),
                      [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        IoContext.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }
} // namespace
