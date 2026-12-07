/** @file H2RootFix.hpp @brief HTTP/2 根会话测试的 fixture 和出站包装。 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Account/Binding.hpp>
#include <Prism/Contracts/Plane/StreamCatalog.hpp>
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Contracts/Transport/MuxSession.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Network/Host.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Proxy/Trojan/Admission.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Server.hpp>
#include <Prism/Runtime/Session/Lifecycle/Controller.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <boost/asio.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <tuple>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    /** @brief 本文件使用的 TCP 端点类型。 */
    using Tcp = Net::ip::tcp;

    /**
     * @brief 按显式值和最大流数推导预期连接数。
     * @param ExpectedConnectionsValue 显式连接数；零表示按流数推导。
     * @param MaxStreamsValue 账户允许的最大子流数。
     * @return 显式值非零时返回该值；否则最大流数为一返回二，其余返回一。
     */
    [[nodiscard]] auto ResolveExpectedConnections(const std::size_t ExpectedConnectionsValue,
        const std::size_t MaxStreamsValue)
        -> std::size_t
    {
        if (ExpectedConnectionsValue != 0U)
        {
            return ExpectedConnectionsValue;
        }
        if (MaxStreamsValue == 1U)
        {
            return 2U;
        }
        return 1U;
    }

    /**
     * @brief 在服务端载体存在时请求关闭。
     * @param Server 借用的共享服务端载体。
     * @return 载体存在时返回关闭结果；不存在时返回默认控制结果。
     */
    [[nodiscard]] auto CloseServerIfPresent(const Prism::SharedIoTransport& Server)
        -> Prism::IoTransport::ControlResult
    {
        if (Server)
        {
            return Server->Close();
        }
        return Prism::IoTransport::ControlResult{};
    }

    /** @brief 汇总 HTTP/2 根会话测试的认证、回显与退休观察结果。 */
    struct Result
    {
        /** @brief 根会话认证是否成功。 */
        bool Authenticated{false};
        /** @brief 根会话是否完成回显。 */
        bool Echo{false};
        /** @brief 根会话运行协程是否已返回。 */
        bool RootFinished{false};
        /** @brief 根会话返回时出站读取是否已完成。 */
        bool ReadFinishedAtRootReturn{false};
        /** @brief 首个子流是否收到完整回显。 */
        bool FirstEcho{false};
        /** @brief 第二个子流是否被配额拒绝。 */
        bool SecondRejected{false};
        /** @brief 替换子流是否收到回显。 */
        bool ReplacementEcho{false};
        /** @brief 首个子流的 ResetStreamAndDrain 是否成功。 */
        bool StreamResetCompleted{false};
        /** @brief 首个子流 reset 后兄弟流是否仍存活。 */
        bool SiblingSurvived{false};
        /** @brief 是否观察到首个子流的 reset。 */
        bool FirstResetObserved{false};
        /** @brief 首个子流收到的 reset 错误码。 */
        std::uint32_t FirstResetCode{0};
        /** @brief 首个子流接收关闭的类型。 */
        Prism::Http2::StreamReceiveClosureKind FirstClosureKind{
            Prism::Http2::StreamReceiveClosureKind::EndStream};
        /** @brief 测试上游收到的字节数。 */
        std::size_t TargetBytes{0};
        /** @brief 测试上游接受的连接数。 */
        std::size_t TargetConnections{0};
        /** @brief 根会话返回时累计的流报告数。 */
        std::size_t ReportsAtRootReturn{0};
        /** @brief 测试出口收到的拨号总次数。 */
        std::size_t Dials{0};
        /** @brief 第二个子流处理后的拨号次数。 */
        std::size_t DialsAfterSecond{0};
        /** @brief 第二个初始子流结束后账户记录中的活动流数。 */
        std::size_t FirstStreams{0};
        /** @brief 测试任务捕获的异常。 */
        std::exception_ptr Failure;
        /** @brief 认证使用的账户绑定记录。 */
        std::shared_ptr<const Prism::Account::AccountBinding> Record;
        /** @brief 记录会话代际使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState{
            std::make_shared<Prism::Foundation::GenerationUseState>()};
        /** @brief 兄弟流仍活动时的代际使用数。 */
        std::size_t UsesWithSibling{0};
        /** @brief 根会话返回时的代际使用数。 */
        std::size_t UsesAtRootReturn{0};
        /** @brief 观察根会话是否释放的弱引用。 */
        std::weak_ptr<Prism::Contract::MuxSession> WeakRoot;
        /** @brief 观察出站载体是否释放的弱引用。 */
        std::weak_ptr<Prism::IoTransport> WeakOutbound;
    };

    /** @brief 持有 HTTP/2 根会话测试的连接、账户、计时器和结果。 */
    struct Fixture final : Result
    {
        /**
        * @brief 创建 HTTP/2 根会话测试夹具和回环目标。
        * @param Ex 驱动套接字与计时器的执行器。
        * @param MaxStreamsValue 测试账户允许的最大子流数。
        * @param ExpectedConnectionsValue 非零时指定预期连接数；零时按最大流数推导。
        */
        explicit Fixture(Net::any_io_executor Ex, const std::size_t MaxStreamsValue = 4U,
            const std::size_t ExpectedConnectionsValue = 0U)
            : Acceptor(Ex, Tcp::endpoint(Tcp::v4(), 0)), Target(Ex), Deadline(Ex), ChildDone(Ex, 8),
              ExpectedConnections(ResolveExpectedConnections(ExpectedConnectionsValue, MaxStreamsValue))
        {
            auto [C, S] = Prism::MakeMemoryPair(Ex);
            Client = std::make_shared<Prism::MemStream>(std::move(C));
            Server = std::make_shared<Prism::MemStream>(std::move(S));
            auto MutableDirectory = Prism::Testing::ProviderAccount(
                Prism::Account::Credential::Token(Prism::Trojan::Credential("task4-h2")),
                Prism::AccountId{4402}, {.MaxConnections = 1, .MaxStreams = MaxStreamsValue});
            Record = MutableDirectory->Store->FindById(Prism::AccountId{4402});
            EXPECT_TRUE(Record);
            Directory = std::move(MutableDirectory);
            Catalog = std::make_shared<Prism::Contract::Ingress::StreamCatalog>();
        }

        /** @brief 关闭夹具传输、根会话和计时器；关闭失败时保存异常。 */
        auto Stop()
            -> void
        {
            const auto ClientClose = Client->Close();
            const auto ServerClose = CloseServerIfPresent(Server);
            if (!ClientClose || !ServerClose)
                Failure = std::make_exception_ptr(std::runtime_error("fixture close failed"));
            if (Owner)
            {
                Owner->Cancel();
                Owner->Close();
            }
            boost::system::error_code Error;
            Acceptor.close(Error);
            Target.close(Error);
            Deadline.cancel();
        }

        /** @brief 接收根会话上游连接的测试监听器。 */
        Tcp::acceptor Acceptor;
        /** @brief 作为 HTTP/2 上游端点使用的套接字。 */
        Tcp::socket Target;
        /** @brief 限制异步测试等待时间的计时器。 */
        Net::steady_timer Deadline;
        /** @brief 根会话客户端侧内存传输。 */
        Prism::SharedIoTransport Client;
        /** @brief 根会话服务端侧内存传输。 */
        Prism::SharedIoTransport Server;
        /** @brief 提供测试认证账户的目录。 */
        std::shared_ptr<Prism::Testing::ProvAcct> Directory;
        /** @brief 接收 HTTP/2 根子流的流目录。 */
        std::shared_ptr<Prism::Contract::Ingress::StreamCatalog> Catalog;
        /** @brief 登记测试根会话的运行时注册表。 */
        Prism::Runtime::SessionRegistry Registry;
        /** @brief 控制已登记根会话的对象。 */
        std::shared_ptr<Prism::Runtime::SessionControl> Control;
        /** @brief 持有根会话注册项及其注销期限。 */
        std::optional<Prism::Runtime::SessionRegistry::Registration> Registration;
        /** @brief 夹具持有的根 Mux 会话。 */
        std::shared_ptr<Prism::Contract::MuxSession> Owner;
        /** @brief 通知子流处理结束的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> ChildDone;
        /** @brief 按流编号保存收到的响应字节。 */
        std::map<std::int32_t, std::vector<std::byte>> Replies;
        /** @brief 首个打开的子流编号。 */
        std::int32_t FirstStreamId{-1};
        /** @brief 第二个打开的子流编号。 */
        std::int32_t SecondStreamId{-1};
        /** @brief 首个子流结束后打开的替换流编号。 */
        std::int32_t ReplacementStreamId{-1};
        /** @brief 本场景预期的上游连接数。 */
        std::size_t ExpectedConnections{1};
        /** @brief 是否启用静默子流测试场景。 */
        bool Silent{false};
        /** @brief 出站终态读取及收尾等待是否完成。 */
        bool ReadFinished{false};
        /** @brief 测试是否请求重置首个子流。 */
        bool ResetFirstStream{false};
        /** @brief 根会话流报告回调的累计次数。 */
        std::size_t Reports{0};
    };

    /** @brief 包装测试出站载体并观察根场景状态。 */
    class Outbound final : public Prism::IoTransport
    {
    public:
        /**
        * @brief 包装底层载体并观察夹具读取状态。
        * @param Raw 由包装器共享持有的底层传输。
        * @param State 仅用于写入测试观察值的夹具弱引用。
        */
        Outbound(Prism::SharedIoTransport Raw, std::weak_ptr<Fixture> State)
            : Prism::IoTransport(Raw->Executor()), Raw_(std::move(Raw)), State_(std::move(State))
        {
        }

        /**
        * @brief 返回底层载体的执行器。
        * @return 底层载体执行器的副本。
        */
        auto Executor() const
            -> Net::any_io_executor override
        {
            return Raw_->Executor();
        }

        /**
        * @brief 启动异步读取并交付读取结果。
        * @param Bytes 借用的接收缓冲，保持有效至 Handler 被调用。
        * @param Handler 接收读取结果；零字节或失败时在 50 毫秒收尾等待后调用。
        */
        auto StartRead(std::span<std::byte> Bytes, Completion Handler)
            -> void override
        {
            Initiate<ReadWork>(
                ReadInput{std::static_pointer_cast<Outbound>(Prism::IoTransport::shared_from_this()), Bytes},
                std::move(Handler));
        }

        /**
        * @brief 启动异步写入并交付写入结果。
        * @param Bytes 借用的字节，保持有效且不变至 Handler 被调用。
        * @param Handler 在底层写入完成后接收写入结果。
        */
        auto StartWrite(std::span<const std::byte> Bytes, Completion Handler)
            -> void override
        {
            Initiate<WriteWork>(
                WriteInput{std::static_pointer_cast<Outbound>(Prism::IoTransport::shared_from_this()), Bytes},
                std::move(Handler));
        }

        /**
        * @brief 转发底层写入半关闭操作。
        * @param Handler 接收底层写入半关闭的完成结果。
        */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Raw_->WriteShutdown(std::move(Handler));
        }

        /**
        * @brief 查询底层载体是否打开。
        * @return 底层载体打开时为 true，否则为 false。
        */
        auto IsOpen() const
            -> bool override
        {
            return Raw_->IsOpen();
        }

        /**
        * @brief 将关闭请求转交给底层载体。
        * @return 返回底层 Close 的控制结果。
        */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Raw_->Close();
        }

        /**
        * @brief 将取消请求转交给底层载体。
        * @return 返回底层 Cancel 的控制结果。
        */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Raw_->Cancel();
        }

    private:
        /** @brief 持有出站载体并借用读取缓冲；缓冲须保持至操作完成。 */
        struct ReadInput final
        {
            /** @brief 保活本次读取所用的出站包装器。 */
            std::shared_ptr<Outbound> Owner;
            /** @brief 借用的接收缓冲，保持有效至读取完成。 */
            std::span<std::byte> Bytes;
        };

        /** @brief 持有出站载体并借用写入缓冲；缓冲须保持不变至操作完成。 */
        struct WriteInput final
        {
            /** @brief 保活本次写入所用的出站包装器。 */
            std::shared_ptr<Outbound> Owner;
            /** @brief 借用的写入字节，保持不变至写入完成。 */
            std::span<const std::byte> Bytes;
        };

        /** @brief 在出站载体执行器上驱动读取并交付结果。 */
        struct ReadWork final
        {
            /**
            * @brief 在出站执行器上运行读取并返回其结果。
            * @tparam StateValue Asio 组成操作的状态类型。
            * @param Operation 当前组成操作状态。
            * @param Input 持有包装器和借用读取缓冲的请求。
            */
            template <class StateValue>
            auto operator()(StateValue Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->ReadPartial(Input.Bytes), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在出站载体执行器上驱动写入并交付结果。 */
        struct WriteWork final
        {
            /**
            * @brief 在出站执行器上运行写入并返回其结果。
            * @tparam StateValue Asio 组成操作的状态类型。
            * @param Operation 当前组成操作状态。
            * @param Input 持有包装器和借用写入缓冲的请求。
            */
            template <class StateValue>
            auto operator()(StateValue Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Bytes), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /**
        * @brief 启动指定工作类型的异步组成操作。
        * @tparam Work 执行读取或写入的工作类型。
        * @tparam Input 组成操作持有的请求状态类型。
        * @param Value 移交给组成操作的请求状态。
        * @param Handler 在组成操作完成后接收 IoResult。
        */
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler)
            -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        /**
         * @brief 转发读取；终态或零字节时等待测试收尾后交付结果。
         * @param Bytes 借用的接收缓冲，须保持有效直至协程完成。
         * @return 等待底层读取完成；零字节或失败时先等待 50 毫秒并记录收尾状态，再返回原读取结果。
         */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Bytes)
            -> Net::awaitable<Prism::IoResult>
        {
            auto Result = co_await Raw_->ReadSome(Bytes);
            if (Result.Bytes == 0 || Result.Failure.Failed())
            {
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                Net::steady_timer Cleanup(co_await Net::this_coro::executor);
                Cleanup.expires_after(std::chrono::milliseconds(50));
                co_await Cleanup.async_wait(Net::use_awaitable);
                if (const auto State = State_.lock())
                    State->ReadFinished = true;
            }
            co_return Result;
        }

        /**
         * @brief 转发一次测试写入。
         * @param Bytes 借用的字节，须保持有效且不变直至协程完成。
         * @return 等待底层写入完成后返回实际写入结果。
         */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Bytes)
            -> Net::awaitable<Prism::IoResult>
        {
            co_return co_await Raw_->WriteSome(Bytes);
        }

        /** @brief 包装器共享持有的底层传输。 */
        Prism::SharedIoTransport Raw_;
        /** @brief 不延长夹具生命周期的观察引用。 */
        std::weak_ptr<Fixture> State_;
    };

    /** @brief 拨号测试目标并包装出站载体。 */
    class Egress final : public Prism::Contract::StreamEgress
    {
    public:
        /**
        * @brief 保存 HTTP/2 根会话夹具的弱引用。
        * @param State 供拨号计数和出站观察使用的夹具弱引用。
        */
        explicit Egress(std::weak_ptr<Fixture> State) : State_(std::move(State))
        {
        }

        /**
         * @brief 连接测试上游并包装出站传输。
         * @param Target 按值接收的目标，主机须可转换为 IP 地址。
         * @return 等待连接完成；成功返回包装传输，开始拨号时夹具已释放返回 Canceled，连接失败返回含原生错误的 Unreachable。
         */
        auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>> override
        {
            if (const auto State = State_.lock())
                ++State->Dials;
            else
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            Tcp::socket Socket(co_await Net::this_coro::executor);
            boost::system::error_code Error;
            co_await Socket.async_connect(Tcp::endpoint(*Prism::Network::IpAddress(Target.Host), Target.Port),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Unreachable,
                    static_cast<std::error_code>(Error)});
            Prism::SharedIoTransport Value = std::make_shared<Outbound>(
                std::make_shared<Prism::Transport::Reliable>(std::move(Socket)), State_);
            if (const auto State = State_.lock())
                State->WeakOutbound = Value;
            co_return Value;
        }

    private:
        /** @brief 用于拨号计数和出站观察的夹具弱引用。 */
        std::weak_ptr<Fixture> State_;
    };
} // namespace
