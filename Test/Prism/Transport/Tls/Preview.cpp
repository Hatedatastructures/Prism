/** @file Preview.cpp @brief TLS 预览层借用和直接读取测试。 */
#include "TlsAct.hpp"
#include <TestSupport/Fixtures/Transport.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/Activity/IoActivity.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/Takeover.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TcpStream.hpp>
#include <Prism/Transport/TlsStream.hpp>
#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#endif
#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <memory>
#include <span>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Net::experimental::awaitable_operators::operator&&;

    /** @brief 交付直接读取结果的测试通道。 */
    using ResultChannel =
        Net::experimental::channel<Net::any_io_executor, void(boost::system::error_code, Prism::IoResult)>;
}

#include <Prism/Transport/Detail/TlsDirect.hpp>
#include <Prism/Transport/Detail/TlsPlane.hpp>
#include <Prism/Transport/PreviewIo.hpp>
#include <Prism/Transport/ReplayIo.hpp>

namespace
{
    /** @brief 指定预读层下方的测试载体组合。 */
    enum class Layers
    {
        /** @brief 预读层直接包装 TCP 载体。 */
        Direct,

        /** @brief 预读层通过回放层包装 TCP 载体。 */
        Replay
    };

    /** @brief 持有预读层预约测试的执行器和端点。 */
    struct PreviewLeaseFixture final
    {
        /**
         * @brief 创建回环端点和预读层，可选地加入回放层及读取终态。
         * @param Executor 端点和载体使用的执行器。
         * @param Terminal 为 true 时让预读前缀附带 EOF，否则不附带终态。
         * @param Stack 指定预读层下方是否包含回放层。
         */
        PreviewLeaseFixture(Net::any_io_executor Executor, bool Terminal, Layers Stack)
            : Executor_(std::move(Executor))
        {
            Net::ip::tcp::acceptor Acceptor(Executor_, {Net::ip::address_v4::loopback(), 0});
            Net::ip::tcp::socket PeerSocket(Executor_);
            PeerSocket.connect(Acceptor.local_endpoint());
            Leaf_ = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
            Peer_ = std::make_shared<Prism::Transport::Reliable>(std::move(PeerSocket));
            auto Pool = std::make_shared<Prism::Memory::BytePool>();
            Prism::SharedIoCarrier Inner = Leaf_;
            if (Stack == Layers::Replay)
            {
                auto Created = Prism::Transport::ReplayIo::Create(
                    Inner, {Pool->BlockSize(), Prism::Transport::ReplayMode::Owned, Pool});
                if (!Created)
                    throw std::runtime_error("could not create replay carrier");
                Replay_ = std::move(*Created);
                Replay_->Commit();
                Inner = Replay_;
            }
            const std::array<std::byte, 1> Prefix{std::byte{0x39}};
            auto Failure = Prism::Fault::Failure{};
            if (Terminal)
            {
                Failure = Prism::Fault::Failure{Prism::Fault::Code::Eof};
            }
            auto Created = Prism::Transport::PreviewIo::Create(Inner, {Prefix, Pool, Failure});
            if (!Created)
                throw std::runtime_error("could not create preview carrier");
            Preview_ = std::move(*Created);
        }

        /** @brief 驱动测试端点的执行器。 */
        Net::any_io_executor Executor_;

        /** @brief 预读链底部的 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> Leaf_;

        /** @brief 与底层载体连接的对端。 */
        std::shared_ptr<Prism::Transport::Reliable> Peer_;

        /** @brief 可选的回放载体。 */
        std::shared_ptr<Prism::Transport::ReplayIo> Replay_;

        /** @brief 保存预读前缀的顶层载体。 */
        Prism::SharedIoCarrier Preview_;
    };

    /**
     * @brief 验证预读前缀消费、终态和关闭对直接租约升级的影响。
     * @param Fixture 协程持有的预读链和对端。
     * @param Terminal 为 true 时预读前缀带 EOF，否则不带终态。
     * @return 等待结束表示断言已执行；成功取得视图时还等待两端关闭回执。
     */
    auto CheckPreviewUpgrade(std::shared_ptr<PreviewLeaseFixture> Fixture, bool Terminal)
        -> Net::awaitable<void>
    {
        auto Lease = Fixture->Preview_->AcquireRelayStream();
        auto* View = dynamic_cast<Prism::Transport::Detail::TlsDirect*>(Lease.get());
        EXPECT_TRUE(View);
        if (!View)
            co_return;
        EXPECT_TRUE(View->PrepareWriteOnlyLease());
        EXPECT_FALSE(View->TryUpgradeToDuplex());
        std::array<std::byte, 1> Received{};
        const auto Read = co_await Fixture->Preview_->ReadSome(Received);
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_EQ(Received[0], std::byte{0x39});
        auto ExpectedCode = Prism::Fault::Code::Success;
        if (Terminal)
        {
            ExpectedCode = Prism::Fault::Code::Eof;
        }
        EXPECT_EQ(Read.Failure.Code, ExpectedCode);
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        const bool Upgraded = View->TryUpgradeToDuplex();
        EXPECT_EQ(Upgraded, !Terminal);
        if (Upgraded)
        {
            EXPECT_TRUE(View->IsDuplexValid());
            EXPECT_TRUE(Fixture->Leaf_->NativeSocket().non_blocking());
            EXPECT_TRUE(Fixture->Preview_->Close().has_value());
            EXPECT_TRUE((co_await Fixture->Preview_->AwaitCloseDispatch()).has_value());
            EXPECT_FALSE(View->IsDuplexValid());
        }
        Lease.reset();
        const auto PreviewClose = co_await Prism::Testing::CloseFixture(Fixture->Preview_);
        Prism::Testing::ExpectFixtureCloseReceipt(PreviewClose);
        const auto PeerClose = co_await Prism::Testing::CloseFixture(Fixture->Peer_);
        Prism::Testing::ExpectFixtureCloseReceipt(PeerClose);
    }

    /**
     * @brief 运行预读层直接租约升级场景。
     * @param Terminal 为 true 时注入预读 EOF，否则使用正常前缀。
     */
    auto RunPreviewUpgrade(bool Terminal)
        -> void
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        auto Fixture = std::make_shared<PreviewLeaseFixture>(Executor, Terminal, Layers::Direct);
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, CheckPreviewUpgrade(Fixture, Terminal),
                      [&Error, &Done](std::exception_ptr Value)
                      {
                          Error = Value;
                          Done = true;
                      });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error)
            std::rethrow_exception(Error);
    }

    /**
     * @brief 等待预读链和对端的关闭回执。
     * @param Fixture 借用的夹具句柄，引用须保持有效直至任务完成。
     * @return 等待结束表示两端关闭回执已检查。
     */
    auto ClosePinnedFixture(const std::shared_ptr<PreviewLeaseFixture>& Fixture)
        -> Net::awaitable<void>
    {
        const auto PreviewClose = co_await Prism::Testing::CloseFixture(Fixture->Preview_);
        Prism::Testing::ExpectFixtureCloseReceipt(PreviewClose);
        const auto PeerClose = co_await Prism::Testing::CloseFixture(Fixture->Peer_);
        Prism::Testing::ExpectFixtureCloseReceipt(PeerClose);
    }

    /**
     * @brief 验证预读、回放和 TCP 三层升级后持有预约，释放后均可排空。
     * @param Fixture 协程持有的三层预读链和对端。
     * @return 等待结束表示断言及预读链、对端的关闭回执检查已完成。
     */
    auto CheckUpgradePins(std::shared_ptr<PreviewLeaseFixture> Fixture)
        -> Net::awaitable<void>
    {
        auto Lease = Fixture->Preview_->AcquireRelayStream();
        auto* View = dynamic_cast<Prism::Transport::Detail::TlsDirect*>(Lease.get());
        EXPECT_TRUE(View);
        if (!View)
        {
            Lease.reset();
            co_await ClosePinnedFixture(Fixture);
            co_return;
        }
        const auto Prepared = View->PrepareWriteOnlyLease();
        EXPECT_TRUE(Prepared);
        if (!Prepared)
        {
            Lease.reset();
            co_await ClosePinnedFixture(Fixture);
            co_return;
        }
        std::array<std::byte, 1> Prefix{};
        const auto Read = co_await Fixture->Preview_->ReadSome(Prefix);
        EXPECT_EQ(Read.Bytes, 1U);
        EXPECT_EQ(Prefix[0], std::byte{0x39});

        using IoActivity = Prism::Transport::Detail::IoActivity;
        auto PreviewActivity = std::dynamic_pointer_cast<IoActivity>(
            Fixture->Preview_->Prism::IoCarrier::Activity());
        auto ReplayActivity = std::dynamic_pointer_cast<IoActivity>(
            Fixture->Replay_->Prism::IoCarrier::Activity());
        auto LeafActivity = std::dynamic_pointer_cast<IoActivity>(
            Fixture->Leaf_->Prism::IoCarrier::Activity());
        EXPECT_TRUE(PreviewActivity);
        EXPECT_TRUE(ReplayActivity);
        EXPECT_TRUE(LeafActivity);
        if (!PreviewActivity || !ReplayActivity || !LeafActivity)
        {
            Lease.reset();
            co_await ClosePinnedFixture(Fixture);
            co_return;
        }
        EXPECT_TRUE(co_await PreviewActivity->DrainForTransfer());
        EXPECT_TRUE(co_await ReplayActivity->DrainForTransfer());
        EXPECT_TRUE(co_await LeafActivity->DrainForTransfer());
        EXPECT_TRUE(View->TryUpgradeToDuplex());
        co_await Net::post(PreviewActivity->Executor(), Net::use_awaitable);
        co_await Net::post(ReplayActivity->Executor(), Net::use_awaitable);
        co_await Net::post(LeafActivity->Executor(), Net::use_awaitable);
        EXPECT_FALSE(PreviewActivity->IsIdle());
        EXPECT_FALSE(ReplayActivity->IsIdle());
        EXPECT_FALSE(LeafActivity->IsIdle());
        Lease.reset();
        EXPECT_TRUE(co_await PreviewActivity->DrainForTransfer());
        EXPECT_TRUE(co_await ReplayActivity->DrainForTransfer());
        EXPECT_TRUE(co_await LeafActivity->DrainForTransfer());
        EXPECT_TRUE(PreviewActivity->IsIdle());
        EXPECT_TRUE(ReplayActivity->IsIdle());
        EXPECT_TRUE(LeafActivity->IsIdle());
        co_await ClosePinnedFixture(Fixture);
    }

    /** @brief 运行三层载体的租约预约和释放场景。 */
    auto RunPinnedUpgrade()
        -> void
    {
        Net::io_context Context;
        Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
        auto Fixture = std::make_shared<PreviewLeaseFixture>(Executor, false, Layers::Replay);
        std::exception_ptr Error;
        bool Done = false;
        Net::co_spawn(Executor, CheckUpgradePins(Fixture),
                      [&Error, &Done](std::exception_ptr Value)
                      {
                          Error = Value;
                          Done = true;
                      });
        Context.run();
        EXPECT_TRUE(Done);
        if (Error)
            std::rethrow_exception(Error);
    }

}

/** @brief 验证消费预读前缀后可升级，关闭后租约失效。 */
TEST(TlsDuplexLease, PreviewRequiresConsumedPrefixAndRevokesOnClose)
{
    RunPreviewUpgrade(false);
}

/** @brief 验证预读层保留 EOF 时不能升级租约。 */
TEST(TlsDuplexLease, PreviewStickyTerminalNeverUpgrades)
{
    RunPreviewUpgrade(true);
}

/** @brief 验证升级租约在释放前保留每层预约。 */
TEST(TlsDuplexLease, UpgradeRetainsEachLayerReservationUntilLeaseRelease)
{
    RunPinnedUpgrade();
}

namespace
{
    /**
     * @brief 从数据面读取，直到填满缓冲区或遇到失败。
     * @param Plane 借用的数据面。
     * @param Buffer 借用的目标缓冲区。
     * @return 等待结束后交付累计字节数及失败原因；成功返回零字节时记录 IoError。
     * @note 数据面和缓冲区须保持有效直至异步任务完成。
     */
    auto ReadPlaneFully(Prism::Transport::ByteStream& Plane, std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        std::size_t Total = 0;
        while (Total < Buffer.size())
        {
            const auto Part = co_await Plane.ReadSome(Buffer.subspan(Total));
            Total += Part.Bytes;
            if (Part.Failure.Failed())
                co_return Prism::IoResult{Total, Part.Failure};
            if (Part.Bytes == 0)
                co_return Prism::IoResult{Total, {Prism::Fault::Code::IoError}};
        }
        co_return Prism::IoResult{Total, {}};
    }

    /** @brief 持有预读与 TLS 组合场景的上下文和端点。 */
    struct PreviewTlsFixture final
    {
        /**
         * @brief 创建回环 TCP 端点和用于 TLS 测试的上下文。
         * @param Executor 测试端点使用的执行器。
         */
        explicit PreviewTlsFixture(Net::any_io_executor Executor)
            : Executor_(std::move(Executor)), ServerContext_(Net::ssl::context::tls_server),
              ClientContext_(Net::ssl::context::tls_client)
        {
            const auto Root = std::filesystem::path(PRISM_TEST_REPO_ROOT);
            ServerContext_.use_certificate_chain_file((Root / "cert.pem").string());
            ServerContext_.use_private_key_file((Root / "key.pem").string(), Net::ssl::context::pem);
            ClientContext_.set_verify_mode(Net::ssl::verify_none);
            Net::ip::tcp::acceptor Acceptor(Executor_, {Net::ip::address_v4::loopback(), 0});
            Net::ip::tcp::socket ClientSocket(Executor_);
            ClientSocket.connect(Acceptor.local_endpoint());
            Leaf_ = std::make_shared<Prism::Transport::Reliable>(Acceptor.accept());
            ClientLeaf_ = std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket));
            Client_ = std::make_shared<Prism::Transport::TlsStream>(Prism::Transport::Connector(ClientLeaf_),
                                                                    ClientContext_);
        }

        /** @brief 驱动握手和传输的执行器。 */
        Net::any_io_executor Executor_;

        /** @brief 持有测试证书及私钥的服务端上下文。 */
        Net::ssl::context ServerContext_;

        /** @brief 不校验证书的测试客户端上下文。 */
        Net::ssl::context ClientContext_;

        /** @brief 服务端底部的 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> Leaf_;

        /** @brief 客户端底部的 TCP 载体。 */
        std::shared_ptr<Prism::Transport::Reliable> ClientLeaf_;

        /** @brief 保存预读 ClientHello 前缀的载体。 */
        Prism::SharedIoCarrier Preview_;

        /** @brief 预读载体上创建的服务端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Server_;

        /** @brief 客户端 TLS 流。 */
        std::shared_ptr<Prism::Transport::TlsStream> Client_;
    };

    /**
     * @brief 检查预读 ClientHello 的握手、直接数据面和双向传输。
     * @param Fixture 协程持有的 TLS 上下文、载体和流。
     * @return 等待结束表示传输断言及关闭、排空检查完成；握手或读取失败时抛出异常。
     */
    auto CheckPreviewTlsTransfer(std::shared_ptr<PreviewTlsFixture> Fixture)
        -> Net::awaitable<void>
    {
        Net::experimental::channel<Net::any_io_executor, void(boost::system::error_code, bool)> HandshakeDone(
            Fixture->Executor_, 1);
        Net::co_spawn(Fixture->Executor_,
                      Fixture->Client_->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable),
                      [&HandshakeDone](std::exception_ptr Error)
                      { EXPECT_TRUE(HandshakeDone.try_send(boost::system::error_code{}, !Error)); });
        std::array<std::byte, 4096> Prefix{};
        const auto Read = co_await Fixture->Leaf_->ReadSome(Prefix);
        if (Read.Failure.Failed() || Read.Bytes == 0)
            throw std::runtime_error("client hello preread failed");
        auto Pool = std::make_shared<Prism::Memory::BytePool>();
        auto Created = Prism::Transport::PreviewIo::Create(
            Fixture->Leaf_, {std::span<const std::byte>(Prefix).first(Read.Bytes), Pool, {}});
        if (!Created)
            throw std::runtime_error("could not create handshake preview");
        Fixture->Preview_ = std::move(*Created);
        Fixture->Server_ = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(Fixture->Preview_), Fixture->ServerContext_);
        co_await Fixture->Server_->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable);
        EXPECT_TRUE(co_await HandshakeDone.async_receive(Net::use_awaitable));
        co_await Net::post(Fixture->Executor_, Net::use_awaitable);
        auto Plane = co_await Prism::Transport::Detail::TlsAct::Activate(Fixture->Server_,
                                                                                          Fixture->Leaf_);
        EXPECT_TRUE(Plane) << "consumed preview should retain the TLS fast path";
        if (Plane)
        {
            const std::array<std::byte, 4> Payload{std::byte{0x11}, std::byte{0x22}, std::byte{0x33},
                                                   std::byte{0x44}};
            std::array<std::byte, 4> Received{};
            const auto [Sent, ReceivedByPlane] =
                co_await (Fixture->Client_->async_write_some(Net::buffer(Payload), Net::use_awaitable) &&
                          Plane->ReadSome(Received));
            EXPECT_EQ(Sent, Payload.size());
            EXPECT_EQ(ReceivedByPlane.Bytes, Payload.size());
            EXPECT_FALSE(ReceivedByPlane.Failure.Failed());
            EXPECT_EQ(Received, Payload);
            Received.fill(std::byte{});
            const auto [SentByPlane, ReceivedByClient] =
                co_await (Plane->WriteSome(Payload) &&
                          Fixture->Client_->async_read_some(Net::buffer(Received), Net::use_awaitable));
            EXPECT_EQ(SentByPlane.Bytes, Payload.size());
            EXPECT_FALSE(SentByPlane.Failure.Failed());
            EXPECT_EQ(ReceivedByClient, Payload.size());
            EXPECT_EQ(Received, Payload);
            std::vector<std::byte> Bulk(256U * 1024U);
            for (std::size_t Index = 0; Index < Bulk.size(); ++Index)
                Bulk[Index] = std::byte{static_cast<unsigned char>(Index % 251U)};
            std::vector<std::byte> BulkReceived(Bulk.size());
            const auto [BulkSent, BulkRead] =
                co_await (Net::async_write(*Fixture->Client_, Net::buffer(Bulk), Net::use_awaitable) &&
                          ReadPlaneFully(*Plane, BulkReceived));
            EXPECT_EQ(BulkSent, Bulk.size());
            EXPECT_EQ(BulkRead.Bytes, Bulk.size());
            EXPECT_FALSE(BulkRead.Failure.Failed());
            EXPECT_EQ(BulkReceived, Bulk);
            std::fill(BulkReceived.begin(), BulkReceived.end(), std::byte{});
            const auto [BulkWritten, ClientRead] =
                co_await (Plane->WriteSome(Bulk) &&
                          Net::async_read(*Fixture->Client_, Net::buffer(BulkReceived), Net::use_awaitable));
            EXPECT_EQ(BulkWritten.Bytes, Bulk.size());
            EXPECT_FALSE(BulkWritten.Failure.Failed());
            EXPECT_EQ(ClientRead, Bulk.size());
            EXPECT_EQ(BulkReceived, Bulk);
            EXPECT_TRUE(Fixture->Preview_->Close().has_value());
            EXPECT_TRUE((co_await Fixture->Preview_->AwaitCloseDispatch()).has_value());
            const auto ClosedRead = co_await Plane->ReadSome(Received);
            EXPECT_EQ(ClosedRead.Bytes, 0U);
            EXPECT_EQ(ClosedRead.Failure.Code, Prism::Fault::Code::Canceled);
            const auto ClosedWrite = co_await Plane->WriteSome(Payload);
            EXPECT_EQ(ClosedWrite.Bytes, 0U);
            EXPECT_EQ(ClosedWrite.Failure.Code, Prism::Fault::Code::Canceled);
            Plane.reset();
        }
        const auto ServerClose = co_await Prism::Testing::CloseFixture(Fixture->Preview_);
        const auto ClientClose = co_await Prism::Testing::CloseFixture(Fixture->ClientLeaf_);
        Prism::Testing::ExpectFixtureCloseReceipt(ServerClose);
        Prism::Testing::ExpectFixtureCloseReceipt(ClientClose);
        EXPECT_TRUE((co_await Fixture->Server_->Activity()->Drain()).has_value());
        EXPECT_TRUE((co_await Fixture->Client_->Activity()->Drain()).has_value());
    }
}

/** @brief 验证真实 TLS 预读握手与双向数据传输。 */
TEST(TlsDuplexLease, RealTlsPreviewHandshakeAndBidirectionalTransfer)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    auto Fixture = std::make_shared<PreviewTlsFixture>(Executor);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckPreviewTlsTransfer(Fixture),
                  [&Error, &Done](std::exception_ptr Value)
                  {
                      Error = Value;
                      Done = true;
                  });
    Context.run();
    EXPECT_TRUE(Done);
    if (Error)
        std::rethrow_exception(Error);
}

/** @brief 验证空闲 TLS 数据面不内嵌大型写入缓冲。 */
TEST(TlsDuplexLease, IdleDataPlaneDoesNotEmbedLargeWriteStorage)
{
    EXPECT_LT(sizeof(Prism::Transport::Detail::TlsPlane), 16U * 1024U);
}

#ifdef _WIN32
namespace
{
    /** @brief Windows 工作集查询函数指针。 */
    using PageQuery = BOOL(WINAPI*)(HANDLE, PVOID, DWORD);

    /** @brief 交付直接读取启动状态的测试通道。 */
    using StartedChannel =
        Net::experimental::channel<Net::any_io_executor, void(boost::system::error_code, bool)>;

    /**
     * @brief 查询给定缓冲区中驻留在工作集的页面数。
     * @param Memory 页对齐的缓冲区起始地址。
     * @param Size 待查询范围的字节数。
     * @return 驻留页面数；系统查询失败时抛出异常。
     */
    [[nodiscard]] auto ResidentPages(void* Memory, std::size_t Size)
        -> std::size_t
    {
        SYSTEM_INFO Info{};
        ::GetSystemInfo(&Info);
        const auto Count = (Size + Info.dwPageSize - 1U) / Info.dwPageSize;
        std::vector<PSAPI_WORKING_SET_EX_INFORMATION> Pages(Count);
        for (std::size_t Index = 0; Index < Count; ++Index)
            Pages[Index].VirtualAddress = static_cast<std::byte*>(Memory) + Index * Info.dwPageSize;
        const auto Query = reinterpret_cast<PageQuery>(
            ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "K32QueryWorkingSetEx"));
        if (!Query ||
            !Query(::GetCurrentProcess(), Pages.data(), static_cast<DWORD>(Pages.size() * sizeof(Pages[0]))))
            throw std::runtime_error("working set query failed");
        return static_cast<std::size_t>(std::count_if(Pages.begin(), Pages.end(), [](const auto& Page)
                                                      { return Page.VirtualAttributes.Valid != 0; }));
    }

    /**
     * @brief 发出开始信号后等待一次直接 TCP 读取。
     * @param Stream 借用的 TCP 数据流。
     * @param Buffer 借用的读取缓冲区。
     * @param Started 用于发送开始信号的借用通道。
     * @return 等待读取后交付结果；发送信号失败时抛出异常。
     * @note 这些借用对象须保持有效直至异步任务完成。
     */
    [[nodiscard]] auto PendingDirectRead(Prism::Transport::TcpStream& Stream, std::span<std::byte> Buffer,
                                         StartedChannel& Started)
        -> Net::awaitable<Prism::IoResult>
    {
        if (!Started.try_send(boost::system::error_code{}, true))
            throw std::runtime_error("read start signal failed");
        co_return co_await Stream.ReadSomeDirect(Buffer);
    }

    /**
     * @brief 验证等待直接读取时缓冲未驻留，并检查对端发送后的读取结果。
     * @param Stream 借用的 TCP 数据流，须保持有效直至任务完成。
     * @param Peer 借用的对端套接字，须保持有效直至任务完成。
     * @param Buffer 借用的读取缓冲，须保持有效直至任务完成。
     * @return 等待结束表示驻留与读取结果断言已完成；异步操作失败时可能抛出异常。
     */
    auto CheckPendingReadResidency(Prism::Transport::TcpStream& Stream, Net::ip::tcp::socket& Peer,
                                   std::span<std::byte> Buffer)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        StartedChannel Started(Executor, 1);
        ResultChannel Done(Executor, 1);
        std::exception_ptr ReadError;
        Net::co_spawn(Executor, PendingDirectRead(Stream, Buffer, Started),
                      [&Done, &ReadError](std::exception_ptr Error, Prism::IoResult Result)
                      {
                          ReadError = Error;
                          EXPECT_TRUE(Done.try_send(boost::system::error_code{}, Result));
                      });
        EXPECT_TRUE(co_await Started.async_receive(Net::use_awaitable));
        co_await Net::post(Executor, Net::use_awaitable);
        EXPECT_EQ(ResidentPages(Buffer.data(), Buffer.size()), 0U)
            << "an idle direct TCP read must not pin the user buffer";
        const std::array<std::byte, 1> Payload{std::byte{0x5a}};
        EXPECT_EQ(co_await Net::async_write(Peer, Net::buffer(Payload), Net::use_awaitable), 1U);
        const auto Result = co_await Done.async_receive(Net::use_awaitable);
        EXPECT_FALSE(ReadError);
        EXPECT_EQ(Result.Bytes, 1U);
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Buffer[0], Payload[0]);
    }
}

/** @brief 验证等待直接 TCP 读取不会使空闲缓冲驻留。 */
TEST(TlsDataPlaneTakeover, PendingDirectTcpReadDoesNotPinBuffer)
{
    Net::io_context Context;
    Net::any_io_executor Executor = Net::make_strand(Net::any_io_executor(Context.get_executor()));
    Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
    Net::ip::tcp::socket Peer(Executor);
    Peer.connect(Acceptor.local_endpoint());
    Prism::Transport::TcpStream Stream({.Socket = Acceptor.accept()});
    constexpr std::size_t Size = 64U * 1024U;
    void* Memory = ::VirtualAlloc(nullptr, Size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ASSERT_NE(Memory, nullptr);
    EXPECT_EQ(ResidentPages(Memory, Size), 0U);
    std::exception_ptr Error;
    bool Done = false;
    Net::co_spawn(Executor, CheckPendingReadResidency(Stream, Peer, {static_cast<std::byte*>(Memory), Size}),
                  [&Error, &Done](std::exception_ptr Value)
                  {
                      Error = Value;
                      Done = true;
                  });
    Context.run();
    EXPECT_TRUE(Done);
    EXPECT_TRUE(::VirtualFree(Memory, 0, MEM_RELEASE));
    if (Error)
        std::rethrow_exception(Error);
}
#endif
