/** @file ReuseTest.cpp @brief 验证认证失败和分离头加密上下文复用。 */
#include <Prism/Protocols/Shadowsocks2022/Detail/GateSess.hpp>
#include <Prism/Protocols/Shadowsocks2022/RespCodec.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/evp.h>

#include "GateFix.hpp"

namespace Prism::Testing::Shadowsocks2022Gateway
{
    /**
     * @brief 接收一个数据报并检查其长度。
     * @param[in,out] Socket 待读取的套接字，须活到等待结束。
     * @return 等待接收和长度断言结束。
     */
    auto ReceiveOne(Udp::socket& Socket)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 2048> Bytes{};
        Udp::endpoint Source;
        const auto Size = co_await Socket.async_receive_from(Net::buffer(Bytes), Source, Net::use_awaitable);
        EXPECT_EQ(Size, std::string_view{"account-linked-raw-udp"}.size());
    }

    /**
     * @brief 提交包含篡改报文的批次，并核对正常报文的转发。
     * @param[in,out] F 网关夹具，须活到等待结束。
     * @param Associations 共享持有的发送观察器。
     * @param Header 为 true 时篡改首字节，否则篡改末字节。
     * @return 等待接收、断言以及绑定关闭排空结束。
     */
    auto ExerciseTamperedBatch(GateFix& F, std::shared_ptr<ObservedAssociationFactory> Associations,
        bool Header)
        -> Net::awaitable<void>
    {
        auto First = F.Packet(F.Key, 0);
        auto Bad = F.Packet(F.Key, 1);
        auto Last = F.Packet(F.Key, 2);
        if (Header)
            Bad.Payload.front() ^= std::byte{1};
        else
            Bad.Payload.back() ^= std::byte{1};
        EXPECT_TRUE(F.Gateway->Matches({First.Payload, First.Peer, First.Sequence}));
        EXPECT_FALSE(F.Gateway->Matches({Bad.Payload, Bad.Peer, Bad.Sequence}));
        std::vector<Prism::Contract::DatagramPacket> Batch;
        Batch.push_back(std::move(First));
        Batch.push_back(std::move(Bad));
        Batch.push_back(std::move(Last));
        EXPECT_EQ(F.Gateway->Consume(Batch), 3U);
        co_await ReceiveOne(F.Echo);
        co_await ReceiveOne(F.Echo);
        EXPECT_EQ(Associations->State()->Sends.load(), 2U);
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    /**
     * @brief 限时运行篡改批次场景。
     * @param[in,out] F 网关夹具，须活到等待结束。
     * @param Associations 共享持有的发送观察器。
     * @param Header 为 true 时篡改首字节，否则篡改末字节。
     * @return 等待场景或看门狗结束；看门狗到期时请求关闭并等待排空。
     */
    auto RunTamperedBatch(GateFix& F, std::shared_ptr<ObservedAssociationFactory> Associations, bool Header)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Watchdog(F.Io);
        Watchdog.expires_after(std::chrono::seconds(2));
        const auto Result = co_await (ExerciseTamperedBatch(F, std::move(Associations), Header) ||
            Watchdog.async_wait(Net::use_awaitable));
        if (Result.index() == 1U)
        {
            ADD_FAILURE() << "tampered batch watchdog expired";
            F.Binding->Close();
            EXPECT_TRUE(co_await F.Binding->Drain());
        }
    }

    TEST(Ss2022CryptoReuse, TamperedSeparateHeaderCannotPassMatchOrGateway)
    {
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        GateFix F({.Associations = Associations});
        F.Run(RunTamperedBatch(F, Associations, true));
    }

    TEST(Ss2022CryptoReuse, TamperedBodyCannotPassMatchOrGateway)
    {
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        GateFix F({.Associations = Associations});
        F.Run(RunTamperedBatch(F, Associations, false));
    }

    TEST(Ss2022CryptoReuse, ReplyHeaderInitializesOncePerSession)
    {
        Ss::GateState::Session First;
        Ss::GateState::Session Second;
        std::array<std::uint8_t, 16> Key{};
        std::size_t Initializations = 0;
        auto Initialize = [&Initializations](EVP_CIPHER_CTX* Context, std::span<const std::uint8_t> Material)
        {
            ++Initializations;
            return EVP_EncryptInit_ex(Context, EVP_aes_128_ecb(), nullptr, Material.data(), nullptr) == 1;
        };
        ASSERT_TRUE(Ss::Detail::EnsureReplyHeaderCipher(First, Key, Initialize));
        std::array<std::uint8_t, 16> Plain{};
        std::array<std::uint8_t, 16> Output{};
        int Bytes = 0;
        ASSERT_EQ(EVP_EncryptUpdate(First.ReplyHeaderCipher.get(), Output.data(), &Bytes, Plain.data(),
                      Plain.size()),
            1);
        ASSERT_EQ(Bytes, 16);
        EXPECT_EQ(Ss::detail::CryptSeparate(Key, Plain, true), Output);
        ASSERT_TRUE(Ss::Detail::EnsureReplyHeaderCipher(First, Key, Initialize));
        Plain[15] = 1;
        ASSERT_EQ(EVP_EncryptUpdate(First.ReplyHeaderCipher.get(), Output.data(), &Bytes, Plain.data(),
                      Plain.size()),
            1);
        ASSERT_EQ(Bytes, 16);
        EXPECT_EQ(Ss::detail::CryptSeparate(Key, Plain, true), Output);
        EXPECT_EQ(Initializations, 1U);
        Key.fill(0x71U);
        ASSERT_TRUE(Ss::Detail::EnsureReplyHeaderCipher(Second, Key, Initialize));
        EXPECT_EQ(Initializations, 2U);
    }
} // namespace Prism::Testing::Shadowsocks2022Gateway
