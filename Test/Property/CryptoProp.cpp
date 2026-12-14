/**
 * @file CryptoProp.cpp
 * @brief 密码学、防重放、Reality 时间窗与 WebSocket 掩码属性测试。
 */
#include <Prism/Infra/Crypto/AeadContext.hpp>
#include <Prism/Infra/Crypto/ReplayFilter.hpp>
#include <Prism/Protocols/Reality/Crypto/KeyMaterial.hpp>
#include <Prism/Protocols/Reality/Crypto/SessionId.hpp>
#include <Prism/Protocols/WebSocket/Frame/Valid.hpp>
#include <Prism/Protocols/WebSocket/Framing.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    using Prism::Crypto::AeadCipher;
    using Prism::Crypto::AeadContext;
    using Prism::Crypto::OpenInput;
    using Prism::Crypto::ReplayFilter;
    using Prism::Crypto::SealInput;
    using Prism::Fault::Code;

    template <typename Engine>
    auto FillRandomBytes(Engine& Rng, std::span<std::uint8_t> Out)
        -> void
    {
        for (auto& Byte : Out)
        {
            Byte = static_cast<std::uint8_t>(Rng() & 0xFFU);
        }
    }

    auto KeyLengthOf(const AeadCipher Cipher) noexcept
        -> std::size_t
    {
        if (Cipher == AeadCipher::Aes128Gcm)
        {
            return 16U;
        }
        return 32U;
    }

    auto NonceLengthOf(const AeadCipher Cipher) noexcept
        -> std::size_t
    {
        if (Cipher == AeadCipher::Xchacha20Poly1305)
        {
            return 24U;
        }
        return 12U;
    }

    TEST(CryptoPropertyTest, AeadRoundTripTamperAndMoveAcrossAllCiphers)
    {
        std::mt19937_64 Rng(0xC0FFEE01ULL);
        const std::array<AeadCipher, 4> Ciphers = {
            AeadCipher::Aes128Gcm,
            AeadCipher::Aes256Gcm,
            AeadCipher::Chacha20Poly1305,
            AeadCipher::Xchacha20Poly1305,
        };

        for (const auto Cipher : Ciphers)
        {
            std::vector<std::uint8_t> Key(KeyLengthOf(Cipher));
            FillRandomBytes(Rng, Key);
            AeadContext Sealer(Cipher, Key);
            AeadContext Opener(Cipher, Key);

            for (int Round = 0; Round < 60; ++Round)
            {
                const auto PlainLen = static_cast<std::size_t>(Rng() % 1025U);
                const auto AadLen = static_cast<std::size_t>(Rng() % 65U);
                std::vector<std::uint8_t> Plain(PlainLen);
                std::vector<std::uint8_t> Aad(AadLen);
                FillRandomBytes(Rng, Plain);
                FillRandomBytes(Rng, Aad);

                std::vector<std::uint8_t> Ciphertext(PlainLen + 16U);
                ASSERT_EQ(Sealer.Seal(Ciphertext, Plain, Aad), Code::Success);

                // 单比特篡改必须被拒绝且不能推进 Opener Nonce
                std::vector<std::uint8_t> Tampered = Ciphertext;
                const auto FlipIndex = static_cast<std::size_t>(Rng() % Tampered.size());
                Tampered[FlipIndex] ^= static_cast<std::uint8_t>(1U << (Rng() % 8U));
                std::vector<std::uint8_t> Out(PlainLen);
                EXPECT_EQ(Opener.Open(Out, Tampered, Aad), Code::CryptoError);

                // 截断密文必须被拒绝
                if (Ciphertext.size() > 1U)
                {
                    EXPECT_EQ(Opener.Open(Out, std::span(Ciphertext).first(15U), Aad), Code::CryptoError);
                }

                // 合法密文必须无损还原，且同 Nonce 重放失败
                ASSERT_EQ(Opener.Open(Out, Ciphertext, Aad), Code::Success);
                EXPECT_EQ(Out, Plain);
                EXPECT_EQ(Opener.Open(Out, Ciphertext, Aad), Code::CryptoError);

                // 显式 Nonce 模式不干扰内部自动 Nonce 序列
                std::vector<std::uint8_t> ExplicitNonce(NonceLengthOf(Cipher));
                FillRandomBytes(Rng, ExplicitNonce);
                std::vector<std::uint8_t> ExplicitCt(PlainLen + 16U);
                ASSERT_EQ(Sealer.Seal(SealInput{ExplicitCt, Plain, ExplicitNonce, Aad}), Code::Success);
                std::vector<std::uint8_t> ExplicitOut(PlainLen);
                ASSERT_EQ(Opener.Open(OpenInput{ExplicitOut, ExplicitCt, ExplicitNonce, Aad}), Code::Success);
                EXPECT_EQ(ExplicitOut, Plain);
            }

            // 移出后的上下文必须拒绝任何加解密
            AeadContext Moved(std::move(Sealer));
            std::array<std::uint8_t, 8> Sample{};
            std::array<std::uint8_t, 24> Sealed{};
            EXPECT_EQ(Sealer.Seal(Sealed, Sample), Code::CryptoError);
            EXPECT_EQ(Moved.Seal(Sealed, Sample), Code::Success);
        }
    }

    TEST(CryptoPropertyTest, ReplayFilterTwoGenRotationAndConcurrency)
    {
        ReplayFilter Filter;
        std::mt19937_64 Rng(0xAE11A402ULL);
        constexpr std::int64_t Window = 60;
        constexpr std::int64_t BaseTime = 1700000000;

        std::vector<std::array<std::uint8_t, 16>> Tokens(256);
        for (auto& Token : Tokens)
        {
            FillRandomBytes(Rng, Token);
            EXPECT_TRUE(Filter.CheckAndInsert(Token, BaseTime, Window));
            EXPECT_FALSE(Filter.CheckAndInsert(Token, BaseTime + 10, Window));
        }

        // 跨入下一代窗口时旧令牌仍位于 Previous 中，必须拒绝重放
        for (const auto& Token : Tokens)
        {
            EXPECT_FALSE(Filter.CheckAndInsert(Token, BaseTime + Window, Window));
        }

        // 连续两次时间窗轮转后，初始代令牌退出 Previous 允许重新使用
        for (const auto& Token : Tokens)
        {
            EXPECT_TRUE(Filter.CheckAndInsert(Token, BaseTime + Window * 2, Window));
            EXPECT_FALSE(Filter.CheckAndInsert(Token, BaseTime + Window * 2 + 5, Window));
        }

        // 多线程并发插入互异令牌：每条唯一令牌恰被接受一次，重放全部拒绝
        ReplayFilter ConcurrentFilter;
        constexpr int ThreadCount = 4;
        constexpr int PerThread = 200;
        std::atomic<int> Accepted{0};
        std::atomic<int> RejectedDup{0};
        std::vector<std::thread> Threads;
        Threads.reserve(ThreadCount);
        for (int Tid = 0; Tid < ThreadCount; ++Tid)
        {
            Threads.emplace_back(
                [&, Tid]()
                {
                    for (int Idx = 0; Idx < PerThread; ++Idx)
                    {
                        std::array<std::uint8_t, 16> Token{};
                        Token[0] = static_cast<std::uint8_t>(Idx & 0xFFU);
                        Token[1] = static_cast<std::uint8_t>((Idx >> 8) & 0xFFU);
                        Token[2] = static_cast<std::uint8_t>(Tid);
                        if (ConcurrentFilter.CheckAndInsert(Token, BaseTime, Window))
                        {
                            Accepted.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (!ConcurrentFilter.CheckAndInsert(Token, BaseTime, Window))
                        {
                            RejectedDup.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                });
        }
        for (auto& Worker : Threads)
        {
            Worker.join();
        }
        EXPECT_EQ(Accepted.load(), ThreadCount * PerThread);
        EXPECT_EQ(RejectedDup.load(), ThreadCount * PerThread);
    }

    TEST(CryptoPropertyTest, RealitySessionIdTimestampWindowAndAadIntegrity)
    {
        namespace Reality = Prism::Reality;
        namespace Detail = Prism::Reality::Detail;
        std::mt19937_64 Rng(0xBEA11703ULL);

        std::array<std::uint8_t, Reality::KeyLen> ServerPriv{};
        std::array<std::uint8_t, Reality::KeyLen> ServerPub{};
        ASSERT_FALSE(Detail::GenerateKeypair(ServerPriv, ServerPub));

        std::array<std::uint8_t, Reality::KeyLen> ClientPriv{};
        std::array<std::uint8_t, Reality::KeyLen> ClientPub{};
        ASSERT_FALSE(Detail::GenerateKeypair(ClientPriv, ClientPub));

        std::array<std::uint8_t, Reality::KeyLen> Shared{};
        ASSERT_FALSE(Detail::X25519Shared(ClientPriv, ServerPub, Shared));

        std::array<std::uint8_t, Reality::MaxShortIdLen> ShortId{};
        ASSERT_FALSE(Detail::ParseShortId("0123456789abcdef", ShortId));

        Reality::PreparedConfig Config;
        Config.PrivateKey = ServerPriv;
        Config.ServerNames = {"example.com"};
        Config.ShortIds = {ShortId};
        EXPECT_EQ(Config.MaxTimeDiffSeconds, 120U);

        const auto NowSeconds = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());

        auto MakeRequest = [&](const std::uint64_t Timestamp,
                               const std::array<std::uint8_t, Reality::MaxShortIdLen>& IdValue,
                               std::vector<std::uint8_t>& HelloBuf,
                               std::array<std::uint8_t, 32>& RandomBuf,
                               std::array<std::uint8_t, Reality::SessionIdAuthLen>& SealedId)
            -> Reality::PreparedRequest
        {
            FillRandomBytes(Rng, RandomBuf);
            HelloBuf.resize(128U + (Rng() % 256U));
            FillRandomBytes(Rng, HelloBuf);
            std::array<std::uint8_t, Reality::KeyLen> AuthKey{};
            EXPECT_FALSE(Detail::DeriveAuthKey(Shared, RandomBuf, AuthKey));

            std::array<std::uint8_t, 16> Plain{};
            Plain[0] = 0x01;
            Plain[4] = static_cast<std::uint8_t>((Timestamp >> 24) & 0xFFU);
            Plain[5] = static_cast<std::uint8_t>((Timestamp >> 16) & 0xFFU);
            Plain[6] = static_cast<std::uint8_t>((Timestamp >> 8) & 0xFFU);
            Plain[7] = static_cast<std::uint8_t>(Timestamp & 0xFFU);
            std::copy(IdValue.begin(), IdValue.end(), Plain.begin() + 8);
            EXPECT_FALSE(Detail::SealSessionId(Detail::SessionIdSealInput{AuthKey, RandomBuf, Plain, HelloBuf},
                SealedId));

            Reality::PreparedRequest Request;
            Request.Config = Config;
            Request.ServerName = "example.com";
            Request.Random = RandomBuf;
            Request.SessionId = SealedId;
            Request.X25519Key = ClientPub;
            Request.RawMessage = HelloBuf;
            return Request;
        };

        for (int Round = 0; Round < 40; ++Round)
        {
            std::vector<std::uint8_t> Hello;
            std::array<std::uint8_t, 32> Random{};
            std::array<std::uint8_t, Reality::SessionIdAuthLen> Sealed{};
            const auto Delta = static_cast<std::int64_t>(Rng() % 110U) - 55;
            const auto ValidTime = static_cast<std::uint64_t>(static_cast<std::int64_t>(NowSeconds) + Delta);
            auto OkReq = MakeRequest(ValidTime, ShortId, Hello, Random, Sealed);
            const auto OkRes = Detail::AuthenticateClient(OkReq);
            ASSERT_TRUE(OkRes.has_value());

            // 篡改 ClientHello 非 SessionId 区域必须导致 AAD 校验失败
            Hello[10] ^= 0x01U;
            const auto TamperRes = Detail::AuthenticateClient(OkReq);
            ASSERT_FALSE(TamperRes.has_value());
            EXPECT_EQ(TamperRes.error().Code, Code::Unauth);
        }

        // CE-3 反例回归：过去和未来超出 MaxTimeDiffSeconds 的时间戳必须拒绝
        const std::array<std::uint64_t, 4> StaleTimes = {
            NowSeconds - 121U,
            NowSeconds - 3600U,
            NowSeconds + 121U,
            NowSeconds + 3600U,
        };
        for (const auto BadTime : StaleTimes)
        {
            std::vector<std::uint8_t> Hello;
            std::array<std::uint8_t, 32> Random{};
            std::array<std::uint8_t, Reality::SessionIdAuthLen> Sealed{};
            const auto BadReq = MakeRequest(BadTime, ShortId, Hello, Random, Sealed);
            const auto Res = Detail::AuthenticateClient(BadReq);
            ASSERT_FALSE(Res.has_value());
            EXPECT_EQ(Res.error().Code, Code::Unauth);
        }
    }

    TEST(CryptoPropertyTest, WebSocketAcceptAndMaskInvolution)
    {
        namespace Ws = Prism::Ws::Detail;
        EXPECT_EQ(Ws::ComputeAccept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

        std::mt19937_64 Rng(0x1E550C04ULL);
        for (int Round = 0; Round < 120; ++Round)
        {
            const auto Length = static_cast<std::size_t>(Rng() % 4097U);
            std::vector<std::byte> Original(Length);
            for (auto& Byte : Original)
            {
                Byte = static_cast<std::byte>(Rng() & 0xFFU);
            }
            std::array<std::uint8_t, Ws::MaskLen> Mask{};
            FillRandomBytes(Rng, Mask);

            std::vector<std::byte> Masked = Original;
            Ws::ApplyMask(Masked, Mask);
            Ws::ApplyMask(Masked, Mask);
            EXPECT_EQ(Masked, Original);

            // 分相位复制掩码必须与整段原地掩码逐字节一致
            std::vector<std::byte> SplitMasked(Length);
            std::size_t Offset = 0;
            while (Offset < Length)
            {
                const auto Step = (std::min)(Length - Offset, static_cast<std::size_t>(1U + (Rng() % 64U)));
                Ws::ApplyMaskCopy(Ws::MaskCopyInput{
                    std::span(SplitMasked).subspan(Offset, Step),
                    std::span<const std::byte>(Original).subspan(Offset, Step),
                    Mask,
                    Offset});
                Offset += Step;
            }
            Ws::ApplyMask(SplitMasked, Mask);
            EXPECT_EQ(SplitMasked, Original);
        }
    }

    TEST(CryptoPropertyTest, ReplayFilter64ShardConcurrentUniquenessAndRotation)
    {
        // Wave 16 属性回归：64 分片并发去重、跨线程重放必拒与时间窗轮转复用
        ReplayFilter Filter;
        constexpr int ThreadCount = 8;
        constexpr int TokensPerThread = 256;
        std::atomic<int> FirstAccepts{0};
        std::atomic<int> ReplayRejects{0};
        std::vector<std::array<std::uint8_t, 16>> AllTokens(
            static_cast<std::size_t>(ThreadCount * TokensPerThread));
        for (int T = 0; T < ThreadCount; ++T)
        {
            for (int I = 0; I < TokensPerThread; ++I)
            {
                auto& Tok = AllTokens[static_cast<std::size_t>(T * TokensPerThread + I)];
                Tok.fill(0U);
                Tok[0] = static_cast<std::uint8_t>((T * 13 + I) & 0xFF);
                Tok[1] = static_cast<std::uint8_t>(T);
                Tok[2] = static_cast<std::uint8_t>(I & 0xFF);
                Tok[3] = static_cast<std::uint8_t>((I >> 8) & 0xFF);
            }
        }
        std::vector<std::thread> Threads;
        Threads.reserve(ThreadCount);
        for (int T = 0; T < ThreadCount; ++T)
        {
            Threads.emplace_back(
                [&, T]()
                {
                    for (int I = 0; I < TokensPerThread; ++I)
                    {
                        const auto& Tok = AllTokens[static_cast<std::size_t>(T * TokensPerThread + I)];
                        if (Filter.CheckAndInsert(Tok, 1000, 60))
                            FirstAccepts.fetch_add(1, std::memory_order_relaxed);
                        if (!Filter.CheckAndInsert(Tok, 1000, 60))
                            ReplayRejects.fetch_add(1, std::memory_order_relaxed);
                    }
                });
        }
        for (auto& W : Threads)
            W.join();
        EXPECT_EQ(FirstAccepts.load(), ThreadCount * TokensPerThread);
        EXPECT_EQ(ReplayRejects.load(), ThreadCount * TokensPerThread);
        // 跨越 2 个完整时间窗轮转后，旧令牌离开 Previous 代次可重新接纳。
        EXPECT_FALSE(Filter.CheckAndInsert(AllTokens[0], 1065, 60));
        EXPECT_TRUE(Filter.CheckAndInsert(AllTokens[0], 1130, 60));
    }
} // namespace
