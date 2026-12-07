/** @file CtxLife.cpp @brief 验证 Reality TLS 加密上下文随线程退出释放。 */
#include <Prism/Protocols/Transport/Reality/Crypto/Tls13.hpp>
#include <Prism/Protocols/Transport/Reality/Session/TlsSeal.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <thread>

namespace
{
    std::atomic<int> Allocations{0};
    std::atomic<int> Releases{0};
} // namespace

extern "C" EVP_CIPHER_CTX* __real_EVP_CIPHER_CTX_new();
extern "C" void __real_EVP_CIPHER_CTX_free(EVP_CIPHER_CTX* Context);

extern "C" EVP_CIPHER_CTX* __wrap_EVP_CIPHER_CTX_new()
{
    auto* Context = __real_EVP_CIPHER_CTX_new();
    if (Context)
    {
        ++Allocations;
    }
    return Context;
}

extern "C" void __wrap_EVP_CIPHER_CTX_free(EVP_CIPHER_CTX* Context)
{
    if (Context)
    {
        ++Releases;
    }
    __real_EVP_CIPHER_CTX_free(Context);
}

namespace
{
    /** @brief 在线程内重复处理 TLS record，验证两种密封路径和解密结果。 */
    auto RunWorker(std::atomic<bool>& Correct, std::uint8_t WorkerId)
        -> void
    {
        namespace Detail = Prism::Reality::Detail;
        std::array<std::uint8_t, 16> Key{};
        Key[0] = WorkerId;
        const std::array<std::uint8_t, 12> Iv{};
        const std::array<std::uint8_t, 3> Payload{1U, 2U, 3U};
        for (std::uint64_t Index = 0; Index < 4U; ++Index)
        {
            std::array<std::uint8_t, 25> Wire{};
            std::array<std::uint8_t, 25> Parts{};
            std::array<std::uint8_t, 4> Scratch{};
            const Detail::Tls13RecordSealInput Input{Key, Iv, Index, 0x17U, Payload};
            const auto [SealError, Length] = Detail::EncryptTlsRecordInto(Input, Wire, Scratch);
            const auto [OpenError, Opened] = Detail::DecryptTlsRecordInto({Wire, Key, Iv, Index}, Scratch);
            const auto PartsLength = Detail::SealRecordParts(Input, Parts);
            if (SealError != Prism::Error::None || OpenError != Prism::Error::None || Length != Wire.size() ||
                PartsLength != Parts.size() || Wire != Parts || Opened.ContentType != 0x17U ||
                !std::equal(Opened.Data.begin(), Opened.Data.end(), Payload.begin(), Payload.end()))
            {
                Correct = false;
            }
        }
    }

    TEST(RealityContextLifetime, ThreadExitFreesReusedContexts)
    {
        const auto InitialAllocations = Allocations.load();
        const auto InitialReleases = Releases.load();
        std::atomic<bool> Correct{true};
        for (std::uint8_t Index = 1; Index <= 3U; ++Index)
        {
            std::thread Worker(RunWorker, std::ref(Correct), Index);
            Worker.join();
        }
        EXPECT_TRUE(Correct.load());
        EXPECT_EQ(Allocations.load() - InitialAllocations, 9);
        EXPECT_EQ(Releases.load() - InitialReleases, 9);
    }
} // namespace
