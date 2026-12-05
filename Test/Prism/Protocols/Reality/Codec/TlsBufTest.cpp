/** @file TlsBufTest.cpp @brief Reality TLS record 缓冲区容量及编解码测试。 */

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Reality/Detail/Tls13.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace
{
    TEST(RealityCarrier, BufferedTls13HelpersPreserveWireAndPlaintext)
    {
        Prism::Reality::Detail::Tls13Keys Keys;
        Keys.ClientApplicationKey.fill(0x31);
        Keys.ClientApplicationIv.fill(0x42);
        Keys.ServerApplicationKey = Keys.ClientApplicationKey;
        Keys.ServerApplicationIv = Keys.ClientApplicationIv;

        constexpr std::array<std::size_t, 4> Sizes{1U, 31U, 4096U,
                                                   Prism::Reality::Detail::MaxTlsContentLength};
        for (const auto Size : Sizes)
        {
            std::vector<std::uint8_t> Source(Size);
            for (std::size_t Index = 0; Index < Source.size(); ++Index)
            {
                Source[Index] = static_cast<std::uint8_t>(Index * 29U + 7U);
            }
            const Prism::Reality::Detail::Tls13RecordSealInput Input{
                Keys.ServerApplicationKey, Keys.ServerApplicationIv, 17U, 0x17, Source};
            auto [LegacyError, LegacyRecord] = Prism::Reality::Detail::EncryptTlsRecord(Input);
            std::vector<std::uint8_t> Plaintext(Size + 1U);
            std::vector<std::uint8_t> Record(Size + 22U);
            auto [BufferedError, RecordSize] =
                Prism::Reality::Detail::EncryptTlsRecordInto(Input, Record, Plaintext);

            ASSERT_EQ(LegacyError, Prism::Error::None);
            ASSERT_EQ(BufferedError, Prism::Error::None);
            ASSERT_EQ(RecordSize, LegacyRecord.size());
            ASSERT_TRUE(std::equal(LegacyRecord.begin(), LegacyRecord.end(), Record.begin()));

            auto [LegacyDecryptError, LegacyPlaintext] =
                Prism::Reality::Detail::DecryptTlsRecord(Prism::Reality::Detail::Tls13RecordOpenInput{
                    LegacyRecord, Keys.ClientApplicationKey, Keys.ClientApplicationIv, 17U});
            std::vector<std::uint8_t> Decrypted(Size + 1U);
            auto [BufferedDecryptError, BufferedPlaintext] = Prism::Reality::Detail::DecryptTlsRecordInto(
                Prism::Reality::Detail::Tls13RecordOpenInput{LegacyRecord, Keys.ClientApplicationKey,
                                                             Keys.ClientApplicationIv, 17U},
                Decrypted);

            ASSERT_EQ(LegacyDecryptError, Prism::Error::None);
            ASSERT_EQ(BufferedDecryptError, Prism::Error::None);
            EXPECT_EQ(BufferedPlaintext.ContentType, LegacyPlaintext.ContentType);
            EXPECT_EQ(BufferedPlaintext.ContentType, 0x17U);
            EXPECT_TRUE(std::equal(BufferedPlaintext.Data.begin(), BufferedPlaintext.Data.end(),
                                   LegacyPlaintext.Data.begin()));
            EXPECT_TRUE(
                std::equal(BufferedPlaintext.Data.begin(), BufferedPlaintext.Data.end(), Source.begin()));
        }
    }

    TEST(RealityCarrier, BufferedTls13HelpersRequireExactScratchCapacity)
    {
        Prism::Reality::Detail::Tls13Keys Keys;
        Keys.ServerApplicationKey.fill(0x53);
        Keys.ServerApplicationIv.fill(0x64);
        const std::array<std::uint8_t, 32> Source{};
        std::vector<std::uint8_t> ShortPlaintext(Source.size());
        std::vector<std::uint8_t> Record(Source.size() + 22U);
        const auto [Error, Size] = Prism::Reality::Detail::EncryptTlsRecordInto(
            Prism::Reality::Detail::Tls13RecordSealInput{Keys.ServerApplicationKey, Keys.ServerApplicationIv,
                                                         0U, 0x17, Source},
            Record, ShortPlaintext);

        EXPECT_EQ(Error, Prism::Error::BadLength);
        EXPECT_EQ(Size, 0U);
    }
}
