/** @file PrefixTest.cpp @brief 实验性首包判断与截断前缀断言。 */
#include <Experiments/Prism/Runtime/Recognition/Probe/Prefix.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <initializer_list>
#include <vector>

namespace
{
    namespace Experiment = Prism::Recognition::Experiment;

    auto BytesOf(std::initializer_list<std::uint8_t> List)
        -> std::vector<std::uint8_t>
    {
        return {List};
    }
} // namespace

TEST(ExperimentalRecognitionPrefix, Socks5Detect)
{
    EXPECT_EQ(Experiment::Detect(BytesOf({0x05})), Prism::Contract::ProtocolType::Unknown);
    EXPECT_EQ(Experiment::Detect(BytesOf({0x05, 0x01})), Prism::Contract::ProtocolType::Socks5);
    EXPECT_EQ(Experiment::Detect(BytesOf({0x05, 0x10})), Prism::Contract::ProtocolType::Socks5);
    EXPECT_EQ(Experiment::Detect(BytesOf({0x05, 0x00})), Prism::Contract::ProtocolType::Unknown);
    EXPECT_EQ(Experiment::Detect(BytesOf({0x05, 0x11})), Prism::Contract::ProtocolType::Unknown);
    EXPECT_TRUE(Experiment::CouldBeProtocolPrefix(BytesOf({0x05})));
    EXPECT_FALSE(Experiment::CouldBeProtocolPrefix(BytesOf({0x05, 0x00})));
    EXPECT_FALSE(Experiment::CouldBeProtocolPrefix(BytesOf({0x05, 0x11})));
}

TEST(ExperimentalRecognitionPrefix, TlsDetect)
{
    EXPECT_EQ(Experiment::Detect(BytesOf({0x16, 0x03})), Prism::Contract::ProtocolType::Tls);
    EXPECT_EQ(Experiment::Detect(BytesOf({0x16, 0x01})), Prism::Contract::ProtocolType::Unknown);
}

TEST(ExperimentalRecognitionPrefix, VlessDetect)
{
    EXPECT_EQ(Experiment::Detect(BytesOf({0x56, 0x4C, 0x45, 0x53, 0x53})),
              Prism::Contract::ProtocolType::Unknown);
    EXPECT_EQ(Experiment::Detect(BytesOf({0x56, 0x4C})), Prism::Contract::ProtocolType::Unknown);
    // 结构化识别：version 0x00 + AddnlLen 0 + cmd Tcp + atyp domain
    std::vector<std::uint8_t> Wire = {
        0x00, 1,    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, // version + uuid
        0x00,                                                           // AddnlLen
        0x01,                                                           // cmd Tcp
        0x00, 0x50,                                                     // port 80
        0x02,                                                           // atyp domain
    };
    EXPECT_EQ(Experiment::Detect(Wire), Prism::Contract::ProtocolType::Vless);
    // cmd 非法 → 不识别
    auto Bad = Wire;
    Bad[18] = 0x09;
    EXPECT_EQ(Experiment::Detect(Bad), Prism::Contract::ProtocolType::Unknown);
    // cmd=0x7f（mux）不在结构化识别白名单：mux 会话首包不可与 Tcp/udp
    // 区分数据面，识别层保守拒绝，由魔数/协议层自行处理
    auto MuxCommand = Wire;
    MuxCommand[18] = 0x7f;
    EXPECT_EQ(Experiment::Detect(MuxCommand), Prism::Contract::ProtocolType::Unknown);
    // AddnlLen 非零 → 不识别
    auto Bad2 = Wire;
    Bad2[17] = 0x01;
    EXPECT_EQ(Experiment::Detect(Bad2), Prism::Contract::ProtocolType::Unknown);
    // atyp 非法 → 不识别
    auto Bad3 = Wire;
    Bad3[21] = 0x09;
    EXPECT_EQ(Experiment::Detect(Bad3), Prism::Contract::ProtocolType::Unknown);
    // 不足 22 字节 → 不识别
    EXPECT_EQ(Experiment::Detect(BytesOf({0x00, 1, 2, 3})), Prism::Contract::ProtocolType::Unknown);
    // 21 字节（边界下沿）→ 不识别
    std::vector<std::uint8_t> Boundary(21, 0x00);
    Boundary[0] = 0x00;
    Boundary[17] = 0x00;
    Boundary[18] = 0x01;
    Boundary[21 - 1] = 0x01;
    EXPECT_EQ(Experiment::Detect(Boundary), Prism::Contract::ProtocolType::Unknown);
}

TEST(ExperimentalRecognitionPrefix, TrojanDetectDoesNotGuessCrlfPrefix)
{
    EXPECT_EQ(Experiment::Detect(BytesOf({0x0D, 0x0A, 0x0D, 0x0A})), Prism::Contract::ProtocolType::Unknown);
    EXPECT_FALSE(Experiment::CouldBeProtocolPrefix(BytesOf({0x0D, 0x0A, 0x0D, 0x0A})));
}

TEST(ExperimentalRecognitionPrefix, VmessDetectDoesNotGuessRandomPrefix)
{
    EXPECT_EQ(Experiment::Detect(BytesOf({0x01})), Prism::Contract::ProtocolType::Unknown);
    EXPECT_EQ(Experiment::Detect(BytesOf({0x01, 0x00, 0x00, 0x00, 0x00, 0x42})),
              Prism::Contract::ProtocolType::Unknown);
}

TEST(ExperimentalRecognitionPrefix, HttpDetect)
{
    EXPECT_EQ(Experiment::Detect(BytesOf({'G', 'E', 'T', ' '})), Prism::Contract::ProtocolType::Http);
    EXPECT_EQ(Experiment::Detect(BytesOf({'C', 'O', 'N', 'N', 'E', 'C', 'T', ' '})),
              Prism::Contract::ProtocolType::Http);
    EXPECT_EQ(Experiment::Detect(BytesOf({'O', 'P', 'T', 'I', 'O', 'N', 'S', ' '})),
              Prism::Contract::ProtocolType::Http);
    EXPECT_EQ(Experiment::Detect(BytesOf({'T', 'R', 'A', 'C', 'E', ' '})),
              Prism::Contract::ProtocolType::Http);
    EXPECT_EQ(Experiment::Detect(BytesOf({'P', 'A', 'T', 'C', 'H', ' '})),
              Prism::Contract::ProtocolType::Http);
}

TEST(ExperimentalRecognitionPrefix, UnknownDetect)
{
    EXPECT_EQ(Experiment::Detect(BytesOf({0xAA, 0xBB})), Prism::Contract::ProtocolType::Unknown);
    EXPECT_EQ(Experiment::Detect({}), Prism::Contract::ProtocolType::Unknown);
}
