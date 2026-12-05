/**
 * @file FrameError.cpp
 * @brief smux 帧编解码、边界和错误路径测试。
 */

#include <array>
#include <cstdint>
#include <span>

#include <Prism/Protocols/Mux/Codec.hpp>
#include <Prism/Protocols/Mux/Smux/Wire/Codec.hpp>
#include <Prism/Protocols/Mux/Smux/Types.hpp>
#include <gtest/gtest.h>

namespace
{
    namespace Smux = Prism::Mux::Smux;
    namespace SmuxWire = Prism::Mux::Smux::Detail;
    using Error = Prism::Error;
    using Prism::Mux::StreamEvent;

    TEST(SmuxFrameError, ParseHeaderEmpty)
    {
        std::span<const std::uint8_t> Empty;
        Smux::FrameHeader out{};
        EXPECT_EQ(SmuxWire::ParseHeader(Empty, out), Error::NeedMore)
            << "ParseHeader: Empty -> need_more";
    }

    TEST(SmuxFrameError, ParseHeaderTooShort)
    {
        // 帧头 8 字节，仅 4 字节（半帧）
        const std::array<std::uint8_t, 4> short_buf{0x01, 0x02, 0x03, 0x04};
        Smux::FrameHeader out{};
        EXPECT_EQ(SmuxWire::ParseHeader(short_buf, out), Error::NeedMore)
            << "ParseHeader: 4 Bytes -> need_more";
    }

    TEST(SmuxFrameError, ParseHeaderBadVersion)
    {
        auto wire = SmuxWire::BuildSyn(1);
        wire[0] = 0x02; // 非法版本（协议仅 0x01）
        Smux::FrameHeader out{};
        EXPECT_EQ(SmuxWire::ParseHeader(wire, out), Error::BadMagic)
            << "ParseHeader: version 0x02 -> bad_magic";
    }

    TEST(SmuxFrameError, ParseHeaderUnknownCommand)
    {
        auto wire = SmuxWire::BuildSyn(1);
        wire[1] = 0x09; // 未知命令（合法区间 0..3）
        Smux::FrameHeader out{};
        EXPECT_EQ(SmuxWire::ParseHeader(wire, out), Error::BadMessage)
            << "ParseHeader: cmd 0x09 -> bad_message";
    }

    TEST(SmuxFrameError, ParseHeaderCommandBoundary)
    {
        // 0..3 = syn/fin/Push/nop 全部合法
        for (int cmd = 0; cmd <= 3; ++cmd)
        {
            const Smux::FrameHeader hdr{.cmd = static_cast<Smux::Command>(cmd), .StreamId = 1};
            const auto wire = SmuxWire::Build(hdr);
            Smux::FrameHeader out{};
            EXPECT_EQ(SmuxWire::ParseHeader(wire, out), Error::None) << "cmd " << cmd << " 合法";
        }
        // 4（nop 之后第一个非法值）→ bad_message
        {
            const Smux::FrameHeader hdr{.cmd = static_cast<Smux::Command>(4), .StreamId = 1};
            const auto wire = SmuxWire::Build(hdr);
            Smux::FrameHeader out{};
            EXPECT_EQ(SmuxWire::ParseHeader(wire, out), Error::BadMessage)
                << "ParseHeader: cmd 4 -> bad_message";
        }
    }

    TEST(SmuxFrameError, LengthZeroAndMaxBoundary)
    {
        // 零长度帧合法（SYN/FIN/NOP 均为零负载）
        {
            const Smux::FrameHeader hdr{.cmd = Smux::Command::Push, .length = 0, .StreamId = 1};
            const auto wire = SmuxWire::Build(hdr);
            Smux::FrameHeader out{};
            EXPECT_EQ(SmuxWire::ParseHeader(wire, out), Error::None);
            EXPECT_EQ(out.length, 0u) << "length 0 合法";
        }
        // 65535 = uint16 字段上限 = max_frame_length，合法
        {
            const Smux::FrameHeader hdr{.cmd = Smux::Command::Push, .length = 65535, .StreamId = 1};
            const auto wire = SmuxWire::Build(hdr);
            Smux::FrameHeader out{};
            EXPECT_EQ(SmuxWire::ParseHeader(wire, out), Error::None);
            EXPECT_EQ(out.length, 65535u) << "length 65535 = 上限合法";
        }
        // 长度字段为无符号 uint16，不存在"负长度"输入；
        // 2 字节字段最大值即协议上限，ParseHeader 的越界分支不可达
    }

    TEST(SmuxFrameError, TruncatedPayloadNeedMore)
    {
        const std::array<std::uint8_t, 3> Payload{0xAA, 0xBB, 0xCC};
        const auto Frame = SmuxWire::BuildPush(7, Payload);
        const auto Bytes = std::span<const std::uint8_t>(Frame);
        Smux::FrameHeader Header{};
        ASSERT_EQ(SmuxWire::ParseHeader(Bytes.first(Smux::FrameHdrsize), Header), Error::None);
        EXPECT_EQ(SmuxWire::ParsePayload(Header, Bytes.subspan(Smux::FrameHdrsize, 2)), Error::NeedMore);
        EXPECT_EQ(SmuxWire::ParsePayload(Header, Bytes.subspan(Smux::FrameHdrsize)), Error::None);
        EXPECT_EQ(Header.cmd, Smux::Command::Push);
        EXPECT_EQ(Header.length, 3u);
        EXPECT_EQ(Header.StreamId, 7u);
    }

    TEST(SmuxFrameError, StreamIdBoundary)
    {
        // Stream 0 = 会话级（nop 心跳），合法
        {
            const Smux::FrameHeader hdr{.cmd = Smux::Command::Nop, .StreamId = 0};
            const auto wire = SmuxWire::Build(hdr);
            Smux::FrameHeader out{};
            EXPECT_EQ(SmuxWire::ParseHeader(wire, out), Error::None);
            EXPECT_EQ(out.StreamId, 0u);
            EXPECT_EQ(SmuxWire::Codec::Control(out).Kind, Prism::Mux::ControlKind::Ignore);
        }
        // 最大值 0xFFFFFFFF 原样往返（小端序）
        {
            const Smux::FrameHeader hdr{.cmd = Smux::Command::Push, .length = 0,
                                         .StreamId = 0xFFFFFFFFu};
            const auto wire = SmuxWire::Build(hdr);
            Smux::FrameHeader out{};
            EXPECT_EQ(SmuxWire::ParseHeader(wire, out), Error::None);
            EXPECT_EQ(out.StreamId, 0xFFFFFFFFu);
            EXPECT_EQ(wire[4], 0xFF) << "小端：StreamId 低字节在前";
            EXPECT_EQ(wire[7], 0xFF) << "小端：StreamId 高字节在后";
        }
    }

    TEST(SmuxFrameError, RoundtripSyn)
    {
        const auto Frame = SmuxWire::BuildSyn(42);
        Smux::FrameHeader out{};
        EXPECT_EQ(SmuxWire::ParseHeader(Frame, out), Error::None);
        EXPECT_EQ(out.version, Smux::ProtocolVersion) << "roundtrip syn: version=1";
        EXPECT_EQ(out.cmd, Smux::Command::Syn) << "roundtrip syn: cmd=syn";
        EXPECT_EQ(out.length, 0u) << "roundtrip syn: length=0";
        EXPECT_EQ(out.StreamId, 42u) << "roundtrip syn: StreamId=42";
    }

    TEST(SmuxFrameError, FinAndRstApproximation)
    {
        const auto fin = SmuxWire::BuildFin(9);
        Smux::FrameHeader out{};
        EXPECT_EQ(SmuxWire::ParseHeader(fin, out), Error::None);
        EXPECT_EQ(out.cmd, Smux::Command::Fin) << "roundtrip fin: cmd=fin";
        EXPECT_EQ(out.StreamId, 9u) << "roundtrip fin: StreamId=9";
        // smux 无 RST 帧：Codec::BuildRst 以 FIN 近似（对端按半关处理）；
        // cmd 为单字节枚举，不存在 SYN+FIN / RST+数据 标志位冲突输入
        const auto rst = SmuxWire::Codec::BuildRst(9);
        Smux::FrameHeader rout{};
        EXPECT_EQ(SmuxWire::ParseHeader(rst, rout), Error::None);
        EXPECT_EQ(rout.cmd, Smux::Command::Fin) << "BuildRst 近似为 FIN 帧";
        EXPECT_EQ(rout.StreamId, 9u);
    }

    TEST(SmuxFrameError, EventMapping)
    {
        const Smux::FrameHeader Syn{.cmd = Smux::Command::Syn, .StreamId = 1};
        EXPECT_EQ(SmuxWire::Codec::FrameEvent(Syn), StreamEvent::Open) << "syn -> Open";
        EXPECT_EQ(SmuxWire::Codec::Control(Syn).Kind, Prism::Mux::ControlKind::Stream);

        const Smux::FrameHeader Fin{.cmd = Smux::Command::Fin, .StreamId = 1};
        EXPECT_EQ(SmuxWire::Codec::FrameEvent(Fin), StreamEvent::Fin) << "fin -> fin";

        const Smux::FrameHeader Push{.cmd = Smux::Command::Push, .StreamId = 1};
        EXPECT_EQ(SmuxWire::Codec::FrameEvent(Push), StreamEvent::Data) << "Push -> Data";

        const Smux::FrameHeader Nop{.cmd = Smux::Command::Nop, .StreamId = 0};
        EXPECT_EQ(SmuxWire::Codec::FrameEvent(Nop), StreamEvent::Rst) << "nop -> rst（忽略）";
        EXPECT_EQ(SmuxWire::Codec::Control(Nop).Kind, Prism::Mux::ControlKind::Ignore);
    }

} // namespace
