/**
 * @file Parser.cpp
 * @brief Shadowsocks 2022 请求握手状态机实现。
 */

#include <Prism/Protocols/Shadowsocks2022/Parser.hpp>

#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/KeyDerive.hpp>
#include <Prism/Protocols/Shadowsocks2022/ReqWire.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>

#include <openssl/mem.h>

#include <algorithm>
#include <chrono>
#include <span>

namespace Prism::Shadowsocks2022
{
    Parser::Parser(const std::array<std::uint8_t, 16>& Psk) : Psk_(Psk)
    {
    }

    Parser::~Parser()
    {
        OPENSSL_cleanse(SessionKey_.data(), SessionKey_.size());
        OPENSSL_cleanse(Psk_.data(), Psk_.size());
    }

    [[nodiscard]] auto Parser::NextInputSize() const noexcept
        -> std::size_t
    {
        if (Done_ || Failure_ || Buf_.size() >= ExpectedSize_)
        {
            return 0;
        }
        return ExpectedSize_ - Buf_.size();
    }

    auto Parser::Put(boost::asio::const_buffer Buffer, std::error_code& ErrorCode)
        -> std::size_t
    {
        ErrorCode.clear();
        if (Done_)
        {
            return 0;
        }
        if (Failure_)
        {
            ErrorCode = Failure_;
            return 0;
        }
        const auto Data =
            std::span<const std::uint8_t>(static_cast<const std::uint8_t*>(Buffer.data()), Buffer.size());
        Buf_.insert(Buf_.end(), Data.begin(), Data.end());
        if (Buf_.size() < ExpectedSize_)
        {
            ErrorCode = make_error_code(Error::NeedMore);
            return 0;
        }
        if (!HasFixedHeader_ && !ParseFixed(ErrorCode))
        {
            return 0;
        }
        if (Buf_.size() < ExpectedSize_)
        {
            ErrorCode = make_error_code(Error::NeedMore);
            return 0;
        }
        if (!ParseVariable(ErrorCode))
        {
            return 0;
        }
        Done_ = true;
        OPENSSL_cleanse(SessionKey_.data(), SessionKey_.size());
        return Buf_.size();
    }

    auto Parser::ParseFixed(std::error_code& ErrorCode)
        -> bool
    {
        const auto Salt = std::span<const std::uint8_t>(Buf_).first(16);
        SessionKey(Psk_, Salt, std::span<std::uint8_t>(SessionKey_));
        ChunkCodec Codec(SessionKey_);
        auto FixedPlain =
            Codec.OpenRaw(std::span<const std::uint8_t>(Buf_).subspan(16, FixedHdrPlain + AeadTagLen));
        if (FixedPlain.size() != FixedHdrPlain || FixedPlain[0] != HeaderTypeClient)
        {
            return Fail(ErrorCode, make_error_code(Error::BadAuth));
        }
        FixedHeader FixedHeaderValue;
        if (ParseFixedHeader(FixedPlain, FixedHeaderValue) != Error::None)
        {
            return Fail(ErrorCode, make_error_code(Error::BadMessage));
        }
        TimeSec_ = FixedHeaderValue.TimeSec;
        ExpectedSize_ = 16U + FixedHdrSize + static_cast<std::size_t>(FixedHeaderValue.VarLen) + AeadTagLen;
        HasFixedHeader_ = true;
        return true;
    }

    auto Parser::ParseVariable(std::error_code& ErrorCode)
        -> bool
    {
        constexpr auto FixedSize = 16U + FixedHdrSize;
        ChunkCodec Codec(SessionKey_, 1);
        std::vector<std::uint8_t> VariablePlain;
        if (!Codec.OpenRaw(std::span<const std::uint8_t>(Buf_).subspan(FixedSize, ExpectedSize_ - FixedSize),
                           VariablePlain))
        {
            return Fail(ErrorCode, make_error_code(Error::BadAuth));
        }

        std::size_t Offset = 0;
        const auto AddressError =
            ParseAddress(std::span<const std::uint8_t>(VariablePlain).subspan(Offset), Msg_.dst, Offset);
        if (AddressError != Error::None)
        {
            auto Failure = AddressError;
            if (AddressError == Error::NeedMore)
            {
                Failure = Error::BadMessage;
            }
            return Fail(ErrorCode, make_error_code(Failure));
        }
        if (VariablePlain.size() - Offset < 2)
        {
            return Fail(ErrorCode, make_error_code(Error::BadMessage));
        }
        const auto PaddingLength =
            static_cast<std::size_t>(VariablePlain[Offset]) << 8 | VariablePlain[Offset + 1];
        Offset += 2;
        if (VariablePlain.size() - Offset < PaddingLength)
        {
            return Fail(ErrorCode, make_error_code(Error::BadMessage));
        }
        // SIP022 要求首包载荷或填充至少存在一种。
        if (VariablePlain.size() == Offset)
        {
            return Fail(ErrorCode, make_error_code(Error::BadMessage));
        }
        Offset += PaddingLength;
        Msg_.InitialPayload.assign(reinterpret_cast<const char*>(VariablePlain.data() + Offset),
                                   VariablePlain.size() - Offset);
        return true;
    }

    auto Parser::Fail(std::error_code& ErrorCode, const std::error_code Cause) noexcept
        -> bool
    {
        ErrorCode = Cause;
        Failure_ = Cause;
        OPENSSL_cleanse(SessionKey_.data(), SessionKey_.size());
        return false;
    }

    [[nodiscard]] auto Parser::IsTimestampFresh(std::uint64_t TimeWindow) const noexcept
        -> bool
    {
        const auto Now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                                        std::chrono::system_clock::now().time_since_epoch())
                                                        .count());
        std::uint64_t Difference;
        if (Now >= TimeSec_)
        {
            Difference = Now - TimeSec_;
        }
        else
        {
            Difference = TimeSec_ - Now;
        }
        return Difference <= (std::min)(TimeWindow, MaxTimestampSkewSeconds);
    }

    auto Parser::Reset()
        -> void
    {
        OPENSSL_cleanse(SessionKey_.data(), SessionKey_.size());
        Buf_.clear();
        Msg_ = Message{};
        Failure_.clear();
        ExpectedSize_ = 16U + FixedHdrSize;
        TimeSec_ = 0;
        HasFixedHeader_ = false;
        Done_ = false;
    }

} // namespace Prism::Shadowsocks2022
