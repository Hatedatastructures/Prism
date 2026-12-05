/**
 * @file TlsHelp.hpp
 * @brief TlsReassemblyTest.cpp 拆分后的模块共享测试夹具与构造辅助。
 */
#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Runtime/Recognition/ProbeBuf.hpp>
#include <Prism/Runtime/Recognition/RawProbe.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Prism/MockTrans.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace rec = Prism::Recognition;

    /**
     * @brief 创建 TLS 重组与回放测试使用的有界前缀池。
     * @return 新建的共享字节池。
     */
    auto MakeTlsReassemblyBytePool()
        -> std::shared_ptr<Prism::Memory::BytePool>
    {
        return std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{64U * 1024U, 64U});
    }

    /** @brief 描述一次脚本化读取返回的数据和错误。 */
    struct ReadStep
    {
        /** @brief 本次读取尚未消费的数据。 */
        std::vector<std::byte> Data;
        /** @brief 步骤数据耗尽时交付的错误。 */
        std::error_code Error{};
    };

    /** @brief 按预设读取步骤模拟 TLS 重组测试的载体。 */
    class ScriptedTransport final : public Prism::IoCarrier
    {
    public:
        /**
         * @brief 创建使用指定执行器交付结果的脚本载体。
         * @param Executor 结果回调使用的执行器。
         */
        explicit ScriptedTransport(Net::any_io_executor Executor)
            : Prism::IoCarrier(Executor), Executor_(std::move(Executor))
        {
        }

        /**
         * @brief 向读取脚本追加一个步骤。
         * @param Data 按值接收的待读取数据。
         * @param Error 步骤数据耗尽时交付的错误。
         */
        auto Push(std::vector<std::byte> Data, std::error_code Error = {})
            -> void
        {
            Steps_.push_back(ReadStep{std::move(Data), Error});
        }

        /**
         * @brief 查看各次读取请求的缓冲大小。
         * @return 载体持有的记录引用；载体销毁后失效。
         */
        [[nodiscard]] auto ReadRequests() const
            -> const std::vector<std::size_t>&
        {
            return ReadRequests_;
        }

        /**
         * @brief 统计脚本中尚未读取的字节。
         * @return 所有待读步骤的数据长度之和。
         */
        [[nodiscard]] auto RemainingBytes() const
            -> std::size_t
        {
            std::size_t Result = 0;
            for (const auto& Step : Steps_)
            {
                Result += Step.Data.size();
            }
            return Result;
        }

        /** @brief 查询取消调用次数。 @return 已收到的取消次数。 */
        [[nodiscard]] auto Cancels() const noexcept
            -> std::size_t
        {
            return Cancels_;
        }

        /** @brief 查询关闭调用次数。 @return 已收到的关闭次数。 */
        [[nodiscard]] auto Closes() const noexcept
            -> std::size_t
        {
            return Closes_;
        }

        /** @brief 获取交付结果的执行器。 @return 构造时指定的执行器。 */
        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Executor_;
        }

        /**
         * @brief 从当前脚本步骤复制数据并投递读取结果。
         * @param Buffer 本次写入的目标缓冲；调用方按载体契约保留至回调。
         * @param Handler 按值接收的完成回调，交付字节数及步骤错误。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            ReadRequests_.push_back(Buffer.size());
            if (Buffer.empty() || Steps_.empty())
            {
                Prism::IoCarrier::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
                return;
            }

            auto& Step = Steps_.front();
            const auto Count = (std::min)(Buffer.size(), Step.Data.size());
            std::copy_n(Step.Data.begin(), Count, Buffer.begin());
            Step.Data.erase(Step.Data.begin(), Step.Data.begin() + static_cast<std::ptrdiff_t>(Count));
            auto Failure = Prism::Fault::Failure{};
            if (Step.Data.empty())
            {
                Failure = Prism::Fault::FromNative(Step.Error);
                Steps_.pop_front();
            }
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler),
                                         Prism::IoResult{Count, std::move(Failure)});
        }

        /**
         * @brief 模拟写入整个缓冲并投递成功结果。
         * @param Buffer 待模拟写入的数据范围。
         * @param Handler 按值接收的完成回调。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), Prism::IoResult{Buffer.size(), {}});
        }

        /** @brief 模拟写端关闭。 @param Handler 按值接收的成功回调。 */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoCarrier::PostResult(Executor_, std::move(Handler), Prism::IoResult{0, {}});
        }

        /** @brief 记录一次关闭调用。 @return 总是成功。 */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            ++Closes_;
            return {};
        }

        /** @brief 记录一次取消调用。 @return 总是成功。 */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            ++Cancels_;
            return {};
        }

        /** @brief 查询是否尚未关闭。 @return 未收到关闭时为 true，否则为 false。 */
        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Closes_ == 0;
        }

    private:
        /** @brief 完成回调使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 尚未完成的读取步骤。 */
        std::deque<ReadStep> Steps_;
        /** @brief 按调用顺序记录的读取缓冲长度。 */
        std::vector<std::size_t> ReadRequests_;
        /** @brief 收到的取消调用次数。 */
        std::size_t Cancels_{0};
        /** @brief 收到的关闭调用次数。 */
        std::size_t Closes_{0};
    };

    /**
     * @brief 将无符号字节向量转换为字节向量。
     * @param Data 同步借用的输入数据。
     * @return 按原顺序复制的字节。
     */
    auto AsBytes(const std::vector<std::uint8_t>& Data)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result;
        Result.reserve(Data.size());
        for (const auto Byte : Data)
        {
            Result.push_back(static_cast<std::byte>(Byte));
        }
        return Result;
    }

    /**
     * @brief 以大端序追加整数的低 16 位。
     * @param Data 追加目标。
     * @param Value 待编码整数。
     */
    auto AppendU16(std::vector<std::uint8_t>& Data, std::size_t Value)
        -> void
    {
        Data.push_back(static_cast<std::uint8_t>((Value >> 8) & 0xFF));
        Data.push_back(static_cast<std::uint8_t>(Value & 0xFF));
    }

    /**
     * @brief 以大端序追加整数的低 24 位。
     * @param Data 追加目标。
     * @param Value 待编码整数。
     */
    auto AppendU24(std::vector<std::uint8_t>& Data, std::size_t Value)
        -> void
    {
        Data.push_back(static_cast<std::uint8_t>((Value >> 16) & 0xFF));
        Data.push_back(static_cast<std::uint8_t>((Value >> 8) & 0xFF));
        Data.push_back(static_cast<std::uint8_t>(Value & 0xFF));
    }

    /** @brief 保存测试 ClientHello 的密钥共享组和数据。 */
    struct TestKeyShare
    {
        /** @brief 密钥共享组编号。 */
        std::uint16_t Group;
        /** @brief 密钥共享内容。 */
        std::vector<std::uint8_t> Data;
    };

    /**
     * @brief 为扩展内容添加类型与长度。
     * @param Type 扩展类型编号。
     * @param Payload 同步借用的扩展内容。
     * @return 编码后的扩展。
     */
    auto MakeExtension(std::uint16_t Type, const std::vector<std::uint8_t>& Payload)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Result;
        AppendU16(Result, Type);
        AppendU16(Result, Payload.size());
        Result.insert(Result.end(), Payload.begin(), Payload.end());
        return Result;
    }

    /** @brief 配置测试 ClientHello 的名称、扩展和边界情况。 */
    struct ClientHelloOptions final
    {
        /** @brief ClientHello 中的服务名称；构造期间借用。 */
        std::string_view ServerName;
        /** @brief ClientHello 中的 ALPN 协议名称。 */
        std::vector<std::string> Alpn;
        /** @brief 是否附加未知扩展。 */
        bool IncludeUnknownExtension{false};
        /** @brief 会话标识字段的字节长度。 */
        std::size_t SessionIdLength{0};
        /** @brief 是否重复插入 SNI 扩展。 */
        bool IncludeDuplicateSni{false};
        /** @brief 是否附加 ECH 测试扩展。 */
        bool IncludeEch{false};
    };

    /**
     * @brief 按选项编码测试 ClientHello 握手消息。
     * @param Options 按值接收的选项；其中名称视图须在调用期间有效。
     * @return 含握手头和消息体的字节向量。
     */
    auto MakeClientHello(ClientHelloOptions Options)
    {
        const auto ServerName = Options.ServerName;
        const auto& Alpn = Options.Alpn;
        const auto IncludeUnknownExtension = Options.IncludeUnknownExtension;
        const auto SessionIdLength = Options.SessionIdLength;
        const auto IncludeDuplicateSni = Options.IncludeDuplicateSni;
        const auto IncludeEch = Options.IncludeEch;
        std::vector<std::uint8_t> Extensions;
        if (!ServerName.empty())
        {
            std::vector<std::uint8_t> Names;
            Names.push_back(0);
            AppendU16(Names, ServerName.size());
            Names.insert(Names.end(), ServerName.begin(), ServerName.end());
            std::vector<std::uint8_t> Sni;
            AppendU16(Sni, Names.size());
            Sni.insert(Sni.end(), Names.begin(), Names.end());
            const auto Extension = MakeExtension(0x0000, Sni);
            Extensions.insert(Extensions.end(), Extension.begin(), Extension.end());
            if (IncludeDuplicateSni)
            {
                Extensions.insert(Extensions.end(), Extension.begin(), Extension.end());
            }
        }
        if (!Alpn.empty())
        {
            std::vector<std::uint8_t> Protocols;
            for (const auto& Protocol : Alpn)
            {
                Protocols.push_back(static_cast<std::uint8_t>(Protocol.size()));
                Protocols.insert(Protocols.end(), Protocol.begin(), Protocol.end());
            }
            std::vector<std::uint8_t> AlpnPayload;
            AppendU16(AlpnPayload, Protocols.size());
            AlpnPayload.insert(AlpnPayload.end(), Protocols.begin(), Protocols.end());
            const auto Extension = MakeExtension(0x0010, AlpnPayload);
            Extensions.insert(Extensions.end(), Extension.begin(), Extension.end());
        }
        const std::vector<std::uint8_t> Versions{2, 0x03, 0x04};
        const auto VersionExtension = MakeExtension(0x002B, Versions);
        Extensions.insert(Extensions.end(), VersionExtension.begin(), VersionExtension.end());
        if (IncludeUnknownExtension)
        {
            const auto Extension = MakeExtension(0xF0AA, {0x01, 0x02, 0x03});
            Extensions.insert(Extensions.end(), Extension.begin(), Extension.end());
        }
        if (IncludeEch)
        {
            const auto Extension = MakeExtension(0xFE0D, {0x01});
            Extensions.insert(Extensions.end(), Extension.begin(), Extension.end());
        }

        std::vector<std::uint8_t> Body{0x03, 0x03};
        Body.insert(Body.end(), 32, 0x42);
        Body.push_back(static_cast<std::uint8_t>(SessionIdLength));
        Body.insert(Body.end(), SessionIdLength, 0xA5);
        AppendU16(Body, 2);
        Body.push_back(0x13);
        Body.push_back(0x01);
        Body.push_back(1);
        Body.push_back(0);
        AppendU16(Body, Extensions.size());
        Body.insert(Body.end(), Extensions.begin(), Extensions.end());

        std::vector<std::uint8_t> Handshake{0x01};
        AppendU24(Handshake, Body.size());
        Handshake.insert(Handshake.end(), Body.begin(), Body.end());
        return Handshake;
    }

    /**
     * @brief 构造带指定密钥共享扩展的 ClientHello。
     * @param ServerName 同步借用的服务名称。
     * @param KeyShares 同步借用的密钥共享条目。
     * @return 含握手头和密钥共享扩展的消息。
     */
    auto MakeClientHelloWithKeyShares(std::string_view ServerName, const std::vector<TestKeyShare>& KeyShares)
        -> std::vector<std::uint8_t>
    {
        auto Handshake = MakeClientHello(ClientHelloOptions{ServerName, {}, false});
        std::vector<std::uint8_t> Entries;
        for (const auto& Share : KeyShares)
        {
            AppendU16(Entries, Share.Group);
            AppendU16(Entries, Share.Data.size());
            Entries.insert(Entries.end(), Share.Data.begin(), Share.Data.end());
        }

        std::vector<std::uint8_t> Payload;
        AppendU16(Payload, Entries.size());
        Payload.insert(Payload.end(), Entries.begin(), Entries.end());
        const auto Extension = MakeExtension(0x0033, Payload);

        std::size_t Offset = 4 + 2 + 32;
        const auto SessionIdLength = Handshake.at(Offset);
        Offset += 1 + SessionIdLength;
        const auto CipherSuitesLength =
            static_cast<std::size_t>(Handshake.at(Offset)) << 8 | Handshake.at(Offset + 1);
        Offset += 2 + CipherSuitesLength;
        const auto CompressionMethodsLength = Handshake.at(Offset);
        Offset += 1 + CompressionMethodsLength;
        const auto ExistingExtensionsLength =
            static_cast<std::size_t>(Handshake.at(Offset)) << 8 | Handshake.at(Offset + 1);
        const auto NewExtensionsLength = ExistingExtensionsLength + Extension.size();
        Handshake[Offset] = static_cast<std::uint8_t>((NewExtensionsLength >> 8) & 0xFF);
        Handshake[Offset + 1] = static_cast<std::uint8_t>(NewExtensionsLength & 0xFF);
        Handshake.insert(Handshake.end(), Extension.begin(), Extension.end());

        const auto MessageLength = Handshake.size() - 4;
        Handshake[1] = static_cast<std::uint8_t>((MessageLength >> 16) & 0xFF);
        Handshake[2] = static_cast<std::uint8_t>((MessageLength >> 8) & 0xFF);
        Handshake[3] = static_cast<std::uint8_t>(MessageLength & 0xFF);
        return Handshake;
    }

    /**
     * @brief 生成测试用的递增 X25519 字节序列。
     * @param Start 首字节值。
     * @return 32 字节测试序列。
     */
    auto MakeTestX25519Key(std::uint8_t Start)
        -> std::array<std::uint8_t, 32>
    {
        std::array<std::uint8_t, 32> Result{};
        for (std::size_t Index = 0; Index < Result.size(); ++Index)
        {
            Result[Index] = static_cast<std::uint8_t>(Start + Index);
        }
        return Result;
    }

    /**
     * @brief 按服务名称和 ALPN 构造测试 ClientHello。
     * @param ServerName 同步借用的服务名称。
     * @param Alpn 同步借用的协议名称列表。
     * @param IncludeUnknownExtension 是否附加未知扩展。
     * @return 含握手头的消息字节。
     */
    auto MakeClientHello(const std::string_view ServerName, const std::vector<std::string>& Alpn,
                         const bool IncludeUnknownExtension)
    {
        return MakeClientHello(ClientHelloOptions{ServerName, Alpn, IncludeUnknownExtension});
    }

    /**
     * @brief 将测试填充与 X25519 数据拼成混合密钥共享。
     * @param X25519Key 同步借用的 32 字节数据。
     * @return 1184 字节填充及其后的 X25519 数据。
     */
    auto MakeHybridKeyShare(const std::array<std::uint8_t, 32>& X25519Key)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Result(1184, 0xA5);
        Result.insert(Result.end(), X25519Key.begin(), X25519Key.end());
        return Result;
    }

    /**
     * @brief 为握手消息体添加类型与长度。
     * @param Type 握手消息类型。
     * @param Body 同步借用的消息体。
     * @return 编码后的握手消息。
     */
    auto MakeHandshake(std::uint8_t Type, const std::vector<std::uint8_t>& Body)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Result{Type};
        AppendU24(Result, Body.size());
        Result.insert(Result.end(), Body.begin(), Body.end());
        return Result;
    }

    /**
     * @brief 为载荷添加测试 TLS record 头。
     * @param Type record 类型。
     * @param Payload 同步借用的载荷。
     * @return 编码后的 record。
     */
    auto MakeRecord(std::uint8_t Type, const std::vector<std::uint8_t>& Payload)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Result{Type, 0x03, 0x03};
        AppendU16(Result, Payload.size());
        Result.insert(Result.end(), Payload.begin(), Payload.end());
        return Result;
    }

    /**
     * @brief 将握手消息按指定长度分片为多个 record。
     * @param Handshake 同步借用的握手字节。
     * @param Parts 同步借用的各分片请求长度。
     * @return 分片 record；不足覆盖的尾部另成一个 record。
     */
    auto MakeRecordSequence(const std::vector<std::uint8_t>& Handshake, const std::vector<std::size_t>& Parts)
        -> std::vector<std::vector<std::uint8_t>>
    {
        std::vector<std::vector<std::uint8_t>> Result;
        std::size_t Offset = 0;
        for (const auto Part : Parts)
        {
            const auto Count = (std::min)(Part, Handshake.size() - Offset);
            Result.push_back(MakeRecord(
                0x16,
                std::vector<std::uint8_t>(Handshake.begin() + Offset, Handshake.begin() + Offset + Count)));
            Offset += Count;
        }
        if (Offset < Handshake.size())
        {
            Result.push_back(
                MakeRecord(0x16, std::vector<std::uint8_t>(Handshake.begin() + Offset, Handshake.end())));
        }
        return Result;
    }

    /**
     * @brief 顺序拼接多个字节向量。
     * @param Parts 同步借用的分片。
     * @return 按输入顺序拼成的字节。
     */
    auto Concatenate(const std::vector<std::vector<std::uint8_t>>& Parts)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Result;
        for (const auto& Part : Parts)
        {
            Result.insert(Result.end(), Part.begin(), Part.end());
        }
        return Result;
    }

    /**
     * @brief 启动测试协程并运行事件循环至完成回调停止循环。
     * @tparam Factory 创建协程的可调用类型。
     * @param Io 用于驱动协程的事件循环。
     * @param FactoryFn 按值接收的协程工厂。
     * @note 完成回调停止 Io；协程异常在 run 返回后重新抛出。
     */
    template <typename Factory>
    auto RunCoro(Net::io_context& Io, Factory FactoryFn)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, FactoryFn(),
                      [&](std::exception_ptr Error)
                      {
                          Failure = Error;
                          Io.stop();
                      });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /** @brief 记录 ClientHello 读取的错误和解析特征。 */
    struct ReadOutcome
    {
        /** @brief 读取操作返回的错误。 */
        Prism::Error Error{Prism::Error::None};
        /** @brief 解析得到的 ClientHello 特征。 */
        rec::ClientHelloFeatures Features;
    };

    /** @brief 提供 ClientHello 读取测试的事件循环、载体和输出。 */
    struct ReadHelloRequest
    {
        /** @brief 运行读取协程的事件循环。 */
        Net::io_context& Io;
        /** @brief 读取所用的脚本载体。 */
        std::shared_ptr<ScriptedTransport> Transport;
        /** @brief 读取时借用的预读缓冲。 */
        rec::ProbeBuf& Buffer;
        /** @brief 接收错误和解析特征的输出。 */
        ReadOutcome& Outcome;
    };

    /**
     * @brief 驱动一次 ClientHello 读取并保存结果。
     * @param Request 按值接收的请求；其中引用须在调用期间有效。
     * @note 协程异常由 RunCoro 重新抛出。
     */
    auto ReadHello(ReadHelloRequest Request)
        -> void
    {
        RunCoro(Request.Io,
                [Transport = std::move(Request.Transport), Buffer = &Request.Buffer,
                 Outcome = &Request.Outcome]() -> Net::awaitable<void>
                {
                    auto [Error, Features] = co_await rec::ReadClientHello(*Transport, *Buffer);
                    Outcome->Error = Error;
                    Outcome->Features = std::move(Features);
                });
    }

    /**
     * @brief 持续读取直到缓冲填满、读到零字节或发生错误。
     * @param Transport 按值保活的读取载体。
     * @param Buffer 调用方借出的输出缓冲，须保持至协程结束。
     * @return 等待读取结束后返回已累计字节数；失败不另行返回错误。
     */
    auto ReadAll(Prism::SharedIoCarrier Transport, std::span<std::byte> Buffer)
        -> Net::awaitable<std::size_t>
    {
        std::size_t Offset = 0;
        while (Offset < Buffer.size())
        {
            const auto Part = co_await Transport->ReadSome(Buffer.subspan(Offset));
            if (Part.Failure.Failed() || Part.Bytes == 0)
            {
                co_return Offset;
            }
            Offset += Part.Bytes;
        }
        co_return Offset;
    }

} // namespace
