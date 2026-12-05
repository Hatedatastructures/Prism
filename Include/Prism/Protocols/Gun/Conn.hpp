/**
 * @file Conn.hpp
 * @brief gun 简化 CONNECT 握手及透明数据传输连接。
 * @note 实例非线程安全，调用方须串行访问实例状态。
 */

#pragma once
#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Container.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Gun/Codec.hpp>
#include <Prism/Protocols/Gun/CodecTypes.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Gun
{

    /**
     * @brief 持有底层传输并在握手后透传数据。
     * @tparam Memory 会话内存策略。
     */
    template <Prism::Memory::Restrict Memory = Prism::Memory::SessionResource<>>
    class Conn : public Prism::IoCarrier
    {
    public:
        /** @brief 对外暴露的内存策略类型别名。 */
        using MemoryType = Memory;

        /**
         * @brief 创建 gun 连接。
         * @param Upstream 按值持有的底层传输共享句柄。
         * @param ConfigValue 按值持有的握手配置。
         */
        explicit Conn(SharedIoCarrier Upstream, Config ConfigValue = {})
            : Prism::IoCarrier(SelectInitialExecutor(Upstream)),
              NextLayer_(std::move(Upstream)), Config_(std::move(ConfigValue))
        {
        }

        /**
         * @brief 获取底层载体或本连接保存的执行器。
         * @return 执行器副本；底层载体为空时返回本连接保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            if (!NextLayer_)
            {
                return Prism::IoCarrier::Executor();
            }
            return NextLayer_->Executor();
        }

        /**
         * @brief 客户端发送简化 CONNECT 请求。
         * @param Host 握手使用的主机名称，须保持有效且不变至协程完成。
         * @return 等待请求写入；成功表示握手请求已写完，失败返回错误，异常向调用方传播。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto WriteHandshake(std::string_view Host)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!NextLayer_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            Handshaken_ = false;
            PendingWire_.clear();
            PendingOffset_ = 0;
            PendingFailure_ = {};
            std::string Header = "CONNECT " + std::string(Host) + " HTTP/2\r\n";
            if (!Config_.Path.empty()) Header += ":path: " + Config_.Path + "\r\n";
            if (!Config_.ServiceName.empty()) Header += ":service: " + Config_.ServiceName + "\r\n";
            Header += "\r\n";
            const auto Sent = co_await SendBytes(AsU8(Header));
            if (!Sent) co_return std::unexpected(Sent.error());
            Handshaken_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 服务端解析简化 CONNECT 请求。
         * @param[out] Host 接收请求主机名称；须保持有效至协程完成，失败时可能已更新。
         * @return 等待读取和校验；成功表示请求已接受，失败返回错误及可用原生原因。
         * @details 成功时保留预读数据及同次读取终态。
         * @note 调用方须持有本对象至协程完成。
         */
        [[nodiscard]] auto ReadHandshake(std::string &Host)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!NextLayer_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            Handshaken_ = false;
            PendingWire_.clear();
            PendingOffset_ = 0;
            PendingFailure_ = {};
            std::array<std::uint8_t, 256> Chunk{};
            std::string Header;
            Prism::Fault::Failure ReadFailure;
            for (int Index = 0; Index < 16; ++Index)
            {
                const auto Part = co_await NextLayer_->ReadSome(AsBytes(std::span<std::uint8_t>(Chunk)));
                if (Part.Bytes > Chunk.size())
                    co_return std::unexpected(
                        Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                if (Part.Bytes != 0)
                    Header.append(reinterpret_cast<const char *>(Chunk.data()), Part.Bytes);
                if (Part.Failure.Failed())
                {
                    ReadFailure = Part.Failure;
                    PendingFailure_ = Part.Failure;
                }
                if (Header.find("\r\n\r\n") != std::string::npos) break;
                if (ReadFailure.Failed())
                {
                    break;
                }
                if (Part.Bytes == 0)
                {
                    ReadFailure = {Prism::Fault::Code::Eof};
                    PendingFailure_ = ReadFailure;
                    break;
                }
            }
            const auto HeaderEnd = Header.find("\r\n\r\n");
            if (HeaderEnd == std::string::npos)
            {
                if (ReadFailure.Failed()) co_return std::unexpected(ReadFailure);
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            }
            if (Header.find("CONNECT ") != 0)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            const auto FirstLineEnd = Header.find("\r\n");
            if (FirstLineEnd == std::string::npos || FirstLineEnd > HeaderEnd)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            const auto HostEnd = Header.find(' ', 8);
            if (HostEnd == std::string::npos || HostEnd > FirstLineEnd || HostEnd == 8)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            Host = Header.substr(8, HostEnd - 8);
            if ((!Config_.Path.empty() && HeaderValue(Header, ":path") != Config_.Path) ||
                (!Config_.ServiceName.empty() && HeaderValue(Header, ":service") != Config_.ServiceName))
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
            PreserveHandshakeTail(Header, HeaderEnd + 4);
            Handshaken_ = true;
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 优先交付握手预读数据，再从底层部分读取。
         * @param[out] Buffer 接收缓冲，须保持有效至完成处理返回。
         * @param Handler 接收读取字节数和错误的完成回调。
         * @details 非空读取在预读耗尽后交付保存的终态。
         */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_ || (!Handshaken_ && !PendingFailure_.Failed()))
            {
                Prism::IoCarrier::PostResult(
                    Executor(),
                    std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            if (Buffer.empty() || PendingOffset_ < PendingWire_.size())
            {
                Prism::IoCarrier::PostResult(Executor(), std::move(Handler), TakePending(Buffer));
                return;
            }
            if (PendingFailure_.Failed())
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler), Prism::IoResult{0, PendingFailure_});
                return;
            }
            if (!Handshaken_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(), std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->ReadSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 向底层传输提交部分写入。
         * @param Buffer 待写数据，须保持有效且不变至完成处理返回。
         * @param Handler 接收写入字节数和错误的完成回调。
         * @details 未握手或传输为空时交付 NotOpen。
         */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (!NextLayer_ || !Handshaken_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(),
                    std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->WriteSome(Buffer, std::move(Handler));
        }

        /**
         * @brief 将写半关闭转交底层载体。
         * @param Handler 接收半关闭结果的回调；底层载体为空时交付 NotOpen。
         */
        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (!NextLayer_)
            {
                Prism::IoCarrier::PostResult(
                    Executor(),
                    std::move(Handler),
                    Prism::IoResult{0, Prism::Fault::FromNative(make_error_code(Error::NotOpen))});
                return;
            }
            NextLayer_->WriteShutdown(std::move(Handler));
        }

        /**
         * @brief 清除握手状态并请求底层关闭。
         * @return 底层缺失或关闭请求成功时返回空结果，否则返回底层错误。
         * @note 实际退出由 Activity()->Drain() 另行等待。
         */
        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Handshaken_ = false;
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Close();
        }

        /**
         * @brief 可重复请求取消底层挂起操作。
         * @return 底层缺失或取消请求成功时返回空结果，否则返回底层错误。
         */
        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            if (!NextLayer_)
            {
                return {};
            }
            return NextLayer_->Cancel();
        }

        /**
         * @brief 获取底层载体的可写观察指针。
         * @return 借用指针；载体为空时返回空指针，使用期间须保持载体存活。
         */
        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoCarrier * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 获取底层载体的只读观察指针。
         * @return 借用指针；载体为空时返回空指针，使用期间须保持载体存活。
         */
        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoCarrier * override
        {
            return NextLayer_.get();
        }

        /**
         * @brief 移出底层载体的共享句柄并清除握手状态。
         * @return 原有载体句柄；未持有载体时为空。
         */
        [[nodiscard]] auto Release()
            -> SharedIoCarrier override
        {
            Handshaken_ = false;
            return std::move(NextLayer_);
        }

    private:
        /**
         * @brief 选择构造时保存的执行器。
         * @param Upstream 调用期间借用的底层句柄。
         * @return 底层存在时返回其执行器，否则返回空执行器。
         */
        [[nodiscard]] static auto SelectInitialExecutor(const SharedIoCarrier& Upstream)
            -> Net::any_io_executor
        {
            if (Upstream)
            {
                return Upstream->Executor();
            }
            return Net::any_io_executor{};
        }

        /**
         * @brief 写完握手载荷并保留底层失败。
         * @param Data 借用的待写字节，须保持有效且不变至协程完成。
         * @return 等待写入结束；全部写入时成功，否则返回错误。
         * @note 失败前可能已写入部分字节。
         */
        [[nodiscard]] auto SendBytes(std::span<const std::uint8_t> Data) const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            if (!NextLayer_)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            std::size_t Offset = 0;
            while (Offset < Data.size())
            {
                const auto Part = co_await NextLayer_->WriteSome(AsBytes(Data.subspan(Offset)));
                if (Part.Failure.Failed()) co_return std::unexpected(Part.Failure);
                const auto Remaining = Data.size() - Offset;
                if (Part.Bytes == 0)
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
                if (Part.Bytes > Remaining)
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                Offset += Part.Bytes;
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 消费握手超读缓冲。
         * @param[out] Buffer 调用期间借用的接收缓冲。
         * @return 已复制的字节数与成功结果；空缓冲或已消费完时字节数为 0。
         */
        [[nodiscard]] auto TakePending(std::span<std::byte> Buffer)
            -> Prism::IoResult
        {
            if (Buffer.empty() || PendingOffset_ >= PendingWire_.size())
            {
                return {0, {}};
            }
            const auto Count = (std::min)(Buffer.size(), PendingWire_.size() - PendingOffset_);
            std::memcpy(Buffer.data(), PendingWire_.data() + PendingOffset_, Count);
            PendingOffset_ += Count;
            if (PendingOffset_ == PendingWire_.size())
            {
                PendingWire_.clear();
                PendingOffset_ = 0;
            }
            return {Count, {}};
        }

        /**
         * @brief 复制握手读取中位于指定偏移后的字节。
         * @param Data 调用期间借用的握手输入。
         * @param Offset 要保留的首字节位置；到达或超过末尾时保留空缓冲。
         */
        auto PreserveHandshakeTail(const std::string &Data, std::size_t Offset)
            -> void
        {
            PendingWire_.clear();
            PendingOffset_ = 0;
            if (Offset < Data.size())
            {
                const auto *Begin = reinterpret_cast<const std::byte *>(Data.data() + Offset);
                PendingWire_.assign(Begin, Begin + (Data.size() - Offset));
            }
        }

        /**
         * @brief 查找指定名称的握手头字段值并移除前导空格。
         * @param Header 调用期间借用的握手头。
         * @param Name 调用期间借用的字段名称。
         * @return 借用 Header 的字段值视图；未找到或值为空时返回空视图。
         * @note 本函数为 noexcept；内部字符串分配异常会导致终止。
         */
        [[nodiscard]] static auto HeaderValue(std::string_view Header,
                                               std::string_view Name) noexcept
            -> std::string_view
        {
            std::size_t Begin = 0;
            while (Begin < Header.size())
            {
                const auto End = Header.find("\r\n", Begin);
                if (End == std::string_view::npos)
                {
                    return {};
                }
                const auto Line = Header.substr(Begin, End - Begin);
                const auto Prefix = std::string(Name) + ":";
                if (Line.starts_with(Prefix))
                {
                    auto Value = Line.substr(Prefix.size());
                    while (!Value.empty() && (Value.front() == ' ' || Value.front() == '\t'))
                    {
                        Value.remove_prefix(1);
                    }
                    return Value;
                }
                Begin = End + 2;
            }
            return {};
        }

        /** @brief 共享持有的底层传输。 */
        SharedIoCarrier NextLayer_;
        /** @brief 按值持有的握手配置。 */
        Config Config_;
        /** @brief 请求发送或校验成功后设置的握手完成标志。 */
        bool Handshaken_{false};
        /** @brief 握手读取超出的后续数据。 */
        std::vector<std::byte> PendingWire_;
        /** @brief 下一次读取在预读数据中的消费位置。 */
        std::size_t PendingOffset_{0};
        /** @brief 握手同次读取保存的终态，预读数据耗尽后持续交付。 */
        Prism::Fault::Failure PendingFailure_{};
    };

    /// 流连接共享指针（默认内存策略）
    using SharedConn = std::shared_ptr<Conn<>>;

    static_assert(Prism::IoCarrierLike<Conn<>>);

} // namespace Prism::Gun
