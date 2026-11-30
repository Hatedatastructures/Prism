/** @file AeadByteStream.hpp @brief 以协议专属记录 codec 包装字节流的 AEAD 数据面。 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Transport/IByteStream.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Transport
{
    /**
     * @brief AEAD 记录 codec 的 typed 边界。
     * @details codec 只拥有协议 nonce、序号和认证状态；输入 span 借用至同步函数返回，输出由调用者
     *          提供并在返回前完成。Open 在输入不足时返回 NeedMore，不能把认证失败伪装成 NeedMore；
     *          Consumed 必须不超过输入长度。具体 SS2022/VMess wire 规则由协议模块适配，不在本类重复。
     */
    class AeadRecordCodec
    {
    public:
        struct DecodeResult final
        {
            std::size_t Consumed{0};
            bool NeedMore{false};
            bool EndOfStream{false};
        };

        virtual ~AeadRecordCodec() = default;

        /** @brief 将一段明文封成一个完整记录；失败时不推进 nonce。 */
        [[nodiscard]] virtual auto Seal(std::span<const std::byte> Plain, std::vector<std::byte>& Wire)
            -> std::expected<void, Prism::Fault::Failure> = 0;

        /** @brief 尝试打开一个或多个完整记录；输入不足只能返回 NeedMore。 */
        [[nodiscard]] virtual auto Open(std::span<const std::byte> Wire, std::vector<std::byte>& Plain)
            -> std::expected<DecodeResult, Prism::Fault::Failure> = 0;

        /** @brief 返回单条记录允许的最大明文长度，零表示 codec 无法用于流。 */
        [[nodiscard]] virtual auto MaxPlaintext() const noexcept -> std::size_t = 0;

        /**
         * @brief 生成写半关闭前的协议结束记录。
         * @details 没有结束 marker 的协议返回空；返回成功后 codec 进入不可继续写状态。
         */
        [[nodiscard]] virtual auto Finish(std::vector<std::byte>& Wire)
            -> std::expected<void, Prism::Fault::Failure>
        {
            Wire.clear();
            return {};
        }
    };

    /** @brief 创建 AEAD stream 所需的唯一底层 owner 和协议 codec。 */
    struct AeadByteStreamInput final
    {
        std::unique_ptr<IByteStream> Lower;
        std::unique_ptr<AeadRecordCodec> Codec;
        std::size_t MaxCipherBuffer{256U * 1024U};
        std::size_t ReadScratch{64U * 1024U};
    };

    /**
     * @brief 将协议专属 AEAD 记录转换为 IByteStream。
     * @details 本类是隔离的数据面组件，不改变既有 SS2022/VMess 握手或 wire。Lower 与 Codec 均由本类
     *          唯一拥有；ReadSome/WriteSome 的调用方 span 只借用到对应 awaitable 完成。读方向先排出已
     *          验证明文，再读取新的密文；认证失败、底层 EOF、Canceled 和 Native cause 各自保留。
     *          单条记录写出前不会向上层报告部分明文，避免短写后重试导致 nonce 重用。每方向最多一项
     *          操作，调用方须在同一 worker executor 串行使用；ShutdownWrite 先发 codec 结束记录，再只
     *          关闭 Lower 写方向，最终 socket 关闭仍由 Lower owner 负责。
     */
    class AeadByteStream final : public IByteStream
    {
    public:
        [[nodiscard]] static auto Create(AeadByteStreamInput Input)
            -> std::expected<std::unique_ptr<AeadByteStream>, Prism::Fault::Failure>;

        ~AeadByteStream() noexcept override = default;

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override;
        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override;
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override;

    private:
        explicit AeadByteStream(AeadByteStreamInput Input);

        [[nodiscard]] auto CopyPlain(std::span<std::byte> Buffer) noexcept -> std::size_t;
        auto RememberReadFailure(Prism::Fault::Failure Failure) noexcept -> void;
        auto RememberWriteFailure(Prism::Fault::Failure Failure) noexcept -> void;

        std::unique_ptr<IByteStream> Lower_;
        std::unique_ptr<AeadRecordCodec> Codec_;
        Net::any_io_executor Executor_;
        std::size_t MaxCipherBuffer_;
        std::size_t ReadScratch_;
        std::vector<std::byte> CipherBuffer_;
        std::vector<std::byte> PlainBuffer_;
        std::vector<std::byte> ReadScratchBuffer_;
        std::size_t PlainOffset_{0};
        Prism::Fault::Failure ReadFailure_{};
        Prism::Fault::Failure WriteFailure_{};
        bool CodecEof_{false};
        bool WriteShutdown_{false};
        bool ReadActive_{false};
        bool WriteActive_{false};
    };
} // namespace Prism::Transport
