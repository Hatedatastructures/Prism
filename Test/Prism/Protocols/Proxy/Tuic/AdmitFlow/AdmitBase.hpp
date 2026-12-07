/**
 * @file AdmitBase.hpp
 * @brief TUIC 准入测试共用的脚本传输和认证辅助。
 */
#pragma once

#include <Prism/Account/Account.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/IoBridge.hpp>
#include <Prism/Protocols/Proxy/Tuic/Admission.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <TestSupport/Prism/Provider/QuicStreamAct.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "../AdmitClose/ScriptIo.hpp"
#include "AssocHelp.hpp"

namespace
{
    /** @brief 无载荷的单次测试门控通道。 */
    using Gate = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 认证消息使用的固定测试 UUID。 */
    constexpr std::array<std::uint8_t, Prism::Tuic::UuidLen> TestUuid{0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b,
        0x12, 0xd3, 0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
    /** @brief 测试密钥导出使用的上下文。 */
    constexpr std::string_view ExporterContext{"exporter-password"};
    /** @brief 测试账户使用的固定密码。 */
    constexpr std::string_view StaticPassword{"static-password"};

    /** @brief 把 typed 脚本结果适配到现有 QUIC provider 的原生错误边界。 */
    class ScriptedStreamProvider final : public Prism::Quic::StreamProvider
    {
    public:
        /**
         * @brief 创建绑定脚本传输和独立活动的流。
         * @param TransmissionValue 非空脚本传输。
         */
        explicit ScriptedStreamProvider(std::shared_ptr<ScriptIo> TransmissionValue)
            : Transmission_(std::move(TransmissionValue)),
              Activity_(std::make_shared<Prism::Testing::Quic::StreamAction>(Transmission_->Executor(),
                  Transmission_->Activity())),
              StreamId_(NextStreamId_.fetch_add(1, std::memory_order_relaxed))
        {
        }

        /**
         * @brief 获取脚本传输执行器。
         * @return 脚本传输的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Transmission_->Executor();
        }

        /**
         * @brief 获取 provider 活动句柄。
         * @return 跟踪操作和关闭的活动句柄。
         */
        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        /**
         * @brief 从脚本传输读取一部分字节。
         * @param[out] Buffer 接收缓冲，须保持有效至协程完成。
         * @param[out] ErrorCode 接收失败，须保持有效至协程完成。
         * @return 等待读取结束，返回脚本传输交付的字节数。
         */
        [[nodiscard]] auto Read(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                ErrorCode = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                co_return 0;
            }
            const auto Result = co_await Transmission_->ReadPartial(Buffer);
            ErrorCode = Prism::Fault::ToNative(Result.Failure);
            co_return Result.Bytes;
        }

        /**
         * @brief 向脚本传输写入一部分字节。
         * @param Buffer 输入字节，须保持有效且不变至协程完成。
         * @param[out] ErrorCode 接收失败，须保持有效至协程完成。
         * @return 等待写入结束，返回脚本传输交付的字节数。
         */
        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                ErrorCode = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
                co_return 0;
            }
            const auto Result = co_await Transmission_->WritePartial(Buffer);
            ErrorCode = Prism::Fault::ToNative(Result.Failure);
            co_return Result.Bytes;
        }

        /**
         * @brief 取消脚本传输、关闭它并完成 provider 关闭活动。
         * @return 关闭及取消均成功时返回成功，否则返回首个失败。
         */
        [[nodiscard]] auto Close()
            -> Prism::Quic::StreamProvider::ControlResult override
        {
            if (Closed_)
            {
                return {};
            }
            Closed_ = true;
            const auto Cancel = Transmission_->Cancel();
            const auto Closed = Transmission_->Close();
            if (!Closed)
            {
                Activity_->FailClose(Closed.error());
                return std::unexpected(Closed.error());
            }
            Activity_->CompleteClose();
            if (!Cancel)
            {
                return std::unexpected(Cancel.error());
            }
            return {};
        }

        /**
         * @brief 记录写半关闭已提交。
         * @return 等待活动许可；封印时返回 Canceled。
         */
        auto ShutdownWrite()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            WriteShutdown_ = true;
            co_return Prism::Quic::StreamProvider::ShutdownResult{};
        }

        /**
         * @brief 验证写半关闭已提交。
         * @return 等待检查；活动已封印返回 Canceled，未半关闭返回 InvalidArgument，否则成功。
         * @note 只检查本地标记，不等待对端确认。
         */
        auto WaitForWriteAcknowledgement()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            if (!WriteShutdown_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            co_return Prism::Quic::StreamProvider::ShutdownResult{};
        }

        /**
         * @brief 获取分配后的测试流标识。
         * @return 从静态计数器取得的标识。
         */
        [[nodiscard]] auto StreamId() const noexcept
            -> std::int64_t override
        {
            return StreamId_;
        }

        /**
         * @brief 查询本地或脚本传输关闭状态。
         * @return 任一方已关闭时返回 true。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_ || !Transmission_->IsOpen();
        }

        /** @brief 设置对端 FIN 标记；当前替身不读取该标记。 */
        auto MarkPeerFin() noexcept
            -> void
        {
            PeerFin_ = true;
        }

    private:
        /** @brief 为新建 provider 分配单调流标识。 */
        inline static std::atomic<std::int64_t> NextStreamId_{1};
        /** @brief provider 借以执行脚本 I/O 的共享传输。 */
        std::shared_ptr<ScriptIo> Transmission_;
        /** @brief provider 操作与关闭活动。 */
        std::shared_ptr<Prism::Testing::Quic::StreamAction> Activity_;
        /** @brief 创建时分配的流标识。 */
        std::int64_t StreamId_{0};
        /** @brief 是否已调用 Close。 */
        bool Closed_{false};
        /** @brief 测试设置的远端 FIN 标记；当前不参与 IsClosed。 */
        bool PeerFin_{false};
        /** @brief 是否已提交写半关闭。 */
        bool WriteShutdown_{false};
    };

    /** @brief 同时保留计数传输 owner 与 Admission 所有的 provider owner。 */
    struct ScriptedStream final
    {
        /** @brief 独立计数的脚本传输 owner。 */
        std::shared_ptr<ScriptIo> Transmission;
        /** @brief Admission 持有的 provider owner。 */
        std::shared_ptr<ScriptedStreamProvider> Provider;
    };

    /**
     * @brief 创建具有原始 wire 输入与独立传输计数的脚本 QUIC 流。
     * @param Executor 脚本传输和 provider 使用的执行器。
     * @param Input 按值移交的预设读取字节。
     * @param WaitAtEnd 输入耗尽后是否等待关闭或取消。
     * @return 同时持有传输和 provider 的脚本流。
     */
    [[nodiscard]] auto MakeScriptedStream(Net::any_io_executor Executor, std::vector<std::byte> Input = {},
        bool WaitAtEnd = false)
        -> ScriptedStream
    {
        auto TransmissionValue = std::make_shared<ScriptIo>(std::move(Executor), std::move(Input), WaitAtEnd);
        auto Provider = std::make_shared<ScriptedStreamProvider>(TransmissionValue);
        return {std::move(TransmissionValue), std::move(Provider)};
    }

    /** @brief 按预设输入模拟 QUIC 数据报提供者。 */
    class ScriptedDatagramProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        /**
         * @brief 创建按预设载荷返回一次的提供者。
         * @param Executor 操作执行器。
         * @param Input 按值移交的预设载荷。
         */
        ScriptedDatagramProvider(Net::any_io_executor Executor, std::vector<std::byte> Input)
            : Executor_(std::move(Executor)), Input_(std::move(Input))
        {
        }

        /**
         * @brief 获取提供者执行器。
         * @return 构造时保存的执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        /**
         * @brief 交付一次预设数据报或预置终态。
         * @param[out] Buffer 接收载荷，须保持有效至协程完成。
         * @param[out] ErrorCode 接收失败，须保持有效至协程完成。
         * @return 等待读取；首次成功返回载荷长度，关闭、重复读取或载荷超限时返回零并设置错误。
         */
        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            ++ReceiveCalls_;
            if (Closed_)
            {
                ErrorCode = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            if (Consumed_)
            {
                ErrorCode = TerminalError_;
                co_return 0;
            }
            if (Input_.size() > Buffer.size())
            {
                ErrorCode = std::make_error_code(std::errc::message_size);
                co_return 0;
            }
            std::copy(Input_.begin(), Input_.end(), Buffer.begin());
            Consumed_ = true;
            ErrorCode.clear();
            co_return Input_.size();
        }

        /**
         * @brief 保存一次完整发送。
         * @param Buffer 待保存字节，须保持有效且不变至协程完成。
         * @param[out] ErrorCode 接收结果，须保持有效至协程完成；成功时清除。
         * @return 等待保存结束，返回完整长度。
         * @note 不检查关闭或取消标记。
         */
        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t> override
        {
            Sent_.assign(Buffer.begin(), Buffer.end());
            ++SendCalls_;
            ErrorCode.clear();
            co_return Buffer.size();
        }

        /** @brief 设置关闭标记。 */
        auto Close()
            -> void override
        {
            Closed_ = true;
        }

        /** @brief 增加取消调用计数；当前不改变提供者状态。 */
        auto Cancel()
            -> void override
        {
            ++CancelCalls_;
        }

        /**
         * @brief 查询关闭标记。
         * @return Close 已调用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        /**
         * @brief 查询接收调用次数。
         * @return Receive 已经执行的次数。
         */
        [[nodiscard]] auto ReceiveCalls() const noexcept
            -> std::size_t
        {
            return ReceiveCalls_;
        }

        /**
         * @brief 查询成功发送次数。
         * @return Send 已经执行的次数。
         */
        [[nodiscard]] auto SendCalls() const noexcept
            -> std::size_t
        {
            return SendCalls_;
        }

        /**
         * @brief 查询取消调用次数。
         * @return Cancel 已经执行的次数。
         */
        [[nodiscard]] auto CancelCalls() const noexcept
            -> std::size_t
        {
            return CancelCalls_;
        }

        /**
         * @brief 借用最近一次发送载荷。
         * @return 有效期不超过本对象的只读引用，后续发送会更新内容。
         */
        [[nodiscard]] auto Sent() const noexcept
            -> const std::vector<std::byte>&
        {
            return Sent_;
        }

        /**
         * @brief 设置重复读取后交付的终态。
         * @param Value 首次载荷已交付且未关闭时，后续 Receive 返回的错误。
         */
        auto SetTerminalError(std::error_code Value) noexcept
            -> void
        {
            TerminalError_ = Value;
        }

    private:
        /** @brief 提供者操作使用的执行器。 */
        Net::any_io_executor Executor_;
        /** @brief 只交付一次的预设载荷。 */
        std::vector<std::byte> Input_;
        /** @brief 最近一次发送保存的字节。 */
        std::vector<std::byte> Sent_{};
        /** @brief Receive 已经执行的次数。 */
        std::size_t ReceiveCalls_{0};
        /** @brief Send 已经执行的次数。 */
        std::size_t SendCalls_{0};
        /** @brief Cancel 已经执行的次数。 */
        std::size_t CancelCalls_{0};
        /** @brief 预设载荷消费后返回的终态。 */
        std::error_code TerminalError_{std::make_error_code(std::errc::operation_canceled)};
        /** @brief 预设载荷是否已交付。 */
        bool Consumed_{false};
        /** @brief 是否已调用 Close。 */
        bool Closed_{false};
    };

    /** @brief 包装凭据索引并记录认证调用次数。 */
    class CountingAuthenticator final : public Prism::AuthPort
    {
    public:
        /**
         * @brief 包装凭据索引并建立调用计数。
         * @param View 按值持有的凭据索引视图。
         */
        explicit CountingAuthenticator(Prism::Account::CredentialIndexView View) : View_(std::move(View))
        {
        }

        /**
         * @brief 查询凭据是否可由索引识别。
         * @param Credential 调用期间借用的凭据。
         * @return 成功返回是否可识别，失败返回索引错误。
         */
        [[nodiscard]] auto InspectCredential(const Prism::Account::CredentialView& Credential) const noexcept
            -> std::expected<bool, Prism::Fault::Failure> override
        {
            return View_.InspectCredential(Credential);
        }

        /**
         * @brief 使用账户索引认证；可模拟成功但未交出租约。
         * @param Request 调用期间借用的认证请求。
         * @return 认证租约结果；DropLease 模式返回空租约。
         */
        [[nodiscard]] auto Authenticate(const Prism::AuthenticationRequest& Request) const noexcept
            -> Prism::AuthenticationResult override
        {
            ++Calls_;
            if (DropLease_)
            {
                // 旧契约用 Accepted 加空 Lease 表示“认证成功却没有交出 lease”；
                // 新契约唯一形状是 expected<AccountLease>，因此返回成功但空的 lease，
                // 让 admission 的 lease 门禁继续拒绝该连接。
                return Prism::Account::AccountLease{};
            }
            return View_.TryAcquire(Request);
        }

        /** @brief 让后续认证返回成功但空的租约。 */
        auto DropLease() noexcept
            -> void
        {
            DropLease_ = true;
        }

        /**
         * @brief 查询认证调用次数。
         * @return Authenticate 已经执行的次数。
         */
        [[nodiscard]] auto Calls() const noexcept
            -> std::size_t
        {
            return Calls_;
        }

    private:
        /** @brief 凭据识别和认证使用的索引视图。 */
        Prism::Account::CredentialIndexView View_;
        /** @brief 认证调用次数。 */
        mutable std::size_t Calls_{0};
        /** @brief 是否模拟成功但空租约。 */
        bool DropLease_{false};
    };

    /**
     * @brief 生成 admission 测试使用的确定性 exporter 输出。
     * @param[out] Output 接收输出字节。
     * @param Label 参与派生的标签；标签或输出为空时返回 false。
     * @param Context 参与派生长度的上下文。
     * @return 标签和输出均非空时返回 true。
     */
    [[nodiscard]] auto TestExporter(std::span<std::uint8_t> Output, std::span<const std::uint8_t> Label,
        std::string_view Context)
        -> bool
    {
        if (Label.empty() || Output.empty())
        {
            return false;
        }
        for (std::size_t Index = 0; Index < Output.size(); ++Index)
        {
            const auto LabelByte = Label[Index % Label.size()];
            Output[Index] = static_cast<std::uint8_t>(LabelByte ^ Context.size() ^ (Index * 17U));
        }
        return true;
    }

    /**
     * @brief 把动态字节向量转换为 std::byte。
     * @param Input 源字节。
     * @return 复制的拥有型字节。
     */
    [[nodiscard]] auto ToBytes(const std::vector<std::uint8_t>& Input)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result;
        Result.reserve(Input.size());
        for (const auto Value : Input)
        {
            Result.push_back(static_cast<std::byte>(Value));
        }
        return Result;
    }

    /**
     * @brief 把固定大小字节数组转换为 std::byte。
     * @tparam Size 数组长度。
     * @param Input 源数组。
     * @return 复制的拥有型字节。
     */
    template <std::size_t Size>
    [[nodiscard]] auto ToBytes(const std::array<std::uint8_t, Size>& Input)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result;
        Result.reserve(Input.size());
        for (const auto Value : Input)
        {
            Result.push_back(static_cast<std::byte>(Value));
        }
        return Result;
    }

    /**
     * @brief 构造与指定 exporter 上下文匹配的认证 wire。
     * @param Context exporter 上下文。
         * @return 拥有型认证帧；密钥导出失败时返回空向量。
     */
    [[nodiscard]] auto MakeAuthWire(std::string_view Context = ExporterContext)
        -> std::vector<std::byte>
    {
        std::array<std::uint8_t, Prism::Tuic::TokenLen> Token{};
        if (!TestExporter(Token, TestUuid, Context))
        {
            return {};
        }
        return ToBytes(Prism::Tuic::BuildAuthenticate(TestUuid, Token));
    }

    /**
     * @brief 构造 CONNECT 测试消息。
     * @return 拥有型 wire 字节。
     */
    [[nodiscard]] auto MakeConnectWire()
        -> std::vector<std::byte>
    {
        Prism::Tuic::Message Message;
        Message.Cmd = Prism::Tuic::CmdConnect;
        Message.dst = {Prism::Tuic::AddressType::Domain, "example.com", 443};
        return ToBytes(Prism::Tuic::Build(Message));
    }

    /**
     * @brief 构造 PACKET 测试消息。
     * @return 拥有型 wire 字节。
     */
    [[nodiscard]] auto MakePacketWire()
        -> std::vector<std::byte>
    {
        Prism::Tuic::Message Message;
        Message.Cmd = Prism::Tuic::CmdPacket;
        Message.dst = {Prism::Tuic::AddressType::Domain, "example.com", 53};
        constexpr std::string_view Payload{"request-payload"};
        Message.payload.assign(Payload.begin(), Payload.end());
        return ToBytes(Prism::Tuic::Build(Message));
    }

} // namespace
