/** @file AdmitKit.hpp @brief Hysteria2 admission 测试的脚本化 QUIC 流与数据报提供者。 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>
#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <TestSupport/Prism/Provider/QuicStreamAct.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 提供预设 QUIC 流输入的测试提供者。 */
    class ScriptedStreamProvider final : public Prism::Quic::StreamProvider
    {
    public:
        ScriptedStreamProvider(Net::any_io_executor Executor, std::vector<std::byte> Wire)
            : Executor_(std::move(Executor)), Chunks_{std::move(Wire)},
              Activity_(std::make_shared<Prism::Testing::Quic::StreamAction>(Executor_))
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::TransportAction> override
        {
            return Activity_;
        }

        [[nodiscard]] auto Read(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            if (Chunks_.empty() || Closed_)
            {
                co_return 0;
            }
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            const auto Count = (std::min)(Buffer.size(), Chunks_.front().size());
            std::copy_n(Chunks_.front().begin(), Count, Buffer.begin());
            Chunks_.front().erase(Chunks_.front().begin(),
                Chunks_.front().begin() + static_cast<std::ptrdiff_t>(Count));
            if (Chunks_.front().empty())
            {
                Chunks_.erase(Chunks_.begin());
            }
            co_return Count;
        }

        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            Writes_.emplace_back(Buffer.begin(), Buffer.end());
            co_return Buffer.size();
        }

        [[nodiscard]] auto Close()
            -> Prism::Quic::StreamProvider::ControlResult override
        {
            Closed_ = true;
            Activity_->CompleteClose();
            return {};
        }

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

        [[nodiscard]] auto StreamId() const noexcept
            -> std::int64_t override
        {
            return StreamId_;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        std::int64_t StreamId_{1};
        bool Closed_{false};
        bool WriteShutdown_{false};
        std::vector<std::vector<std::byte>> Writes_;

    private:
        Net::any_io_executor Executor_;
        std::vector<std::vector<std::byte>> Chunks_;
        std::shared_ptr<Prism::Testing::Quic::StreamAction> Activity_;
    };

    /** @brief 提供预设终态的数据报测试提供者。 */
    class ScriptedDatagramProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        explicit ScriptedDatagramProvider(Net::any_io_executor Executor, std::error_code Terminal = {})
            : Executor_(std::move(Executor)), Terminal_(Terminal)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            if (Closed_ || Chunks_.empty())
            {
                Error = Terminal_;
                co_return 0;
            }
            const auto Count = (std::min)(Buffer.size(), Chunks_.front().size());
            std::copy_n(Chunks_.front().begin(), Count, Buffer.begin());
            Chunks_.front().erase(Chunks_.front().begin(),
                Chunks_.front().begin() + static_cast<std::ptrdiff_t>(Count));
            if (Chunks_.front().empty())
            {
                Chunks_.erase(Chunks_.begin());
            }
            co_return Count;
        }

        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error = SendFailure_;
            if (Error)
                co_return 0;
            Sends_.emplace_back(Buffer.begin(), Buffer.end());
            co_return Buffer.size();
        }

        auto Close()
            -> void override
        {
            Closed_ = true;
        }

        auto Cancel()
            -> void override
        {
            Canceled_ = true;
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Closed_;
        }

        Net::any_io_executor Executor_;
        std::error_code Terminal_;
        std::error_code SendFailure_;
        std::vector<std::vector<std::byte>> Chunks_;
        std::vector<std::vector<std::byte>> Sends_;
        bool Closed_{false};
        bool Canceled_{false};
    };
} // namespace
