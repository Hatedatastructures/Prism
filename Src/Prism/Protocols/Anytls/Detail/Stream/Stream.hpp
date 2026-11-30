/** @file Stream.hpp @brief AnyTLS 虚拟流的 owning 数据队列、整帧输出和 tracked FIN。 */
#pragma once
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Protocols/Anytls/Detail/Session/State.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>

#include <cstring>

namespace Prism::Anytls::Detail
{
    class StreamTransport final : public Prism::Transmission
    {
    public:
        struct Input final
        {
            std::shared_ptr<State> Root;
            std::shared_ptr<StreamState> Stream;
            std::vector<std::byte> Preread;
        };
        explicit StreamTransport(Input Value)
            : Prism::Transmission(Value.Root ? Value.Root->Executor : Net::any_io_executor{}),
              Root_(std::move(Value.Root)), Stream_(std::move(Value.Stream)),
              Pending_(std::move(Value.Preread))
        {
        }
        auto Executor() const -> Net::any_io_executor override
        {
            return Root_->Executor;
        }
        /** @brief 部分读取；结果与借用沿正式前门交付一次。 */
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            Initiate<ReadWork>(
                StreamRead{std::static_pointer_cast<StreamTransport>(Transmission::shared_from_this()),
                    Buffer},
                std::move(Handler));
        }
        /** @brief 部分写入；保留底层短写语义。 */
        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Initiate<WriteWork>(
                StreamWrite{std::static_pointer_cast<StreamTransport>(Transmission::shared_from_this()),
                    Buffer},
                std::move(Handler));
        }
        /** @brief 真实写半关闭：发送 tracked FIN；反向读取仍然可用。 */
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            SendFin();
            Prism::Transmission::PostResult(Executor(), std::move(Handler), Prism::IoResult{0, {}});
        }
        /** @brief 关闭流：置位 Closed、唤醒接收方并发送 FIN。 */
        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            if (!Closed_)
            {
                Closed_ = true;
                Stream_->CloseInput();
                SendFin();
            }
            return {};
        }
        /** @brief 取消挂起接收；不改变已经确立的 FIN 事实。 */
        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            Stream_->CloseInput();
            return {};
        }
        auto IsOpen() const -> bool override
        {
            return !Closed_ && !Root_->Stopping.load();
        }
        [[nodiscard]] auto AcquireRelayStream() -> std::unique_ptr<Prism::Transport::IByteStream> override
        {
            return std::make_unique<RelayByteStream>(this);
        }

    private:
        class RelayByteStream final : public Prism::Transport::IByteStream
        {
        public:
            explicit RelayByteStream(StreamTransport* Owner) noexcept : Owner_(Owner)
            {
            }

            [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                co_return co_await Owner_->ReadRelay(Buffer);
            }

            [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
                -> Net::awaitable<Prism::IoResult> override
            {
                co_return co_await Owner_->WriteRelay(Buffer);
            }

            [[nodiscard]] auto ShutdownWrite()
                -> Net::awaitable<Prism::Transport::IByteStream::ControlResult> override
            {
                co_return co_await Owner_->ShutdownWriteRelay();
            }

            [[nodiscard]] auto Executor() const -> Net::any_io_executor override
            {
                return Owner_->Executor();
            }

        private:
            StreamTransport* Owner_;
        };

        [[nodiscard]] auto ReadRelay(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
        {
            std::error_code Error;
            const auto Count = co_await ReadPartial(Buffer, Error);
            co_return Prism::IoResult{Count, Prism::Fault::FromNative(Error)};
        }

        [[nodiscard]] auto WriteRelay(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
        {
            // 窗口级融合：relay 一次交付的读窗口可能覆盖多个 65535 帧；
            // 全部编码进共享批次后末尾只冲刷一次，物理写次数随窗口帧数摊薄。
            if (Closed_ || Stream_->FinSent || Root_->Stopping.load())
            {
                co_return Prism::IoResult{0, {Prism::Fault::Code::IoError}};
            }
            std::size_t Count = 0;
            while (Count < Buffer.size())
            {
                const auto Size = (std::min)(Buffer.size() - Count, std::size_t{65535});
                const auto Result =
                    co_await Root_->Writer->QueueWindow(
                        FrameView{Command::Push, Stream_->Id, Buffer.subspan(Count, Size)},
                        Count + Size == Buffer.size());
                if (Result.Failure.Failed())
                {
                    Root_->RecordTerminalFailure(Result.Failure);
                    Root_->Stop();
                    co_return Prism::IoResult{Count, Result.Failure};
                }
                Count += Result.PayloadBytes;
            }
            co_return Prism::IoResult{Count, {}};
        }

        [[nodiscard]] auto ShutdownWriteRelay()
            -> Net::awaitable<Prism::Transport::IByteStream::ControlResult>
        {
            if (Stream_->FinSent || Stream_->IsInputTerminated() || Root_->Stopping.load())
                co_return Prism::Transport::IByteStream::ControlResult{};
            Stream_->FinSent = true;
            const auto Flushed = co_await Root_->Writer->Flush();
            if (!Flushed)
            {
                Root_->RecordTerminalFailure(Flushed.error());
                Root_->Stop();
                co_return std::unexpected(Flushed.error());
            }
            const auto Result = co_await Root_->Writer->Send({Command::Fin, Stream_->Id});
            if (Result.Failure.Failed())
            {
                Root_->RecordTerminalFailure(Result.Failure);
                Root_->Stop();
                co_return std::unexpected(Result.Failure);
            }
            co_return Prism::Transport::IByteStream::ControlResult{};
        }

        /** @brief 仅普通 relay 的已排空 peer FIN 触发双向取消。 */
        [[nodiscard]] auto ShouldCancelAfterInput(const boost::system::error_code Error) const noexcept -> bool
        {
            if (Error != Net::experimental::error::channel_closed) return false;
            if (!Stream_->IsInputTerminated()) return false;
            if (Stream_->Nested) return false;
            return !Root_->Stopping.load();
        }

        /** @brief 原协程体：部分读取，保留预读队列与 EOF 语义。 */
        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            if (Offset_ == Pending_.size())
            {
                Pending_.clear();
                Offset_ = 0;
                if (Closed_)
                {
                    Error = Prism::Fault::Code::Eof;
                    co_return 0;
                }
                boost::system::error_code Received;
                Pending_ =
                    co_await Stream_->Data->async_receive(Net::redirect_error(Net::use_awaitable, Received));
                if (Received)
                {
                    // 普通 relay 按顺序写完上一段后才再次读；此时才允许 FIN 取消反向任务。
                    if (ShouldCancelAfterInput(Received))
                    {
                        Stream_->Cancel();
                    }
                    Error = Prism::Fault::Code::Eof;
                    co_return 0;
                }
            }
            const auto Count = (std::min)(Buffer.size(), Pending_.size() - Offset_);
            std::memcpy(Buffer.data(), Pending_.data() + Offset_, Count);
            Offset_ += Count;
            if (Offset_ == Pending_.size())
            {
                // 已复制到调用方的转发缓冲；下一帧从 channel 移交新内存，无需保留旧帧容量。
                std::vector<std::byte>().swap(Pending_);
                Offset_ = 0;
            }
            Error.clear();
            co_return Count;
        }
        /** @brief 原协程体：部分写入，保留短写与队列交付语义。 */
        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            if (Closed_ || Stream_->FinSent || Root_->Stopping.load())
            {
                Error = Prism::Fault::Code::IoError;
                co_return 0;
            }
            const auto Size = (std::min)(Buffer.size(), std::size_t{65535});
            const auto Result =
                co_await Root_->Writer->QueueView(FrameView{Command::Push, Stream_->Id, Buffer.first(Size)});
            if (Result.Failure.Failed())
            {
                Root_->RecordTerminalFailure(Result.Failure);
                Root_->Stop();
            }
            Error = Prism::Fault::ToNative(Result.Failure);
            co_return Result.PayloadBytes;
        }
        struct StreamRead final
        {
            std::shared_ptr<StreamTransport> Owner;
            std::span<std::byte> Buffer;
        };
        struct StreamWrite final
        {
            std::shared_ptr<StreamTransport> Owner;
            std::span<const std::byte> Buffer;
        };
        struct ReadWork final
        {
            template <class State>
            auto operator()(State Operation, StreamRead Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->ReadPartial(Input.Buffer, Error), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };
        struct WriteWork final
        {
            template <class State>
            auto operator()(State Operation, StreamWrite Input) const -> void
            {
                Prism::Transmission::ConfigureIo(Operation);
                if (!Input.Owner)
                    co_return std::tuple{Prism::IoResult{0, {Prism::Fault::Code::InvalidArgument}}};
                std::error_code Error;
                const auto Count = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->WritePartial(Input.Buffer, Error), Net::deferred);
                co_return std::tuple{Prism::IoResult{Count, Prism::Fault::FromNative(Error)}};
            }
        };
        template <class Work, class Input>
        auto Initiate(Input Value, Completion Handler) -> void
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(Work{}, Executor()), Handler, std::move(Value));
        }

        static auto Finish(std::shared_ptr<State> Root, std::shared_ptr<StreamState> Stream)
            -> Net::awaitable<void>
        {
            if (Root->Stopping.load() || Stream->IsInputTerminated())
                co_return;
            const auto Result = co_await Root->Writer->Send({Command::Fin, Stream->Id});
            if (Result.Failure.Failed())
            {
                Root->RecordTerminalFailure(Result.Failure);
                Root->Stop();
            }
        }
        auto SendFin() -> void
        {
            if (Stream_->FinSent || Stream_->IsInputTerminated() || Root_->Stopping.load())
                return;
            Stream_->FinSent = true;
            Prism::Lifecycle::TaskRequest Request{.Context = Prism::Lifecycle::FromParent(Stream_->Identity),
                .StartOnSubmit = true};
            const auto Started = Stream_->Tasks->SpawnTracked(std::move(Request), Finish(Root_, Stream_));
            if (!Started)
            {
                Root_->RecordTerminalFailure(Started.error());
                Root_->Stop();
            }
        }
        std::shared_ptr<State> Root_;
        std::shared_ptr<StreamState> Stream_;
        std::vector<std::byte> Pending_;
        std::size_t Offset_{0};
        bool Closed_{false};
    };
} // namespace Prism::Anytls::Detail
