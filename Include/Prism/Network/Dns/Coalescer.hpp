/**
 * @file Coalescer.hpp
 * @brief 合并相同域名和查询类型的并发 DNS 请求。
 * @details 合并器要求串行访问。
 */

#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "Config.hpp"

namespace Prism::Network::Dns
{

    template <typename Result>
    class Coalescer; // 前置声明：Flight 的友元授权

    /**
     * @struct CoalescerOptions
     * @brief single-flight 的并发数量和等待者预算。
     */
    struct CoalescerOptions
    {
        /** @brief 并发在途 flight 上限。 */
        std::size_t MaxFlights{4096};
        /** @brief 每个 flight 的等待者上限。 */
        std::size_t MaxWaitersPerFlight{64};
    };

    /**
     * @class Flight
     * @brief leader 与等待者共享的单次在途查询。
     * @tparam Result 各查询共享的结果类型。
     * @note 结果或失败发布后唤醒等待者；取得的结果 shared owner 可独立保活结果。
     */
    template <typename Result>
    class Flight
    {
    public:
        /**
         * @brief 构造 flight。
         * @param ex 用于等待定时器的执行器。
         * @param key 拥有型 domain:qtype 查询键。
         * @param maxWaiters 等待者额度上限；超出的等待者不再登记。
         */
        Flight(boost::asio::any_io_executor ex, std::string key, const std::size_t maxWaiters)
            : Key_(std::move(key)), Timer_(std::move(ex)), MaxWaiters_(maxWaiters)
        {
            Timer_.expires_at(std::chrono::steady_clock::time_point::max());
        }

        /**
         * @brief 借用查询键。
         * @return domain:qtype 视图；flight 存活期间有效。
         */
        [[nodiscard]] auto Key() const
            -> const std::string&
        {
            return Key_;
        }

        /**
         * @brief 借用等待定时器。
         * @return 定时器引用；flight 存活期间有效。
         * @note 定时器初值为 max，由结果发布或失败唤醒。
         */
        auto Timer()
            -> boost::asio::steady_timer&
        {
            return Timer_;
        }

        /**
         * @brief 查询结果或发布失败是否已完成。
         * @return 结果或发布失败已标记完成时为 true，否则为 false。
         */
        [[nodiscard]] auto Ready() const
            -> bool
        {
            return Ready_;
        }

        /**
         * @brief 结果发布失败时的首因；与 Ready 一起在同一执行域读取。
         * @return 已记录的发布失败；没有失败时返回成功值。
         */
        [[nodiscard]] auto PublicationFailure() const noexcept
            -> Fault::Failure
        {
            return PublicationFailure_;
        }

        /**
         * @brief 查询当前等待者数量。
         * @return 已登记且尚未归还的等待者数量。
         */
        [[nodiscard]] auto Waiters() const
            -> std::size_t
        {
            return Waiters_;
        }

        /**
         * @brief 预约一个等待者额度。
         * @return 额度内返回 true 并登记；达到上限返回 false。
         */
        [[nodiscard]] auto TryAcquireWaiter()
            -> bool
        {
            if (Waiters_ >= MaxWaiters_)
            {
                return false;
            }
            ++Waiters_;
            return true;
        }

        /**
         * @brief 注销一个等待者。
         * @details 计数已经为零时保持不变，避免无符号下溢。
         */
        void ReleaseWaiter()
        {
            if (Waiters_ > 0)
            {
                --Waiters_;
            }
        }

        /**
         * @brief 查询是否已标记待清理。
         * @return 已标记时返回 true，否则返回 false。
         */
        [[nodiscard]] auto PendingCleanup() const
            -> bool
        {
            return PendingCleanup_;
        }

        /**
         * @brief 设置待清理标记。
         */
        void MarkPendingCleanup()
        {
            PendingCleanup_ = true;
        }

    private:
        friend class Coalescer<Result>;

        /**
         * @brief 写入结果并唤醒全部等待者（仅 leader / Coalescer 调用）。
         * @param result 按值移动到共享结果槽的查询结果；分配失败会发布失败状态。
         */
        void Complete(Result&& result) noexcept
        {
            try
            {
                Result_ = std::make_shared<const Result>(std::move(result));
            }
            catch (const std::bad_alloc&)
            {
                PublicationFailure_ = {Fault::Code::ResourceUnavailable};
            }
            catch (...)
            {
                PublicationFailure_ = {Fault::Code::IoError};
            }
            WakeWaiters();
        }

        /**
         * @brief 在尚未完成时发布失败并尝试唤醒等待者。
         * @param Failure 要发布的失败；成功值会转换为 IoError。
         */
        void Fail(Fault::Failure Failure) noexcept
        {
            if (Ready_)
                return;
            if (Failure.Failed())
            {
                PublicationFailure_ = Failure;
            }
            else
            {
                PublicationFailure_ = Fault::Failure{Fault::Code::IoError};
            }
            WakeWaiters();
        }

        /** @brief 标记结果已发布并尝试取消定时器以唤醒等待者。 */
        void WakeWaiters() noexcept
        {
            Ready_ = true;
            try
            {
                (void)Timer_.cancel();
            }
            catch (...)
            {
                if (!PublicationFailure_.Failed())
                    PublicationFailure_ = {Fault::Code::IoError};
                try
                {
                    (void)Timer_.expires_at(std::chrono::steady_clock::now());
                }
                catch (...)
                {
                }
            }
        }

        /**
         * @brief 获取已发布结果的共享所有权。
         * @return 发布成功时返回结果；尚未完成或发布失败时返回空指针。
         */
        [[nodiscard]] auto PeekResult() const
            -> std::shared_ptr<const Result>
        {
            if (PublicationFailure_.Failed())
            {
                return nullptr;
            }
            return Result_;
        }

        /** @brief 清空结果槽；已取得的结果 owner 继续保活。 */
        void ClearResult()
        {
            Result_.reset();
        }

        /** @brief 此次查询的拥有型 domain:qtype 键。 */
        std::string Key_;
        /** @brief 用于唤醒此查询等待者的定时器。 */
        boost::asio::steady_timer Timer_;
        /** @brief 已发布的不可变结果；读取方须持有共享 owner。 */
        std::shared_ptr<const Result> Result_;
        /** @brief 结果发布失败的首因。 */
        Fault::Failure PublicationFailure_{};
        /** @brief 是否已标记结果或发布失败。 */
        bool Ready_{false};
        /** @brief 已登记且尚未归还的等待者数量。 */
        std::size_t Waiters_{0};
        /** @brief 是否已标记为待从合并器清理。 */
        bool PendingCleanup_{false};
        /** @brief 构造时冻结的等待者额度上限。 */
        std::size_t MaxWaiters_{0};
    };

    /**
     * @class Coalescer
     * @brief single-flight 合并器。
     * @tparam Result 各查询共享的结果类型。
     * @note 非线程安全，调用方须在同一执行域串行访问。
     */
    template <typename Result>
    class Coalescer
    {
    public:
        /** @brief 单个在途查询的类型。 */
        using FlightType = Flight<Result>;
        /** @brief 在途查询的共享 owner。 */
        using FlightPtr = std::shared_ptr<FlightType>;
        /** @brief 指向 flight 内部键的查询索引。 */
        using FlightMap =
            std::unordered_map<std::string_view, FlightPtr, TransparentStringHash, TransparentStringEqual>;

        /**
         * @struct FindResult
         * @brief FindCreate 返回的 flight owner 和新建标记。
         */
        struct FindResult
        {
            /** @brief 既有或新建的 flight。 */
            FlightPtr Flight;
            /** @brief 是否由本调用创建 flight；true 表示本调用是 leader。 */
            bool IsNew{false};
        };

        /**
         * @brief 构造合并器。
         * @param ex 用于 flight 定时器的执行器。
         * @param options 并发 flight 与等待者预算；构造后保持不变。
         */
        explicit Coalescer(boost::asio::any_io_executor ex, const CoalescerOptions options = {})
            : Executor_(std::move(ex)), Options_(options)
        {
        }

        /**
         * @brief 查找或创建 flight。
         * @param domain 已规范化域名。
         * @param qtype 查询类型数值。
         * @return 新建或已有 flight；新建数达到上限时返回 ResourceUnavailable。
         *         IsNew=false 表示已有 flight，调用方应登记为等待者。
         * @note 键或索引分配失败时会传播 std::bad_alloc。
         */
        auto FindCreate(std::string_view domain, const std::uint16_t qtype)
            -> std::expected<FindResult, Fault::Failure>
        {
            std::string key(domain);
            key += ':';
            key += std::to_string(qtype);

            if (auto it = Flights_.find(std::string_view(key)); it != Flights_.end())
            {
                return FindResult{it->second, false};
            }
            if (Flights_.size() >= Options_.MaxFlights)
            {
                return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable, {}});
            }
            auto flight =
                std::make_shared<FlightType>(Executor_, std::move(key), Options_.MaxWaitersPerFlight);
            // 索引键 string_view 指向 flight 内部 Key_（flight 存活期间地址稳定）
            Flights_.emplace(flight->Key(), flight);
            return FindResult{std::move(flight), true};
        }

        /**
         * @brief 写入结果并唤醒等待者。
         * @param flight 目标 flight。
         * @param result 按值移入共享结果槽的查询结果。
         */
        void SetResult(const FlightPtr& flight, Result&& result) noexcept
        {
            flight->Complete(std::move(result));
        }

        /**
         * @brief leader 未能启动或异常退出时发布首因并唤醒等待者。
         * @param flight 要报告失败的共享查询。
         * @param Failure 要发布的失败；成功值会转换为 IoError。
         */
        void SetFailure(const FlightPtr& flight, Fault::Failure Failure) noexcept
        {
            flight->Fail(Failure);
        }

        /**
         * @brief 读取已发布结果。
         * @param flight 目标 flight。
         * @return 结果 owner；尚未发布或发布失败时为空。
         */
        [[nodiscard]] auto GetResult(const FlightType& flight) const
            -> std::shared_ptr<const Result>
        {
            return flight.PeekResult();
        }

        /**
         * @brief 标记可清理的 flight。
         * @param flight 目标 flight；仅在 ready 且无等待者时标记。
         */
        void CleanupFlight(const FlightPtr& flight)
        {
            if (flight->Ready() && flight->Waiters() == 0 && !flight->PendingCleanup())
            {
                flight->MarkPendingCleanup();
                PendingCleanup_.push_back(flight);
            }
        }

        /**
         * @brief 清理所有已标记的 flight 索引和结果槽。
         * @note 外部持有的 flight 或结果 shared owner 仍保持有效。
         */
        void FlushCleanup()
        {
            for (const auto& Pending : PendingCleanup_)
            {
                if (!Pending || !Pending->PendingCleanup())
                {
                    continue;
                }
                if (const auto It = Flights_.find(std::string_view(Pending->Key()));
                    It != Flights_.end() && It->second == Pending)
                {
                    It->second->ClearResult();
                    Flights_.erase(It);
                }
            }
            PendingCleanup_.clear();
        }

        /**
         * @brief 查询索引中的 flight 数量。
         * @return 当前索引条目数。
         */
        [[nodiscard]] auto Size() const
            -> std::size_t
        {
            return Flights_.size();
        }

    private:
        /** @brief 创建查询等待定时器所使用的执行器。 */
        boost::asio::any_io_executor Executor_;
        /** @brief 在途查询及每个查询等待者的预算。 */
        CoalescerOptions Options_;
        /** @brief 查询索引；键视图分别指向各 flight 的 Key_。 */
        FlightMap Flights_;
        /** @brief 待清理的 flight 列表，使 FlushCleanup 为 O(K)。 */
        std::vector<FlightPtr> PendingCleanup_;
    };

} // namespace Prism::Network::Dns
