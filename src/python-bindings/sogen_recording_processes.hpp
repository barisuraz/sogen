#pragma once

#include <process_manager.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <vector>

namespace sogen::py
{
    // A process manager that records every process the guest starts and never runs it, in the emulator or on the host.
    // The start succeeds with a process id, a thread id and handles. The started process counts as exited with a fixed
    // exit code once its first thread was resumed, or with the given code once it was terminated; until then it is
    // running, as a process created suspended is.
    //
    // kernelbase writes its own start-up data into every new process (CreateProcess allocates a page in the child and
    // fails when that fails), so memory requests are answered from a small scratch store: allocations get addresses,
    // writes are kept (at most scratch_page_limit pages per process, the rest is accepted and dropped), reads return
    // what was written or zeros. It is not the child's memory: nothing there ever runs. The requests are counted.
    // Debug, thread-context and memory-query requests fail as unavailable.
    class recording_process_manager final : public process_manager
    {
      public:
        static constexpr uint64_t page_size = 0x1000;
        static constexpr uint64_t scratch_base = 0x10000000;
        static constexpr size_t scratch_page_limit = 256;
        // Starts kept; a guest that keeps starting processes gets STATUS_INSUFFICIENT_RESOURCES after that.
        static constexpr size_t entry_limit = 1024;

        struct entry
        {
            process_create_request request{};
            uint32_t process_id{};
            uint32_t thread_id{};
            double wall_time{}; // seconds since the Unix epoch, when the start was asked for
            bool resumed{};
            std::optional<uint64_t> terminated_with{};
            uint32_t suspend_count{};
            uint64_t allocations{};
            uint64_t memory_writes{};
            uint64_t bytes_written{};
            uint64_t bytes_dropped{};
            uint64_t next_allocation{scratch_base};
            std::map<uint64_t, std::array<uint8_t, page_size>> pages{};
        };

        explicit recording_process_manager(const uint32_t exit_code)
            : exit_code_(exit_code)
        {
        }

        uint32_t exit_code() const
        {
            return this->exit_code_;
        }

        // Starts refused because entry_limit starts were already recorded.
        uint64_t refused() const
        {
            const std::scoped_lock lock{this->mutex_};
            return this->refused_;
        }

        // The entries without their scratch pages.
        std::vector<entry> entries() const
        {
            const std::scoped_lock lock{this->mutex_};
            std::vector<entry> result{};
            result.reserve(this->entries_.size());
            for (const auto& recorded : this->entries_)
            {
                auto& copy = result.emplace_back();
                copy.request = recorded.request;
                copy.process_id = recorded.process_id;
                copy.thread_id = recorded.thread_id;
                copy.wall_time = recorded.wall_time;
                copy.resumed = recorded.resumed;
                copy.terminated_with = recorded.terminated_with;
                copy.suspend_count = recorded.suspend_count;
                copy.allocations = recorded.allocations;
                copy.memory_writes = recorded.memory_writes;
                copy.bytes_written = recorded.bytes_written;
                copy.bytes_dropped = recorded.bytes_dropped;
            }
            return result;
        }

        process_create_result create_process(process_create_request request) override
        {
            const std::scoped_lock lock{this->mutex_};
            if (this->entries_.size() >= entry_limit)
            {
                ++this->refused_;
                return {.error = process_error::resource_limit};
            }

            // Process and thread ids share one counter on Windows and are multiples of 4.
            const auto process_id = first_child_id + static_cast<uint32_t>(this->entries_.size()) * 8;

            entry recorded{};
            recorded.request = std::move(request);
            recorded.request.registry_state.clear();
            recorded.request.registry_state.shrink_to_fit();
            recorded.request.inherited_pipes.clear();
            recorded.request.environment.clear();
            recorded.process_id = process_id;
            recorded.thread_id = process_id + 4;
            recorded.suspend_count = 1;
            recorded.wall_time =
                std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
            this->entries_.push_back(std::move(recorded));

            return {
                .process = managed_process{this->entries_.size()},
                .process_id = process_id,
                .thread_id = process_id + 4,
            };
        }

        process_error resume_process(const managed_process process) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return process_error::invalid_process;
            }

            recorded->resumed = true;
            recorded->suspend_count = 0;
            return process_error::none;
        }

        process_error terminate_process(const managed_process process, const uint64_t exit_code) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return process_error::invalid_process;
            }

            if (!recorded->terminated_with && !recorded->resumed)
            {
                recorded->terminated_with = exit_code;
            }

            return process_error::none;
        }

        process_exit_status_result exit_status(const managed_process process) const override
        {
            const std::scoped_lock lock{this->mutex_};
            const auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            if (recorded->terminated_with)
            {
                return {.status = process_exit{.kind = process_exit_kind::terminated, .code = *recorded->terminated_with}};
            }

            if (recorded->resumed)
            {
                return {.status = process_exit{.kind = process_exit_kind::exited, .code = this->exit_code_}};
            }

            return {};
        }

        process_suspend_result suspend_thread(const managed_process process, const uint32_t /*thread_id*/, const bool resume) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            const auto previous = recorded->suspend_count;
            if (resume)
            {
                if (recorded->suspend_count > 0 && --recorded->suspend_count == 0)
                {
                    recorded->resumed = true;
                }
            }
            else if (!recorded->resumed)
            {
                ++recorded->suspend_count;
            }

            return {.previous_count = previous};
        }

        process_memory_result allocate_memory(const managed_process process, const uint64_t address, const uint64_t size,
                                              const memory_permission permission, bool /*reserve*/, bool /*commit*/) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            const auto length = align_up(std::max<uint64_t>(size, 1));
            auto base = address & ~(page_size - 1);
            if (base == 0)
            {
                base = recorded->next_allocation;
                recorded->next_allocation += align_up(length, 0x10000);
            }

            ++recorded->allocations;
            return {.address = base, .size = length, .permission = permission};
        }

        process_error free_memory(const managed_process process, uint64_t /*address*/, uint64_t /*size*/, bool /*release*/) override
        {
            const std::scoped_lock lock{this->mutex_};
            return this->find(process) ? process_error::none : process_error::invalid_process;
        }

        process_memory_result protect_memory(const managed_process process, const uint64_t address, const uint64_t size,
                                             memory_permission /*permission*/) override
        {
            const std::scoped_lock lock{this->mutex_};
            if (!this->find(process))
            {
                return {.error = process_error::invalid_process};
            }

            // The previous protection is not known; read-write is what kernelbase's own allocations have.
            return {.address = address & ~(page_size - 1), .size = align_up(size), .permission = memory_permission::read_write};
        }

        process_memory_read_result read_memory(const managed_process process, const uint64_t address, const uint64_t size) const override
        {
            const std::scoped_lock lock{this->mutex_};
            const auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            constexpr uint64_t read_limit = 16ULL << 20;
            if (size > read_limit)
            {
                return {.error = process_error::resource_limit};
            }

            process_memory_read_result result{};
            result.data.assign(static_cast<size_t>(size), 0);
            for (uint64_t offset = 0; offset < size;)
            {
                const auto current = address + offset;
                const auto page = current & ~(page_size - 1);
                const auto in_page = current - page;
                const auto chunk = std::min(size - offset, page_size - in_page);
                if (const auto it = recorded->pages.find(page); it != recorded->pages.end())
                {
                    std::copy_n(it->second.begin() + static_cast<ptrdiff_t>(in_page), chunk,
                                result.data.begin() + static_cast<ptrdiff_t>(offset));
                }
                offset += chunk;
            }

            return result;
        }

        process_memory_result write_memory(const managed_process process, const uint64_t address,
                                           const std::span<const uint8_t> data) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            ++recorded->memory_writes;
            recorded->bytes_written += data.size();
            for (uint64_t offset = 0; offset < data.size();)
            {
                const auto current = address + offset;
                const auto page = current & ~(page_size - 1);
                const auto in_page = current - page;
                const auto chunk = std::min<uint64_t>(data.size() - offset, page_size - in_page);
                auto it = recorded->pages.find(page);
                if (it == recorded->pages.end() && recorded->pages.size() < scratch_page_limit)
                {
                    it = recorded->pages.emplace(page, std::array<uint8_t, page_size>{}).first;
                }

                if (it != recorded->pages.end())
                {
                    std::copy_n(data.begin() + static_cast<ptrdiff_t>(offset), chunk, it->second.begin() + static_cast<ptrdiff_t>(in_page));
                }
                else
                {
                    recorded->bytes_dropped += chunk;
                }
                offset += chunk;
            }

            return {.address = address, .size = data.size()};
        }

      private:
        static constexpr uint32_t first_child_id = 0x1F40;

        static uint64_t align_up(const uint64_t value, const uint64_t alignment = page_size)
        {
            return (value + alignment - 1) & ~(alignment - 1);
        }

        entry* find(const managed_process process)
        {
            return process.value == 0 || process.value > this->entries_.size() ? nullptr : &this->entries_[process.value - 1];
        }

        const entry* find(const managed_process process) const
        {
            return process.value == 0 || process.value > this->entries_.size() ? nullptr : &this->entries_[process.value - 1];
        }

        uint32_t exit_code_{};
        uint64_t refused_{};
        mutable std::mutex mutex_{};
        std::vector<entry> entries_{};
    };
}
