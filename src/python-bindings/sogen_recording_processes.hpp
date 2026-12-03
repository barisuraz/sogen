#pragma once

#include <process_manager.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <vector>

namespace sogen
{
    class windows_emulator;
}

namespace sogen::py
{
    class recording_process_manager;

    struct staged_emulator_handle
    {
        std::unique_ptr<recording_process_manager> recorder{};
        std::unique_ptr<windows_emulator> emulator{};
    };

    struct staged_child
    {
        std::unique_ptr<recording_process_manager> recorder{};
        std::unique_ptr<windows_emulator> emulator{};
        std::unique_ptr<managed_process_target> target{};
        uint32_t initial_thread_id{};

        staged_child() = default;
        ~staged_child();
        staged_child(staged_child&&) noexcept;
        staged_child& operator=(staged_child&&) noexcept;
        staged_child(const staged_child&) = delete;
        staged_child& operator=(const staged_child&) = delete;
    };

    using child_factory = std::function<staged_child(const process_create_request&, uint32_t depth, std::string& error)>;

    // A process manager that records every process the guest starts and, when configured with a child_factory,
    // stages live child windows_emulator instances so cross-process writes, section views, contexts, remote threads,
    // and APCs mutate real child process state ready for inspection and optional execution.
    class recording_process_manager final : public process_manager
    {
      public:
        static constexpr uint64_t page_size = 0x1000;
        static constexpr uint64_t scratch_base = 0x10000000;
        static constexpr size_t scratch_page_limit = 8192;
        static constexpr size_t max_staged_processes = 4;
        static constexpr size_t written_range_limit = 4096;
        // Starts kept; a guest that keeps starting processes gets STATUS_INSUFFICIENT_RESOURCES after that.
        static constexpr size_t entry_limit = 1024;

        struct written_range
        {
            uint64_t address{};
            uint64_t size{};
            std::string kind{};
        };

        struct tracked_allocation
        {
            uint64_t base{};
            uint64_t size{};
            memory_permission initial_perm{memory_permission::read_write};
            memory_permission current_perm{memory_permission::read_write};
            uint32_t type{0x20000}; // MEM_PRIVATE (0x20000) or MEM_MAPPED (0x40000)
            bool peb_linked{false};
        };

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

            std::vector<written_range> written_ranges{};
            std::vector<tracked_allocation> tracked_allocations{};
            uint64_t context_sets{};
            uint64_t remote_threads{};
            uint64_t apcs_queued{};
            uint64_t mapped_views{};
            uint64_t unmapped_views{};
            bool staged{};
            std::string stage_error{};
            uint64_t native_env{};
            uint64_t compat_env{};
            uint64_t native_params{};
            uint64_t compat_params{};
            // An unstaged child that knows its image (stub_image): the initial thread context its suspended thread
            // answers, updated by every set, as a WOW64_CONTEXT or CONTEXT64 (stub_wow64).
            bool stub_image{};
            bool stub_wow64{};
            std::vector<uint8_t> stub_context{};
            std::unique_ptr<staged_child> child{};

            std::vector<std::string> injection_kinds() const
            {
                std::vector<std::string> kinds{};
                const bool has_foreign_write = std::ranges::any_of(
                    this->written_ranges, [](const written_range& r) { return r.kind == "foreign_write"; });
                if (has_foreign_write)
                {
                    kinds.emplace_back("foreign_write");
                }
                if (this->mapped_views > 0)
                {
                    kinds.emplace_back("section_map");
                }
                if (this->unmapped_views > 0)
                {
                    kinds.emplace_back("image_unmap");
                }
                if (this->context_sets > 0)
                {
                    kinds.emplace_back("thread_context");
                }
                if (this->remote_threads > 0)
                {
                    kinds.emplace_back("remote_thread");
                }
                if (this->apcs_queued > 0)
                {
                    kinds.emplace_back("apc_queue");
                }
                return kinds;
            }
        };

        explicit recording_process_manager(const uint32_t exit_code, child_factory factory = {}, const uint32_t depth = 0)
            : exit_code_(exit_code),
              factory_(std::move(factory)),
              depth_(depth)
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

        // The entries without their scratch pages or live child emulators.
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
                copy.written_ranges = recorded.written_ranges;
                copy.context_sets = recorded.context_sets;
                copy.remote_threads = recorded.remote_threads;
                copy.apcs_queued = recorded.apcs_queued;
                copy.mapped_views = recorded.mapped_views;
                copy.unmapped_views = recorded.unmapped_views;
                copy.staged = recorded.staged;
                copy.stage_error = recorded.stage_error;
                copy.native_env = recorded.native_env;
                copy.compat_env = recorded.compat_env;
                copy.native_params = recorded.native_params;
                copy.compat_params = recorded.compat_params;
            }
            return result;
        }

        process_memory_read_result read_child_memory(const size_t index, const uint64_t address, const size_t size) const
        {
            const std::scoped_lock lock{this->mutex_};
            if (index >= this->entries_.size())
            {
                return {.error = process_error::invalid_process};
            }
            return read_entry_memory(this->entries_[index], address, size);
        }

        std::optional<staged_emulator_handle> take_staged_emulator(size_t index);

        process_create_result create_process(process_create_request request) override
        {
            std::unique_lock lock{this->mutex_};
            if (this->entries_.size() >= entry_limit)
            {
                ++this->refused_;
                return {.error = process_error::resource_limit};
            }

            const auto index = this->entries_.size();
            // Process and thread ids share one counter on Windows and are multiples of 4.
            const auto process_id = first_child_id + static_cast<uint32_t>(index) * 8;
            const auto thread_id = process_id + 4;

            const bool try_stage = static_cast<bool>(this->factory_) && this->staged_count_ < max_staged_processes;
            std::optional<process_create_request> factory_request{};
            if (try_stage)
            {
                factory_request = request;
                factory_request->process_id = process_id;
                factory_request->thread_id = thread_id;
                ++this->staged_count_;
            }

            entry recorded{};
            recorded.request = std::move(request);
            recorded.request.registry_state.clear();
            recorded.request.registry_state.shrink_to_fit();
            recorded.request.inherited_pipes.clear();
            recorded.request.environment.clear();
            recorded.process_id = process_id;
            recorded.thread_id = thread_id;
            recorded.suspend_count = 1;
            recorded.wall_time =
                std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
            this->entries_.push_back(std::move(recorded));

            if (try_stage)
            {
                auto factory = this->factory_;
                const auto next_depth = this->depth_ + 1;
                lock.unlock();
                std::string error{};
                staged_child staged = factory(*factory_request, next_depth, error);
                lock.lock();

                auto& slot = this->entries_[index];
                if (staged.emulator && staged.target)
                {
                    slot.staged = true;
                    slot.native_env = staged.target->native_environment();
                    slot.compat_env = staged.target->compatibility_environment();
                    slot.native_params = staged.target->native_parameters();
                    slot.compat_params = staged.target->compatibility_parameters();
                    if (staged.initial_thread_id != 0)
                    {
                        slot.thread_id = staged.initial_thread_id;
                    }
                    slot.child = std::make_unique<staged_child>(std::move(staged));
                }
                else
                {
                    if (this->staged_count_ > 0)
                    {
                        --this->staged_count_;
                    }
                    slot.stage_error = std::move(error);
                }
            }

            if (!this->entries_[index].staged)
            {
                // Not staged (no factory, the limit, or a backend that cannot hold a second emulator, such as FEX):
                // answer the PEB and the suspended thread as Windows would, so a hollowing loader gets through
                // GetThreadContext / ReadProcessMemory(peb.ImageBaseAddress) and its writes land in the scratch pages.
                seed_stub_process(this->entries_[index]);
            }

            const auto& slot = this->entries_[index];
            return {
                .process = managed_process{index + 1},
                .process_id = slot.process_id,
                .thread_id = slot.thread_id,
                .native_environment = slot.native_env,
                .compatibility_environment = slot.compat_env,
                .native_parameters = slot.native_params,
                .compatibility_parameters = slot.compat_params,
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

            if (recorded->child && recorded->child->target)
            {
                while (recorded->suspend_count > 0)
                {
                    (void)recorded->child->target->suspend_thread(recorded->thread_id, true);
                    --recorded->suspend_count;
                }
            }

            recorded->resumed = true;
            recorded->suspend_count = 0;
            return process_error::none;
        }

        process_error suspend_process(const managed_process process) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return process_error::invalid_process;
            }

            if (recorded->child && recorded->child->target)
            {
                (void)recorded->child->target->suspend_thread(recorded->thread_id, false);
            }

            ++recorded->suspend_count;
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

        process_suspend_result suspend_thread(const managed_process process, const uint32_t thread_id, const bool resume) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            if (recorded->child && recorded->child->target)
            {
                const auto res = recorded->child->target->suspend_thread(thread_id, resume);
                if (!res)
                {
                    return res;
                }
                if (thread_id == recorded->thread_id)
                {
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
                }
                return res;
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
                                              const memory_permission permission, const bool reserve, const bool commit) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            if (recorded->child && recorded->child->target)
            {
                const auto res = recorded->child->target->allocate_memory(address, size, permission, reserve, commit);
                if (res)
                {
                    ++recorded->allocations;
                    record_allocation(*recorded, res.address, res.size, permission, 0x20000);
                }
                return res;
            }

            const auto length = align_up(std::max<uint64_t>(size, 1));
            auto base = address & ~(page_size - 1);
            if (base == 0)
            {
                base = recorded->next_allocation;
                recorded->next_allocation += align_up(length, 0x10000);
            }

            ++recorded->allocations;
            record_allocation(*recorded, base, length, permission, 0x20000);
            return {.address = base, .size = length, .permission = permission};
        }

        process_error free_memory(const managed_process process, const uint64_t address, const uint64_t size, const bool release) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return process_error::invalid_process;
            }
            if (recorded->child && recorded->child->target)
            {
                const auto err = recorded->child->target->free_memory(address, size, release);
                if (err == process_error::none && release)
                {
                    erase_tracked_allocation(*recorded, address, size);
                }
                return err;
            }
            if (release)
            {
                erase_tracked_allocation(*recorded, address, size);
            }
            return process_error::none;
        }

        process_memory_result protect_memory(const managed_process process, const uint64_t address, const uint64_t size,
                                             const memory_permission permission) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            if (recorded->child && recorded->child->target)
            {
                const auto res = recorded->child->target->protect_memory(address, size, permission);
                if (res)
                {
                    (void)update_tracked_protection(*recorded, res.address ? res.address : address,
                                                    res.size ? res.size : size, permission);
                }
                return res;
            }

            const auto old_perm = update_tracked_protection(*recorded, address, size, permission);
            return {.address = address & ~(page_size - 1), .size = align_up(size), .permission = old_perm};
        }

        process_memory_read_result read_memory(const managed_process process, const uint64_t address, const uint64_t size) const override
        {
            const std::scoped_lock lock{this->mutex_};
            const auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }
            return read_entry_memory(*recorded, address, size);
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

            if (recorded->child && recorded->child->target)
            {
                const auto res = recorded->child->target->write_memory(address, data);
                if (!res)
                {
                    return res;
                }
                ++recorded->memory_writes;
                recorded->bytes_written += data.size();
                const auto kind = classify_write(*recorded, address, data.size());
                record_range(recorded->written_ranges, address, data.size(), kind);
                link_peb_allocations(*recorded, address, data);
                return res;
            }

            ++recorded->memory_writes;
            recorded->bytes_written += data.size();
            const auto kind = classify_write(*recorded, address, data.size());
            record_range(recorded->written_ranges, address, data.size(), kind);
            link_peb_allocations(*recorded, address, data);
            write_scratch_pages(*recorded, address, data);
            return {.address = address, .size = data.size()};
        }

        process_thread_context_result get_thread_context(const managed_process process, const uint32_t thread_id,
                                                         const bool wow64) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }
            if (recorded->child && recorded->child->target)
            {
                return recorded->child->target->get_thread_context(thread_id, wow64);
            }
            // Only the initial thread exists in a stub, and only in the shape of its image (a 32-bit context of a
            // native 64-bit child, or the reverse, is not answered).
            if (recorded->stub_image && thread_id == recorded->thread_id && wow64 == recorded->stub_wow64)
            {
                return {.context = recorded->stub_context};
            }
            return {.error = process_error::unavailable};
        }

        process_error set_thread_context(const managed_process process, const uint32_t thread_id, const std::span<const uint8_t> context,
                                         const bool wow64) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return process_error::invalid_process;
            }
            if (recorded->child && recorded->child->target)
            {
                const auto err = recorded->child->target->set_thread_context(thread_id, context, wow64);
                if (err == process_error::none)
                {
                    ++recorded->context_sets;
                }
                return err;
            }
            if (recorded->stub_image && thread_id == recorded->thread_id && wow64 == recorded->stub_wow64 &&
                context.size() >= recorded->stub_context.size())
            {
                merge_stub_context(*recorded, context);
                ++recorded->context_sets;
                return process_error::none;
            }
            return process_error::unavailable;
        }

        process_thread_information thread_information(const managed_process process, const uint32_t thread_id) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }
            if (recorded->child && recorded->child->target)
            {
                return recorded->child->target->thread_information(thread_id);
            }
            return {.error = process_error::unavailable};
        }

        process_memory_region query_memory(const managed_process process, const uint64_t address) const override
        {
            const std::scoped_lock lock{this->mutex_};
            const auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }
            if (recorded->child && recorded->child->target)
            {
                return recorded->child->target->query_memory(address);
            }

            const uint64_t page_addr = address & ~(page_size - 1);
            for (const auto& alloc : recorded->tracked_allocations)
            {
                if (alloc.base <= page_addr && page_addr < alloc.base + alloc.size)
                {
                    const uint32_t init_prot = to_nt_protect(alloc.initial_perm);
                    const uint32_t curr_prot = to_nt_protect(alloc.current_perm);
                    return {
                        .base_address = page_addr,
                        .allocation_base = alloc.base,
                        .allocation_protect = init_prot,
                        .region_size = (alloc.base + alloc.size) - page_addr,
                        .state = 0x1000, // MEM_COMMIT
                        .protect = curr_prot,
                        .type = alloc.type,
                    };
                }
            }

            uint64_t next_base = 0x7FFFFFFF0000ULL;
            for (const auto& alloc : recorded->tracked_allocations)
            {
                if (alloc.base > page_addr && alloc.base < next_base)
                {
                    next_base = alloc.base;
                }
            }

            return {
                .base_address = page_addr,
                .allocation_base = 0,
                .allocation_protect = 0,
                .region_size = next_base > page_addr ? next_base - page_addr : page_size,
                .state = 0x10000, // MEM_FREE
                .protect = 0x01,  // PAGE_NOACCESS
                .type = 0,
            };
        }

        process_image_info image_information(const managed_process process) const override
        {
            const std::scoped_lock lock{this->mutex_};
            const auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }
            if (recorded->child && recorded->child->target)
            {
                return recorded->child->target->image_information();
            }
            return {
                .maximum_stack_size = 1ULL << 20,
                .committed_stack_size = 0x1000,
                .subsystem_type = 3,
                .subsystem_major_version = 6,
                .major_os_version = 6,
                .image_characteristics = 0x0022,
                .machine = static_cast<uint16_t>(recorded->compat_env != 0 ? 0x014C : 0x8664),
                .image_contains_code = true,
            };
        }

        process_error unmap_memory(const managed_process process, const uint64_t address) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return process_error::invalid_process;
            }
            if (address == 0)
            {
                return process_error::unavailable;
            }
            if (recorded->child && recorded->child->target)
            {
                const auto err = recorded->child->target->unmap_memory(address);
                if (err == process_error::none)
                {
                    ++recorded->unmapped_views;
                }
                return err;
            }
            ++recorded->unmapped_views;
            // NtUnmapViewOfSection takes any address inside the view.
            const uint64_t page_addr = address & ~(page_size - 1);
            std::erase_if(recorded->tracked_allocations, [&](const tracked_allocation& alloc) {
                return alloc.type == mem_image && alloc.base <= page_addr && page_addr - alloc.base < alloc.size;
            });
            return process_error::none;
        }

        process_memory_result map_section_view(const managed_process process, const uint64_t address, const uint64_t size,
                                               const memory_permission permission, const std::span<const uint8_t> initial_data,
                                               const uint64_t highest_address = 0) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }

            if (recorded->child && recorded->child->target)
            {
                const auto res = recorded->child->target->map_section_view(address, size, permission, initial_data, highest_address);
                if (res)
                {
                    ++recorded->mapped_views;
                    const uint64_t span = initial_data.empty() ? res.size : std::min<uint64_t>(res.size, initial_data.size());
                    record_range(recorded->written_ranges, res.address, span, "section_map");
                }
                return res;
            }

            const auto length = align_up(std::max<uint64_t>(size, 1));
            auto base = address & ~(page_size - 1);
            if (base == 0)
            {
                base = recorded->next_allocation;
                recorded->next_allocation += align_up(length, 0x10000);
            }
            if (highest_address != 0 && (base > highest_address || length - 1 > highest_address - base))
            {
                return {.error = process_error::unavailable};
            }

            ++recorded->mapped_views;
            record_allocation(*recorded, base, length, permission, 0x40000);
            if (!initial_data.empty())
            {
                const auto copy_len = std::min<size_t>(initial_data.size(), static_cast<size_t>(length));
                write_scratch_pages(*recorded, base, initial_data.subspan(0, copy_len));
                record_range(recorded->written_ranges, base, copy_len, "section_map");
            }
            else
            {
                record_range(recorded->written_ranges, base, length, "section_map");
            }

            return {.address = base, .size = length, .permission = permission};
        }

        process_thread_create_result create_thread(const managed_process process, const uint64_t start_address, const uint64_t argument,
                                                   const uint64_t stack_size, const uint32_t create_flags) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return {.error = process_error::invalid_process};
            }
            if (recorded->child && recorded->child->target)
            {
                const auto res = recorded->child->target->create_thread(start_address, argument, stack_size, create_flags);
                if (res)
                {
                    ++recorded->remote_threads;
                }
                return res;
            }
            ++recorded->remote_threads;
            return {.thread_id = recorded->thread_id + static_cast<uint32_t>(recorded->remote_threads) * 4};
        }

        process_error queue_apc(const managed_process process, const uint32_t thread_id, const uint64_t apc_routine,
                                const uint64_t arg1, const uint64_t arg2, const uint64_t arg3, const uint32_t apc_flags) override
        {
            const std::scoped_lock lock{this->mutex_};
            auto* recorded = this->find(process);
            if (!recorded)
            {
                return process_error::invalid_process;
            }
            if (recorded->child && recorded->child->target)
            {
                const auto err = recorded->child->target->queue_apc(thread_id, apc_routine, arg1, arg2, arg3, apc_flags);
                if (err == process_error::none)
                {
                    ++recorded->apcs_queued;
                }
                return err;
            }
            ++recorded->apcs_queued;
            return process_error::none;
        }

      private:
        static constexpr uint32_t first_child_id = 0x1F40;

        static uint64_t align_up(const uint64_t value, const uint64_t alignment = page_size)
        {
            return (value + alignment - 1) & ~(alignment - 1);
        }

        static bool in_window(const uint64_t addr, const uint64_t size, const uint64_t base, const uint64_t span)
        {
            return base != 0 && size > 0 && addr >= base && size <= span && (addr - base) <= (span - size);
        }

        static uint32_t to_nt_protect(const memory_permission perm)
        {
            const bool exec = is_executable(perm);
            const bool write = is_writable(perm);
            const bool read = is_readable(perm);
            if (exec && write)
            {
                return 0x40; // PAGE_EXECUTE_READWRITE
            }
            if (exec && read)
            {
                return 0x20; // PAGE_EXECUTE_READ
            }
            if (exec)
            {
                return 0x10; // PAGE_EXECUTE
            }
            if (write)
            {
                return 0x04; // PAGE_READWRITE
            }
            if (read)
            {
                return 0x02; // PAGE_READONLY
            }
            return 0x01; // PAGE_NOACCESS
        }

        static void retag_ranges_in_alloc(entry& recorded, const tracked_allocation& alloc,
                                          const std::string_view from_kind, const std::string_view to_kind)
        {
            for (auto& r : recorded.written_ranges)
            {
                if (r.kind == from_kind && in_window(r.address, r.size, alloc.base, alloc.size))
                {
                    r.kind = std::string(to_kind);
                }
            }
        }

        static void record_allocation(entry& recorded, const uint64_t address, const uint64_t size,
                                      const memory_permission permission, const uint32_t type)
        {
            const uint64_t base = address & ~(page_size - 1);
            const uint64_t aligned_size = align_up(std::max<uint64_t>(size, 1));
            for (auto& alloc : recorded.tracked_allocations)
            {
                if (alloc.base == base)
                {
                    alloc.size = std::max(alloc.size, aligned_size);
                    alloc.current_perm = permission;
                    if (alloc.peb_linked && is_executable(permission))
                    {
                        alloc.peb_linked = false;
                        retag_ranges_in_alloc(recorded, alloc, "peb_init", "foreign_write");
                    }
                    return;
                }
                if (alloc.base <= base && base < alloc.base + alloc.size)
                {
                    alloc.current_perm = permission;
                    if (alloc.peb_linked && is_executable(permission))
                    {
                        alloc.peb_linked = false;
                        retag_ranges_in_alloc(recorded, alloc, "peb_init", "foreign_write");
                    }
                    return;
                }
            }
            if (recorded.tracked_allocations.size() < written_range_limit)
            {
                recorded.tracked_allocations.push_back({
                    .base = base,
                    .size = aligned_size,
                    .initial_perm = permission,
                    .current_perm = permission,
                    .type = type,
                    .peb_linked = false,
                });
            }
        }

        static void erase_tracked_allocation(entry& recorded, const uint64_t address, const uint64_t size)
        {
            const uint64_t page_addr = address & ~(page_size - 1);
            std::erase_if(recorded.tracked_allocations, [&](const tracked_allocation& alloc) {
                return alloc.base == page_addr ||
                       (size == 0 && alloc.base <= page_addr && page_addr < alloc.base + alloc.size);
            });
        }

        static memory_permission update_tracked_protection(entry& recorded, const uint64_t address, const uint64_t size,
                                                            const memory_permission permission)
        {
            const uint64_t prot_start = address & ~(page_size - 1);
            const uint64_t prot_len = align_up(std::max<uint64_t>(size, 1));
            const uint64_t prot_end = prot_start <= UINT64_MAX - prot_len ? prot_start + prot_len : UINT64_MAX;
            memory_permission old_perm = memory_permission::read_write;
            bool found = false;
            for (auto& alloc : recorded.tracked_allocations)
            {
                const uint64_t alloc_end = alloc.base + alloc.size;
                if (alloc.base < prot_end && prot_start < alloc_end)
                {
                    if (!found)
                    {
                        old_perm = alloc.current_perm;
                        found = true;
                    }
                    alloc.current_perm = permission;
                    if (alloc.peb_linked && is_executable(permission))
                    {
                        alloc.peb_linked = false;
                        retag_ranges_in_alloc(recorded, alloc, "peb_init", "foreign_write");
                    }
                }
            }
            return old_perm;
        }

        static void link_if_nonexec_private(entry& recorded, const uint64_t ptr)
        {
            if (ptr == 0)
            {
                return;
            }
            for (auto& alloc : recorded.tracked_allocations)
            {
                if (alloc.type == 0x20000 && !is_executable(alloc.current_perm) &&
                    alloc.base <= ptr && ptr < alloc.base + alloc.size)
                {
                    if (!alloc.peb_linked)
                    {
                        alloc.peb_linked = true;
                        retag_ranges_in_alloc(recorded, alloc, "foreign_write", "peb_init");
                    }
                }
            }
        }

        static void link_peb_allocations(entry& recorded, const uint64_t address, const std::span<const uint8_t> data)
        {
            if (data.empty() || address > UINT64_MAX - data.size())
            {
                return;
            }
            const uint64_t write_end = address + data.size();

            if (recorded.native_env != 0)
            {
                const uint64_t env_end = recorded.native_env + 0x1000;
                const uint64_t lo = std::max(address, recorded.native_env);
                const uint64_t hi = std::min(write_end, env_end);
                if (lo + 8 <= hi)
                {
                    const uint64_t rel_start = ((lo - recorded.native_env) + 7) & ~7ULL;
                    const uint64_t rel_end = hi - recorded.native_env;
                    for (uint64_t off = rel_start; off + 8 <= rel_end; off += 8)
                    {
                        if (off == 0x10 || off == 0x58)
                        {
                            continue;
                        }
                        uint64_t ptr = 0;
                        std::memcpy(&ptr, data.data() + (recorded.native_env + off - address), sizeof(ptr));
                        link_if_nonexec_private(recorded, ptr);
                    }
                }
            }

            if (recorded.compat_env != 0)
            {
                const uint64_t env_end = recorded.compat_env + 0x1000;
                const uint64_t lo = std::max(address, recorded.compat_env);
                const uint64_t hi = std::min(write_end, env_end);
                if (lo + 4 <= hi)
                {
                    const uint64_t rel_start = ((lo - recorded.compat_env) + 3) & ~3ULL;
                    const uint64_t rel_end = hi - recorded.compat_env;
                    for (uint64_t off = rel_start; off + 4 <= rel_end; off += 4)
                    {
                        if (off == 0x08 || off == 0x2C)
                        {
                            continue;
                        }
                        uint32_t ptr32 = 0;
                        std::memcpy(&ptr32, data.data() + (recorded.compat_env + off - address), sizeof(ptr32));
                        link_if_nonexec_private(recorded, ptr32);
                    }
                }
            }
        }

        static std::string classify_write(const entry& recorded, const uint64_t address, const uint64_t size)
        {
            if (in_window(address, size, recorded.native_env, 0x1000) ||
                in_window(address, size, recorded.compat_env, 0x1000) ||
                in_window(address, size, recorded.native_params, 0x4000) ||
                in_window(address, size, recorded.compat_params, 0x4000))
            {
                return "peb_init";
            }
            for (const auto& alloc : recorded.tracked_allocations)
            {
                if (alloc.peb_linked && !is_executable(alloc.current_perm) &&
                    in_window(address, size, alloc.base, alloc.size))
                {
                    return "peb_init";
                }
            }
            return "foreign_write";
        }

        static void record_range(std::vector<written_range>& ranges, const uint64_t address, const uint64_t size, const std::string& kind)
        {
            if (size == 0)
            {
                return;
            }
            if (!ranges.empty())
            {
                auto& back = ranges.back();
                const uint64_t back_end = back.address + back.size;
                const uint64_t new_end = address + size;
                if (back.kind == kind && address <= back_end && new_end >= back.address)
                {
                    const uint64_t merged_start = std::min(back.address, address);
                    const uint64_t merged_end = std::max(back_end, new_end);
                    back.address = merged_start;
                    back.size = merged_end - merged_start;
                    return;
                }
            }
            if (ranges.size() < written_range_limit)
            {
                ranges.push_back({.address = address, .size = size, .kind = kind});
            }
        }

        static void write_scratch_pages(entry& recorded, const uint64_t address, const std::span<const uint8_t> data)
        {
            for (uint64_t offset = 0; offset < data.size();)
            {
                const auto current = address + offset;
                const auto page = current & ~(page_size - 1);
                const auto in_page = current - page;
                const auto chunk = std::min<uint64_t>(data.size() - offset, page_size - in_page);
                auto it = recorded.pages.find(page);
                if (it == recorded.pages.end() && recorded.pages.size() < scratch_page_limit)
                {
                    it = recorded.pages.emplace(page, std::array<uint8_t, page_size>{}).first;
                }

                if (it != recorded.pages.end())
                {
                    std::copy_n(data.begin() + static_cast<ptrdiff_t>(offset), chunk, it->second.begin() + static_cast<ptrdiff_t>(in_page));
                }
                else
                {
                    recorded.bytes_dropped += chunk;
                }
                offset += chunk;
            }
        }

        // Where a stub child's PEB lives. On Windows a WOW64 process has its 32-bit PEB one page above the 64-bit one.
        static constexpr uint64_t stub_peb = 0x7FFD0000;
        static constexpr uint64_t stub_stack_top = 0x7FFC0000;
        static constexpr uint32_t mem_image = 0x1000000;
        static constexpr size_t wow64_context_size = 0x2CC; // sizeof(WOW64_CONTEXT)
        static constexpr size_t context64_size = 0x4D0;     // sizeof(CONTEXT64)

        template <typename T>
        static void put(std::vector<uint8_t>& bytes, const size_t offset, const T value)
        {
            std::memcpy(bytes.data() + offset, &value, sizeof(T));
        }

        template <typename T>
        static void put_scratch(entry& recorded, const uint64_t address, const T value)
        {
            std::array<uint8_t, sizeof(T)> raw{};
            std::memcpy(raw.data(), &value, sizeof(T));
            write_scratch_pages(recorded, address, raw);
        }

        // The PEB, the mapped image and the suspended initial thread of a child that is not run, from what the starter
        // read in the image's headers. Without an image base (the program could not be read) the child stays as before:
        // no PEB, and GetThreadContext fails.
        static void seed_stub_process(entry& recorded)
        {
            const auto& req = recorded.request;
            if (req.image_base == 0 || (req.image_is_pe32 && req.image_base > 0xFFFFFFFFULL))
            {
                return;
            }

            const bool wow64 = req.image_is_pe32;
            recorded.stub_image = true;
            recorded.stub_wow64 = wow64;
            recorded.native_env = stub_peb;
            recorded.compat_env = wow64 ? stub_peb + page_size : 0;

            // PEB64.ImageBaseAddress (+0x10); a WOW64 process has the image base in both PEBs (PEB32 +0x08).
            put_scratch<uint64_t>(recorded, recorded.native_env + 0x10, req.image_base);
            if (wow64)
            {
                put_scratch<uint32_t>(recorded, recorded.compat_env + 0x08, static_cast<uint32_t>(req.image_base));
            }

            record_allocation(recorded, req.image_base, req.image_size ? req.image_size : page_size, memory_permission::read_exec,
                              mem_image);

            const uint64_t entry_point = req.image_base + req.image_entry_rva;
            auto& ctx = recorded.stub_context;
            if (wow64)
            {
                // A new WOW64 thread: EIP = ntdll32!RtlUserThreadStart, EAX = image entry point, EBX = PEB32.
                ctx.assign(wow64_context_size, 0);
                put<uint32_t>(ctx, 0x00, 0x1003F);        // CONTEXT_i386 | CONTEXT_ALL
                put<uint16_t>(ctx, 0x1C, 0x27F);          // FloatSave.ControlWord
                put<uint32_t>(ctx, 0x8C, 0x2B);           // SegGs
                put<uint32_t>(ctx, 0x90, 0x53);           // SegFs
                put<uint32_t>(ctx, 0x94, 0x2B);           // SegEs
                put<uint32_t>(ctx, 0x98, 0x2B);           // SegDs
                put<uint32_t>(ctx, 0xA4, static_cast<uint32_t>(recorded.compat_env)); // Ebx
                put<uint32_t>(ctx, 0xB0, static_cast<uint32_t>(entry_point));        // Eax
                put<uint32_t>(ctx, 0xB8, static_cast<uint32_t>(req.thread_start32));  // Eip
                put<uint32_t>(ctx, 0xBC, 0x23);           // SegCs
                put<uint32_t>(ctx, 0xC0, 0x202);          // EFlags
                put<uint32_t>(ctx, 0xC4, static_cast<uint32_t>(stub_stack_top - 0x10)); // Esp
                put<uint32_t>(ctx, 0xC8, 0x2B);           // SegSs
                put<uint32_t>(ctx, 0xCC + 24, 0x1F80);    // ExtendedRegisters (FXSAVE) MXCSR
            }
            else
            {
                // A new x64 thread: RIP = ntdll!RtlUserThreadStart, RCX = image entry point, RDX = PEB.
                ctx.assign(context64_size, 0);
                put<uint32_t>(ctx, 0x30, 0x10001F);       // CONTEXT_AMD64 | CONTEXT_ALL
                put<uint32_t>(ctx, 0x34, 0x1F80);         // MxCsr
                put<uint16_t>(ctx, 0x38, 0x33);           // SegCs
                put<uint16_t>(ctx, 0x3A, 0x2B);           // SegDs
                put<uint16_t>(ctx, 0x3C, 0x2B);           // SegEs
                put<uint16_t>(ctx, 0x3E, 0x53);           // SegFs
                put<uint16_t>(ctx, 0x40, 0x2B);           // SegGs
                put<uint16_t>(ctx, 0x42, 0x2B);           // SegSs
                put<uint32_t>(ctx, 0x44, 0x200);          // EFlags
                put<uint64_t>(ctx, 0x80, entry_point);    // Rcx
                put<uint64_t>(ctx, 0x88, recorded.native_env); // Rdx
                put<uint64_t>(ctx, 0x98, stub_stack_top - 0x28); // Rsp
                put<uint64_t>(ctx, 0xF8, req.thread_start);      // Rip
                put<uint16_t>(ctx, 0x100, 0x27F);         // FltSave.ControlWord
                put<uint32_t>(ctx, 0x100 + 24, 0x1F80);   // FltSave.MxCsr
            }
        }

        // SetThreadContext on a stub's thread: take the parts the new ContextFlags select (as the staged path does).
        static void merge_stub_context(entry& recorded, const std::span<const uint8_t> context)
        {
            auto& ctx = recorded.stub_context;
            const auto copy = [&](const size_t from, const size_t to) {
                std::copy(context.begin() + static_cast<ptrdiff_t>(from), context.begin() + static_cast<ptrdiff_t>(to),
                          ctx.begin() + static_cast<ptrdiff_t>(from));
            };
            const size_t flags_offset = recorded.stub_wow64 ? 0x00 : 0x30;
            uint32_t flags{};
            std::memcpy(&flags, context.data() + flags_offset, sizeof(flags));

            if (recorded.stub_wow64)
            {
                if (flags & 0x10) copy(0x04, 0x1C);   // CONTEXT_DEBUG_REGISTERS
                if (flags & 0x08) copy(0x1C, 0x8C);   // CONTEXT_FLOATING_POINT
                if (flags & 0x04) copy(0x8C, 0x9C);   // CONTEXT_SEGMENTS
                if (flags & 0x02) copy(0x9C, 0xB4);   // CONTEXT_INTEGER: Edi..Eax
                if (flags & 0x01) copy(0xB4, 0xCC);   // CONTEXT_CONTROL: Ebp, Eip, SegCs, EFlags, Esp, SegSs
                if (flags & 0x20) copy(0xCC, 0x2CC);  // CONTEXT_EXTENDED_REGISTERS
            }
            else
            {
                if (flags & 0x01)                     // CONTEXT_CONTROL
                {
                    copy(0x38, 0x3A);                 // SegCs
                    copy(0x42, 0x48);                 // SegSs, EFlags
                    copy(0x98, 0xA0);                 // Rsp
                    copy(0xF8, 0x100);                // Rip
                }
                if (flags & 0x02)                     // CONTEXT_INTEGER: Rax..Rbx, Rbp..R15
                {
                    copy(0x78, 0x98);
                    copy(0xA0, 0xF8);
                }
                if (flags & 0x04) copy(0x3A, 0x42);   // CONTEXT_SEGMENTS
                if (flags & 0x08)                     // CONTEXT_FLOATING_POINT
                {
                    copy(0x34, 0x38);
                    copy(0x100, 0x300);
                }
                if (flags & 0x10) copy(0x48, 0x78);   // CONTEXT_DEBUG_REGISTERS
            }

            uint32_t kept{};
            std::memcpy(&kept, ctx.data() + flags_offset, sizeof(kept));
            kept |= flags & 0x3F;
            std::memcpy(ctx.data() + flags_offset, &kept, sizeof(kept));
        }

        static process_memory_read_result read_entry_memory(const entry& recorded, const uint64_t address, const uint64_t size)
        {
            constexpr uint64_t read_limit = 16ULL << 20;
            if (size > read_limit)
            {
                return {.error = process_error::resource_limit};
            }

            if (recorded.child && recorded.child->target)
            {
                return recorded.child->target->read_memory(address, size);
            }

            process_memory_read_result result{};
            result.data.assign(static_cast<size_t>(size), 0);
            for (uint64_t offset = 0; offset < size;)
            {
                const auto current = address + offset;
                const auto page = current & ~(page_size - 1);
                const auto in_page = current - page;
                const auto chunk = std::min(size - offset, page_size - in_page);
                if (const auto it = recorded.pages.find(page); it != recorded.pages.end())
                {
                    std::copy_n(it->second.begin() + static_cast<ptrdiff_t>(in_page), chunk,
                                result.data.begin() + static_cast<ptrdiff_t>(offset));
                }
                offset += chunk;
            }

            return result;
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
        child_factory factory_{};
        uint32_t depth_{};
        size_t staged_count_{};
        uint64_t refused_{};
        mutable std::mutex mutex_{};
        std::vector<entry> entries_{};
    };
}
