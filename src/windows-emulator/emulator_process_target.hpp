#pragma once

#include "windows_emulator.hpp"

#include "process_manager.hpp"
#include "thread_context.hpp"
#include "module/module_mapping.hpp"

#include <algorithm>
#include <limits>

namespace sogen
{
    // What VirtualQuery reports for the region at address, including the file mapped there.
    process_memory_region describe_memory_region(windows_emulator& win_emu, uint64_t address);

    class emulator_process_target final : public managed_process_target
    {
        windows_emulator& emulator_;

        // The emulation thread does the work; see debug_port.
        template <typename Function>
        auto access_emulator(Function&& function) const
        {
            std::optional<decltype(function())> result{};
            this->emulator_.debugger().run_on_emulation_thread(this->emulator_, [&] { result.emplace(function()); });
            return std::move(*result);
        }

      public:
        explicit emulator_process_target(windows_emulator& emulator)
            : emulator_(emulator)
        {
        }

        uint64_t native_environment() const override
        {
            return this->emulator_.process.peb64.value();
        }

        uint64_t compatibility_environment() const override
        {
            return this->emulator_.process.peb32 ? this->emulator_.process.peb32->value() : 0;
        }

        uint64_t native_parameters() const override
        {
            return this->emulator_.process.process_params64.value();
        }

        uint64_t compatibility_parameters() const override
        {
            return this->emulator_.process.process_params32 ? this->emulator_.process.process_params32->value() : 0;
        }

        process_memory_result allocate_memory(const uint64_t address, const uint64_t size, const memory_permission permission,
                                              const bool reserve, const bool commit) override
        {
            return this->access_emulator([&] {
                if (size == 0 || size > std::numeric_limits<size_t>::max())
                {
                    return process_memory_result{.error = size == 0 ? process_error::unavailable : process_error::resource_limit};
                }

                const auto highest = this->emulator_.highest_user_address();
                if (address != 0 && (address > highest || size - 1 > highest - address))
                {
                    return process_memory_result{.error = process_error::unavailable};
                }

                const nt_memory_permission emulator_permission{permission};
                uint64_t result = address;
                if (reserve)
                {
                    if (address)
                    {
                        result = this->emulator_.memory.allocate_memory(address, static_cast<size_t>(size), emulator_permission, !commit)
                                     ? address
                                     : 0;
                    }
                    else
                    {
                        result = this->emulator_.memory.allocate_memory(static_cast<size_t>(size), emulator_permission, !commit, 0,
                                                                        memory_region_kind::private_allocation, highest);
                    }
                }
                else if (commit && address && this->emulator_.memory.commit_memory(address, static_cast<size_t>(size), emulator_permission))
                {
                    result = address;
                }
                else if (commit)
                {
                    if (address)
                    {
                        result =
                            this->emulator_.memory.allocate_memory(address, static_cast<size_t>(size), emulator_permission) ? address : 0;
                    }
                    else
                    {
                        result = this->emulator_.memory.allocate_memory(static_cast<size_t>(size), emulator_permission, false, 0,
                                                                        memory_region_kind::private_allocation, highest);
                    }
                }
                else
                {
                    result = 0;
                }

                return result ? process_memory_result{.address = result, .size = size}
                              : process_memory_result{.error = process_error::unavailable};
            });
        }

        process_error free_memory(const uint64_t address, const uint64_t size, const bool release) override
        {
            return this->access_emulator([&] {
                if (size > std::numeric_limits<size_t>::max())
                {
                    return process_error::resource_limit;
                }
                const auto success = release ? this->emulator_.memory.release_memory(address, static_cast<size_t>(size))
                                             : this->emulator_.memory.decommit_memory(address, static_cast<size_t>(size));
                return success ? process_error::none : process_error::unavailable;
            });
        }

        process_memory_result protect_memory(const uint64_t address, const uint64_t size, const memory_permission permission) override
        {
            return this->access_emulator([&] {
                if (size > std::numeric_limits<size_t>::max())
                {
                    return process_memory_result{.error = process_error::resource_limit};
                }
                nt_memory_permission old_permission{};
                if (!this->emulator_.memory.protect_memory(address, static_cast<size_t>(size), nt_memory_permission{permission},
                                                           &old_permission))
                {
                    return process_memory_result{.error = process_error::unavailable};
                }
                return process_memory_result{.address = address, .size = size, .permission = old_permission.flattened()};
            });
        }

        process_memory_read_result read_memory(const uint64_t address, const uint64_t size) const override
        {
            return this->access_emulator([&] {
                if (size > std::numeric_limits<size_t>::max())
                {
                    return process_memory_read_result{.error = process_error::resource_limit};
                }
                process_memory_read_result result{};
                result.data.resize(static_cast<size_t>(size));
                if (!this->emulator_.memory.try_read_memory(address, result.data.data(), result.data.size()))
                {
                    return process_memory_read_result{.error = process_error::unavailable};
                }
                return result;
            });
        }

        process_memory_result write_memory(const uint64_t address, const std::span<const uint8_t> data) override
        {
            return this->access_emulator([&] {
                if (!this->emulator_.memory.try_write_memory(address, data.data(), data.size()))
                {
                    return process_memory_result{.error = process_error::unavailable};
                }
                return process_memory_result{.address = address, .size = data.size()};
            });
        }

        process_debug_event_result next_debug_event() override
        {
            return {.event = this->emulator_.debugger().take_event()};
        }

        process_error continue_debug_event(const uint32_t thread_id, const uint32_t status) override
        {
            return this->emulator_.debugger().continue_event(thread_id, status) ? process_error::none : process_error::unavailable;
        }

        process_error detach_debugger() override
        {
            this->emulator_.detach_debugger();
            return process_error::none;
        }

        process_thread_context_result get_thread_context(const uint32_t thread_id, const bool wow64) override
        {
            process_thread_context_result result{.error = process_error::invalid_process};
            this->on_thread(thread_id, [&](emulator_thread& thread) {
                auto& vcpu = this->emulator_.vcpu(0);
                result.context = wow64 ? capture_wow64_thread_context(this->emulator_, vcpu, thread)
                                       : capture_thread_context(this->emulator_, vcpu, thread);
                result.error = result.context.empty() ? process_error::unavailable : process_error::none;
            });
            return result;
        }

        process_error set_thread_context(const uint32_t thread_id, const std::span<const uint8_t> context, const bool wow64) override
        {
            auto error = process_error::invalid_process;
            this->on_thread(thread_id, [&](emulator_thread& thread) {
                auto& vcpu = this->emulator_.vcpu(0);
                const auto applied = wow64 ? apply_wow64_thread_context(this->emulator_, vcpu, thread, context)
                                           : apply_thread_context(this->emulator_, vcpu, thread, context);
                error = applied ? process_error::none : process_error::unavailable;
            });
            return error;
        }

        process_thread_information thread_information(const uint32_t thread_id) override
        {
            process_thread_information result{.error = process_error::invalid_process};
            this->on_thread(thread_id, [&](emulator_thread& thread) {
                if (thread.teb64)
                {
                    result = {.teb = thread.teb64->value()};
                }
            });
            return result;
        }

        process_suspend_result suspend_thread(const uint32_t thread_id, const bool resume) override
        {
            return this->access_emulator([&] {
                auto* thread = this->find_thread(thread_id);
                if (!thread)
                {
                    return process_suspend_result{.error = process_error::invalid_process};
                }

                const auto previous = thread->suspended;
                if (resume)
                {
                    thread->suspended = previous > 0 ? previous - 1 : 0;
                }
                else
                {
                    ++thread->suspended;
                }
                return process_suspend_result{.previous_count = previous};
            });
        }

        process_memory_region query_memory(const uint64_t address) const override
        {
            return this->access_emulator([&] { return describe_memory_region(this->emulator_, address); });
        }

        process_image_info image_information() const override
        {
            return this->access_emulator([&] {
                process_image_info info{};
                info.maximum_stack_size = 1ULL << 20;
                info.committed_stack_size = 0x1000;
                info.subsystem_type = 3; // IMAGE_SUBSYSTEM_WINDOWS_CUI
                info.subsystem_major_version = 6;
                info.major_os_version = 6;
                info.image_characteristics = 0x0022;
                info.machine = this->emulator_.process.is_wow64_process
                                   ? static_cast<uint16_t>(PEMachineType::I386)
                                   : static_cast<uint16_t>(PEMachineType::AMD64);
                info.image_contains_code = true;

                if (const auto* mod = this->emulator_.mod_manager.executable)
                {
                    info.transfer_address = mod->entry_point;
                    info.maximum_stack_size = mod->size_of_stack_reserve ? mod->size_of_stack_reserve : (1ULL << 20);
                    info.committed_stack_size = mod->size_of_stack_commit ? mod->size_of_stack_commit : 0x1000;
                    info.image_characteristics = mod->characteristics;
                    info.dll_characteristics = mod->dll_characteristics;
                    info.machine = mod->machine;
                    info.image_file_size = static_cast<uint32_t>(mod->size_of_image);

                    PEDosHeader_t dos{};
                    if (this->emulator_.memory.try_read_memory(mod->image_base, &dos, sizeof(dos)) &&
                        dos.e_magic == PEDosHeader_t::k_Magic && dos.e_lfanew > 0)
                    {
                        const uint64_t nt_addr = mod->image_base + static_cast<uint64_t>(dos.e_lfanew);
                        const auto apply_nt = [&](const auto& nt) {
                            info.subsystem_type = nt.OptionalHeader.Subsystem;
                            info.subsystem_major_version = nt.OptionalHeader.MajorSubsystemVersion;
                            info.subsystem_minor_version = nt.OptionalHeader.MinorSubsystemVersion;
                            info.major_os_version = nt.OptionalHeader.MajorOperatingSystemVersion;
                            info.minor_os_version = nt.OptionalHeader.MinorOperatingSystemVersion;
                            info.loader_flags = nt.OptionalHeader.LoaderFlags;
                            info.check_sum = nt.OptionalHeader.CheckSum;
                        };
                        if (mod->machine == static_cast<uint16_t>(PEMachineType::I386))
                        {
                            PENTHeaders_t<uint32_t> nt32{};
                            if (this->emulator_.memory.try_read_memory(nt_addr, &nt32, sizeof(nt32)) &&
                                nt32.Signature == PENTHeaders_t<uint32_t>::k_Signature)
                            {
                                apply_nt(nt32);
                            }
                        }
                        else
                        {
                            PENTHeaders_t<uint64_t> nt64{};
                            if (this->emulator_.memory.try_read_memory(nt_addr, &nt64, sizeof(nt64)) &&
                                nt64.Signature == PENTHeaders_t<uint64_t>::k_Signature)
                            {
                                apply_nt(nt64);
                            }
                        }
                    }
                }
                return info;
            });
        }

        process_error unmap_memory(const uint64_t address) override
        {
            return this->access_emulator([&] {
                if (address == 0)
                {
                    return process_error::unavailable;
                }

                if (this->emulator_.process.section_views.unmap_view(this->emulator_.memory, address))
                {
                    return process_error::none;
                }

                if (const auto* mod = this->emulator_.mod_manager.find_by_address(address))
                {
                    if (!mod->is_static)
                    {
                        return this->emulator_.mod_manager.unmap(mod->image_base) ? process_error::none : process_error::unavailable;
                    }

                    if (!this->emulator_.memory.get_region_info(mod->image_base).is_reserved)
                    {
                        return process_error::unavailable;
                    }

                    // Keep mod_manager.executable intact because PEB/stack size helpers read it,
                    // while freeing the mapped sections so the caller can allocate at ImageBase.
                    return unmap_module(this->emulator_.memory, *mod) ? process_error::none : process_error::unavailable;
                }

                const auto region = this->emulator_.memory.get_region_info(address);
                if (region.is_reserved && this->emulator_.memory.release_memory(region.allocation_base, 0))
                {
                    return process_error::none;
                }

                return process_error::unavailable;
            });
        }

        process_memory_result map_section_view(const uint64_t address, const uint64_t size, const memory_permission permission,
                                                 const std::span<const uint8_t> initial_data,
                                                 const uint64_t highest_address = 0) override
        {
            return this->access_emulator([&] {
                if (size == 0 || size > std::numeric_limits<size_t>::max() || initial_data.size() > size)
                {
                    return process_memory_result{.error = process_error::unavailable};
                }

                const auto process_highest = this->emulator_.highest_user_address();
                const auto highest = highest_address ? std::min(highest_address, process_highest) : process_highest;
                if (address != 0 && (address < MIN_ALLOCATION_ADDRESS || address > highest || size - 1 > highest - address))
                {
                    return process_memory_result{.error = process_error::unavailable};
                }

                const auto rw = nt_memory_permission{memory_permission::read_write};
                uint64_t mapped = 0;
                if (address != 0)
                {
                    mapped = this->emulator_.memory.allocate_memory(address, static_cast<size_t>(size), rw, false,
                                                                    memory_region_kind::file_section_view)
                                 ? address
                                 : 0;
                }
                else
                {
                    mapped = this->emulator_.memory.allocate_memory(static_cast<size_t>(size), rw, false, 0,
                                                                    memory_region_kind::file_section_view, highest);
                }

                if (!mapped)
                {
                    return process_memory_result{.error = process_error::unavailable};
                }

                if (!initial_data.empty())
                {
                    this->emulator_.memory.write_memory(mapped, initial_data.data(), initial_data.size());
                }

                this->emulator_.memory.protect_memory(mapped, static_cast<size_t>(size), nt_memory_permission{permission}, nullptr);
                return process_memory_result{.address = mapped, .size = size, .permission = permission};
            });
        }

        process_thread_create_result create_thread(const uint64_t start_address, const uint64_t argument, const uint64_t stack_size,
                                                   const uint32_t create_flags) override
        {
            return this->access_emulator([&] {
                uint64_t reserve = stack_size;
                if (reserve == 0)
                {
                    reserve = this->emulator_.mod_manager.executable ? this->emulator_.mod_manager.executable->size_of_stack_reserve : 0;
                }
                if (reserve == 0)
                {
                    reserve = STACK_SIZE;
                }
                reserve = align_up(reserve, ALLOCATION_GRANULARITY);

                const uint64_t commit =
                    stack_size != 0
                        ? stack_size
                        : (this->emulator_.mod_manager.executable ? this->emulator_.mod_manager.executable->size_of_stack_commit : 0x1000);

                const auto handle =
                    this->emulator_.process.create_thread(this->emulator_.memory, start_address, argument, reserve, create_flags, false,
                                                          commit);
                const auto* thread = this->emulator_.process.threads.get(handle);
                if (!thread)
                {
                    return process_thread_create_result{.error = process_error::unavailable};
                }

                return process_thread_create_result{
                    .thread_id = thread->id,
                    .teb = thread->teb64 ? thread->teb64->value() : 0,
                };
            });
        }

        process_error queue_apc(const uint32_t thread_id, const uint64_t apc_routine, const uint64_t arg1, const uint64_t arg2,
                                const uint64_t arg3, const uint32_t apc_flags) override
        {
            return this->access_emulator([&] {
                auto* thread = this->find_thread(thread_id);
                if (!thread)
                {
                    return process_error::invalid_process;
                }

                thread->pending_apcs.push_back({
                    .flags = apc_flags,
                    .apc_routine = apc_routine,
                    .apc_argument1 = arg1,
                    .apc_argument2 = arg2,
                    .apc_argument3 = arg3,
                });
                return process_error::none;
            });
        }

      private:
        emulator_thread* find_thread(const uint32_t thread_id) const
        {
            for (auto& thread : this->emulator_.process.threads | std::views::values)
            {
                if (thread.id == thread_id)
                {
                    return &thread;
                }
            }
            return nullptr;
        }

        template <typename Access>
        void on_thread(const uint32_t thread_id, Access&& access)
        {
            this->emulator_.debugger().run_on_emulation_thread(this->emulator_, [&] {
                if (auto* thread = this->find_thread(thread_id))
                {
                    access(*thread);
                }
            });
        }
    };
}
