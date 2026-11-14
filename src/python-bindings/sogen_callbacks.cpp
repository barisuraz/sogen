#include "sogen_internal.hpp"
#include <windows_emulator.hpp>

#include <array>

namespace sogen::py
{
    namespace
    {
        template <typename... Args>
        void invoke_callback(const nb::object& cb, Args&&... args)
        {
            if (cb.is_none())
            {
                return;
            }

            nb::gil_scoped_acquire gil{};
            cb(std::forward<Args>(args)...);
        }

        constexpr size_t syscall_info_argument_count = 8;

        // Reads the arguments while the CPU still holds the syscall's register state (the callback runs before the
        // handler). The 64-bit return address is at [rsp] because the ntdll stubs reach the syscall instruction without
        // pushing anything. For WOW64, wow64cpu saves the x86 context with Eip = the return address into the syswow64
        // ntdll stub (popped from the `call edx` to Wow64SystemServiceCall), so the 32-bit stack at the saved Esp holds
        // the stub caller's return address followed by the 32-bit arguments (verified on NtAllocateVirtualMemory).
        syscall_info build_syscall_info(windows_emulator& win_emu, const uint32_t syscall_id, const std::string_view syscall_name)
        {
            auto& cpu = win_emu.active_cpu();
            syscall_info info{};
            info.number = syscall_id;
            info.name = std::string(syscall_name);
            info.args.reserve(syscall_info_argument_count);
            for (size_t i = 0; i < syscall_info_argument_count; ++i)
            {
                info.args.push_back(win_emu.abi().syscall_argument(cpu, i));
            }

            info.stack_pointer = cpu.read_stack_pointer();
            (void)cpu.try_read_memory(info.stack_pointer, &info.return_address, sizeof(info.return_address));

            auto& thread = win_emu.current_thread();
            if (win_emu.process.is_wow64_process && thread.wow64_cpu_reserved)
            {
                info.wow64 = true;
                const auto reserved = thread.wow64_cpu_reserved->read();
                info.wow64_eip = reserved.Context.Eip;
                info.wow64_esp = reserved.Context.Esp;

                std::array<uint32_t, syscall_info_argument_count + 1> stack32{};
                if (info.wow64_esp != 0 && cpu.try_read_memory(info.wow64_esp, stack32.data(), sizeof(stack32)))
                {
                    info.wow64_return_address = stack32[0];
                    info.args32.assign(stack32.begin() + 1, stack32.end());
                }
            }

            return info;
        }

        // Maps user-facing slot name to the corresponding nb::object member
        // pointer. Single source of truth for both `set` and the property
        // bindings in sogen_bindings_runtime.cpp.
        struct callback_slot
        {
            std::string_view name;
            nb::object callback_registry::* member;
        };

        constexpr std::array callback_slots{
            callback_slot{.name = "module_load", .member = &callback_registry::module_load_cb},
            callback_slot{.name = "module_unload", .member = &callback_registry::module_unload_cb},
            callback_slot{.name = "stdout", .member = &callback_registry::stdout_cb},
            callback_slot{.name = "syscall", .member = &callback_registry::syscall_cb},
            callback_slot{.name = "syscall_info", .member = &callback_registry::syscall_info_cb},
            callback_slot{.name = "syscall_result", .member = &callback_registry::syscall_result_cb},
            callback_slot{.name = "first_execution", .member = &callback_registry::first_execution_cb},
            callback_slot{.name = "generic_access", .member = &callback_registry::generic_access_cb},
            callback_slot{.name = "generic_activity", .member = &callback_registry::generic_activity_cb},
            callback_slot{.name = "suspicious_activity", .member = &callback_registry::suspicious_activity_cb},
            callback_slot{.name = "socket_activity", .member = &callback_registry::socket_activity_cb},
            callback_slot{.name = "exception", .member = &callback_registry::exception_cb},
            callback_slot{.name = "instruction", .member = &callback_registry::instruction_cb},
            callback_slot{.name = "memory_protect", .member = &callback_registry::memory_protect_cb},
            callback_slot{.name = "memory_allocate", .member = &callback_registry::memory_allocate_cb},
            callback_slot{.name = "memory_violate", .member = &callback_registry::memory_violate_cb},
            callback_slot{.name = "rdtsc", .member = &callback_registry::rdtsc_cb},
            callback_slot{.name = "rdtscp", .member = &callback_registry::rdtscp_cb},
            callback_slot{.name = "ioctrl", .member = &callback_registry::ioctrl_cb},
            callback_slot{.name = "debug_string", .member = &callback_registry::debug_string_cb},
            callback_slot{.name = "thread_create", .member = &callback_registry::thread_create_cb},
            callback_slot{.name = "thread_terminated", .member = &callback_registry::thread_terminated_cb},
            callback_slot{.name = "thread_set_name", .member = &callback_registry::thread_set_name_cb},
            callback_slot{.name = "thread_switch", .member = &callback_registry::thread_switch_cb},
        };
    }

    nb::object callback_registry::* callback_registry::slot_for(const std::string_view name)
    {
        const auto key = name.starts_with("on_") ? name.substr(3) : name;
        for (const auto& slot : callback_slots)
        {
            if (slot.name == key)
            {
                return slot.member;
            }
        }
        return nullptr;
    }

    callback_registry::callback_registry(windows_emulator& emulator)
        : emu(&emulator)
    {
        this->emu->callbacks.on_module_load.add([this](mapped_module& mod) { invoke_callback(this->module_load_cb, mod); });
        this->emu->callbacks.on_module_unload.add([this](mapped_module& mod) { invoke_callback(this->module_unload_cb, mod); });
        this->emu->callbacks.on_stdout = [this](std::string_view data) { invoke_callback(this->stdout_cb, std::string(data)); };
        this->emu->callbacks.on_syscall = [this](const uint32_t syscall_id, const std::string_view syscall_name) {
            if (this->syscall_cb.is_none() && this->syscall_info_cb.is_none())
            {
                return instruction_hook_continuation::run_instruction;
            }

            nb::gil_scoped_acquire gil{};
            auto continuation = instruction_hook_continuation::run_instruction;
            if (!this->syscall_cb.is_none())
            {
                continuation = coerce_instruction_continuation(this->syscall_cb(syscall_id, std::string(syscall_name)));
            }

            if (!this->syscall_info_cb.is_none())
            {
                const auto info = build_syscall_info(*this->emu, syscall_id, syscall_name);
                const auto result = coerce_instruction_continuation(this->syscall_info_cb(info));
                if (result == instruction_hook_continuation::skip_instruction)
                {
                    continuation = result;
                }
            }

            return continuation;
        };
        this->emu->callbacks.on_syscall_completed = [this](const uint32_t syscall_id, const std::string_view syscall_name) {
            if (this->syscall_result_cb.is_none() ||
                (!this->syscall_result_names.empty() && !this->syscall_result_names.contains(std::string(syscall_name))))
            {
                return;
            }

            nb::gil_scoped_acquire gil{};
            auto info = build_syscall_info(*this->emu, syscall_id, syscall_name);
            info.status = this->emu->abi().return_value(this->emu->active_cpu());
            this->syscall_result_cb(info);
        };
        this->emu->callbacks.on_generic_access = [this](std::string_view type, std::u16string_view name) {
            invoke_callback(this->generic_access_cb, std::string(type), u16_to_u8(name));
        };
        this->emu->callbacks.on_generic_activity = [this](std::string_view description) {
            invoke_callback(this->generic_activity_cb, std::string(description));
        };
        this->emu->callbacks.on_suspicious_activity = [this](std::string_view description) {
            invoke_callback(this->suspicious_activity_cb, std::string(description));
        };
        this->emu->callbacks.on_socket_activity = [this](const network::socket_activity activity, const network::address& address) {
            invoke_callback(this->socket_activity_cb, std::string(network::to_string(activity)), address.to_string());
        };
        this->emu->callbacks.on_exception = [this] { invoke_callback(this->exception_cb); };
        this->emu->callbacks.on_instruction = [this](const uint64_t address) { invoke_callback(this->instruction_cb, address); };
        this->emu->callbacks.on_first_execution = [this](const uint64_t page, const uint64_t address, const bool written,
                                                         const std::string_view origin_module, const uint64_t origin_address) {
            invoke_callback(this->first_execution_cb, first_execution_info{
                                                          .page = page,
                                                          .address = address,
                                                          .written = written,
                                                          .origin_module = std::string(origin_module),
                                                          .origin_address = origin_address,
                                                      });
        };
        this->emu->callbacks.on_memory_protect = [this](uint64_t address, uint64_t length, memory_permission permission) {
            invoke_callback(this->memory_protect_cb, address, length, permission);
        };
        this->emu->callbacks.on_memory_allocate = [this](uint64_t address, uint64_t length, memory_permission permission, bool commit) {
            invoke_callback(this->memory_allocate_cb, address, length, permission, commit);
        };
        this->emu->callbacks.on_memory_violate = [this](uint64_t address, uint64_t length, memory_operation operation,
                                                        memory_violation_type type) {
            if (this->memory_violate_cb.is_none())
            {
                return memory_violation_continuation::resume;
            }

            nb::gil_scoped_acquire gil{};
            const auto result = this->memory_violate_cb(address, length, operation, type);
            return coerce_memory_violation_continuation(result);
        };
        this->emu->callbacks.on_rdtsc = [this] { invoke_callback(this->rdtsc_cb); };
        this->emu->callbacks.on_rdtscp = [this] { invoke_callback(this->rdtscp_cb); };
        this->emu->callbacks.on_ioctrl = [this](io_device&, std::u16string_view device_name, ULONG code) {
            invoke_callback(this->ioctrl_cb, u16_to_u8(device_name), static_cast<uint32_t>(code));
        };
        this->emu->callbacks.on_debug_string.add(
            [this](std::string_view message) { invoke_callback(this->debug_string_cb, std::string(message)); });
        this->emu->callbacks.on_degraded_syscall = [this](const uint32_t syscall_id, const std::string_view syscall_name) {
            for (auto& entry : this->degraded_syscalls)
            {
                if (entry.id == syscall_id)
                {
                    ++entry.count;
                    return;
                }
            }

            this->degraded_syscalls.push_back({.id = syscall_id, .name = std::string(syscall_name), .count = 1});
        };

        if (this->emu->process.callbacks_)
        {
            this->emu->process.callbacks_->on_thread_create = [this](handle h, emulator_thread& thr) {
                invoke_callback(this->thread_create_cb, h.bits, thr.id, thr.start_address, thr.argument);
            };
            this->emu->process.callbacks_->on_thread_terminated = [this](handle h, emulator_thread& thr) {
                invoke_callback(this->thread_terminated_cb, h.bits, thr.id);
            };
            this->emu->process.callbacks_->on_thread_set_name = [this](emulator_thread& thr) {
                invoke_callback(this->thread_set_name_cb, thr.id, u16_to_u8(thr.name));
            };
            this->emu->process.callbacks_->on_thread_switch = [this](emulator_thread& current_thread, emulator_thread& new_thread) {
                invoke_callback(this->thread_switch_cb, current_thread.id, new_thread.id);
            };
        }
    }

    void callback_registry::set(const std::string_view name, nb::object callable)
    {
        if (callable.is_valid() && !callable.is_none() && !PyCallable_Check(callable.ptr()))
        {
            throw std::runtime_error("callback must be callable or None");
        }

        const auto member = slot_for(name);
        if (!member)
        {
            throw std::runtime_error("Unknown callback name: " + std::string(name));
        }

        this->*member = std::move(callable);

        // Execution traps cost a VM exit per executed page, so they are only armed while someone listens.
        if (member == &callback_registry::first_execution_cb)
        {
            const bool enable = this->first_execution_cb.is_valid() && !this->first_execution_cb.is_none();
            if (!this->emu->enable_first_execution_traps(enable) && enable)
            {
                throw std::runtime_error("on_first_execution needs a backend with execution traps (kvm)");
            }
        }
    }

    void callback_registry::clear(const std::string_view name)
    {
        set(name, nb::none());
    }
}
