#include <nanobind/nanobind.h>

#include "sogen_internal.hpp"
#include <ranges>
#include <windows_emulator.hpp>
#include <registry/registry_file.hpp>

namespace sogen::py
{
    namespace
    {
        // Build a property accessor pair for a callback slot. Pairs nicely with
        // callback_registry::slot_for so all callback wiring lives in one table.
        template <auto Member>
        void bind_callback_property(nb::class_<callback_registry>& c, const char* name, const char* slot_name)
        {
            c.def_prop_rw(
                name, [](callback_registry& self) { return self.*Member; },
                [slot_name](callback_registry& self, nb::object callback) { self.set(slot_name, std::move(callback)); },
                nb::arg("callback").none());
        }

        void register_api_call_decorator(nb::module_& m)
        {
            m.def(
                "api_call",
                [](function_calling_convention cc, nb::object params, nb::object restype) {
                    return nb::cpp_function([cc, params = std::move(params), restype = std::move(restype)](nb::handle fn) -> nb::object {
                        nb::setattr(fn, "_sogen_api_cc", nb::cast(cc));
                        nb::setattr(fn, "_sogen_api_params", params);
                        nb::setattr(fn, "_sogen_api_restype", restype);
                        return nb::borrow<nb::object>(fn);
                    });
                },
                nb::arg("cc"), nb::arg("params") = nb::none(), nb::arg("restype") = nb::none());
        }

        void alias_windows_symbol(nb::module_& root, nb::module_& windows, const char* name)
        {
            nb::setattr(root, name, windows.attr(name));
        }
    }

    void register_windows_runtime_bindings(nb::module_& m)
    {
        register_api_call_decorator(m);

        nb::class_<hook_handle>(m, "Hook", nb::type_slots{owner_gc_slots<hook_handle>.data()})
            .def("remove", &hook_handle::remove)
            .def_prop_ro("active", &hook_handle::active);

        nb::class_<api_hook_registry>(m, "ApiHooks")
            .def("__setitem__", &api_hook_registry::set_item)
            .def("__delitem__", &api_hook_registry::del_item)
            .def("clear", &api_hook_registry::clear)
            .def_prop_ro("errors", [](const api_hook_registry& self) { return self.errors; });

        nb::class_<hook_registry>(m, "Hooks")
            .def("memory_execution", &hook_registry::memory_execution)
            .def("memory_execution_at", &hook_registry::memory_execution_at)
            .def("memory_read", &hook_registry::memory_read)
            .def("memory_write", &hook_registry::memory_write)
            .def("memory_write_at", &hook_registry::memory_write_at, nb::arg("address"), nb::arg("size"), nb::arg("callback"))
            .def("instruction", &hook_registry::instruction)
            .def("interrupt", &hook_registry::interrupt)
            .def("memory_violation", &hook_registry::memory_violation)
            .def("basic_block", &hook_registry::basic_block)
            .def_prop_ro("apis", [](hook_registry& self) -> api_hook_registry& { return *self.apis; }, nb::rv_policy::reference_internal);

        nb::class_<memory_manager>(m, "MemoryManager")
            .def("read_memory",
                 [](const memory_manager& self, uint64_t address, size_t size) { return read_memory_bytes(self, address, size); })
            .def("write_memory",
                 [](memory_manager& self, uint64_t address, const nb::bytes& buffer) { write_memory_bytes(self, address, buffer); })
            .def(
                "allocate_memory",
                [](memory_manager& self, size_t size, memory_permission permissions, bool reserve_only, uint64_t start,
                   memory_region_kind kind) { return self.allocate_memory(size, permissions, reserve_only, start, kind); },
                nb::arg("size"), nb::arg("permissions"), nb::arg("reserve_only") = false, nb::arg("start") = 0,
                nb::arg("kind") = memory_region_kind::private_allocation)
            .def("protect_memory",
                 [](memory_manager& self, uint64_t address, size_t size, memory_permission permissions) {
                     return self.protect_memory(address, size, nt_memory_permission{permissions});
                 })
            .def("commit_memory",
                 [](memory_manager& self, uint64_t address, size_t size, memory_permission permissions) {
                     return self.commit_memory(address, size, nt_memory_permission{permissions});
                 })
            .def("decommit_memory", &memory_manager::decommit_memory)
            .def("release_memory", &memory_manager::release_memory)
            .def("find_free_allocation_base",
                 static_cast<uint64_t (memory_manager::*)(size_t, uint64_t) const>(&memory_manager::find_free_allocation_base))
            .def("get_region_info", &memory_manager::get_region_info)
            .def("compute_memory_stats", &memory_manager::compute_memory_stats)
            .def_prop_rw("default_allocation_address", &memory_manager::get_default_allocation_address,
                         &memory_manager::set_default_allocation_address);

        nb::class_<emulator_thread>(m, "Thread")
            .def_prop_ro("id", [](const emulator_thread& self) { return self.id; })
            .def_prop_ro("name", [](const emulator_thread& self) { return u16_to_u8(self.name); })
            .def_prop_ro("start_address", [](const emulator_thread& self) { return self.start_address; })
            .def_prop_ro("argument", [](const emulator_thread& self) { return self.argument; })
            .def_prop_ro("executed_instructions", [](const emulator_thread& self) { return self.executed_instructions; })
            .def_prop_ro("current_ip", [](const emulator_thread& self) { return self.current_ip; })
            .def_prop_ro("previous_ip", [](const emulator_thread& self) { return self.previous_ip; })
            .def_prop_ro("setup_done", [](const emulator_thread& self) { return self.setup_done; })
            .def_prop_ro("exit_status", [](const emulator_thread& self) -> nb::object {
                if (!self.exit_status.has_value())
                {
                    return nb::none();
                }

                return nb::int_(*self.exit_status);
            });

        nb::class_<syscall_info>(m, "SyscallInfo")
            .def_ro("number", &syscall_info::number)
            .def_ro("name", &syscall_info::name)
            .def_ro("args", &syscall_info::args)
            .def_ro("return_address", &syscall_info::return_address)
            .def_ro("stack_pointer", &syscall_info::stack_pointer)
            .def_ro("wow64", &syscall_info::wow64)
            .def_ro("wow64_eip", &syscall_info::wow64_eip)
            .def_ro("wow64_esp", &syscall_info::wow64_esp)
            .def_ro("wow64_return_address", &syscall_info::wow64_return_address)
            .def_ro("args32", &syscall_info::args32)
            .def_ro("status", &syscall_info::status);

        nb::class_<first_execution_info>(m, "FirstExecution")
            .def_ro("page", &first_execution_info::page)
            .def_ro("address", &first_execution_info::address)
            .def_ro("written", &first_execution_info::written)
            .def_ro("origin_module", &first_execution_info::origin_module)
            .def_ro("origin_address", &first_execution_info::origin_address);

        nb::class_<write_watch_hit>(m, "WriteWatchHit")
            .def_ro("address", &write_watch_hit::address)
            .def_ro("size", &write_watch_hit::size)
            .def_ro("next_ip", &write_watch_hit::next_ip)
            .def_ro("module", &write_watch_hit::module)
            .def_ro("offset", &write_watch_hit::offset)
            .def_ro("thread_id", &write_watch_hit::thread_id)
            .def_ro("by_emulator", &write_watch_hit::by_emulator)
            .def_ro("syscall", &write_watch_hit::syscall)
            .def_ro("registers", &write_watch_hit::registers)
            .def_ro("stack", &write_watch_hit::stack)
            .def_ro("stack_modules", &write_watch_hit::stack_modules)
            .def_ro("caller_module", &write_watch_hit::caller_module)
            .def_ro("caller_address", &write_watch_hit::caller_address);

        auto callbacks_class = nb::class_<callback_registry>(m, "Callbacks");
        bind_callback_property<&callback_registry::module_load_cb>(callbacks_class, "on_module_load", "module_load");
        bind_callback_property<&callback_registry::module_unload_cb>(callbacks_class, "on_module_unload", "module_unload");
        bind_callback_property<&callback_registry::stdout_cb>(callbacks_class, "on_stdout", "stdout");
        bind_callback_property<&callback_registry::syscall_cb>(callbacks_class, "on_syscall", "syscall");
        bind_callback_property<&callback_registry::syscall_info_cb>(callbacks_class, "on_syscall_info", "syscall_info");
        // on_syscall_result(info): after the handler, with info.status; syscall_result_names limits it to these names.
        bind_callback_property<&callback_registry::syscall_result_cb>(callbacks_class, "on_syscall_result", "syscall_result");
        callbacks_class.def_prop_rw(
            "syscall_result_names",
            [](const callback_registry& self) { return std::vector<std::string>(self.syscall_result_names.begin(), self.syscall_result_names.end()); },
            [](callback_registry& self, const std::vector<std::string>& names) {
                self.syscall_result_names = std::unordered_set<std::string>(names.begin(), names.end());
            });
        bind_callback_property<&callback_registry::first_execution_cb>(callbacks_class, "on_first_execution", "first_execution");
        bind_callback_property<&callback_registry::generic_access_cb>(callbacks_class, "on_generic_access", "generic_access");
        bind_callback_property<&callback_registry::generic_activity_cb>(callbacks_class, "on_generic_activity", "generic_activity");
        bind_callback_property<&callback_registry::suspicious_activity_cb>(callbacks_class, "on_suspicious_activity",
                                                                           "suspicious_activity");
        bind_callback_property<&callback_registry::socket_activity_cb>(callbacks_class, "on_socket_activity", "socket_activity");
        bind_callback_property<&callback_registry::exception_cb>(callbacks_class, "on_exception", "exception");
        bind_callback_property<&callback_registry::instruction_cb>(callbacks_class, "on_instruction", "instruction");
        bind_callback_property<&callback_registry::memory_protect_cb>(callbacks_class, "on_memory_protect", "memory_protect");
        bind_callback_property<&callback_registry::memory_allocate_cb>(callbacks_class, "on_memory_allocate", "memory_allocate");
        bind_callback_property<&callback_registry::memory_violate_cb>(callbacks_class, "on_memory_violate", "memory_violate");
        bind_callback_property<&callback_registry::rdtsc_cb>(callbacks_class, "on_rdtsc", "rdtsc");
        bind_callback_property<&callback_registry::rdtscp_cb>(callbacks_class, "on_rdtscp", "rdtscp");
        bind_callback_property<&callback_registry::ioctrl_cb>(callbacks_class, "on_ioctrl", "ioctrl");
        bind_callback_property<&callback_registry::debug_string_cb>(callbacks_class, "on_debug_string", "debug_string");
        bind_callback_property<&callback_registry::thread_create_cb>(callbacks_class, "on_thread_create", "thread_create");
        bind_callback_property<&callback_registry::thread_terminated_cb>(callbacks_class, "on_thread_terminated", "thread_terminated");
        bind_callback_property<&callback_registry::thread_set_name_cb>(callbacks_class, "on_thread_set_name", "thread_set_name");
        bind_callback_property<&callback_registry::thread_switch_cb>(callbacks_class, "on_thread_switch", "thread_switch");

        nb::class_<sogen_process_context>(m, "ProcessContext")
            .def_prop_ro("is_wow64_process", [](const sogen_process_context& self) { return self.is_wow64_process(); })
            .def_prop_ro("exit_status",
                         [](const sogen_process_context& self) -> nb::object {
                             if (!self.exit_status().has_value())
                             {
                                 return nb::none();
                             }

                             return nb::int_(*self.exit_status());
                         })
            .def_prop_ro("live_thread_count", &sogen_process_context::live_thread_count)
            .def_prop_ro("spawned_thread_count", &sogen_process_context::spawned_thread_count)
            .def_prop_ro("active_thread", &sogen_process_context::active_thread, nb::rv_policy::reference_internal)
            .def_prop_ro("callbacks", &sogen_process_context::callback_view, nb::rv_policy::reference_internal);

        nb::class_<sogen_windows_emulator>(m, "Emulator")
            .def("start", &sogen_windows_emulator::start, nb::arg("count") = 0, nb::call_guard<nb::gil_scoped_release>())
            .def("stop", &sogen_windows_emulator::stop)
            .def("save_snapshot", &sogen_windows_emulator::save_snapshot)
            .def("restore_snapshot", &sogen_windows_emulator::restore_snapshot)
            .def("serialize_state", &sogen_windows_emulator::serialize_state)
            .def("deserialize_state", &sogen_windows_emulator::deserialize_state)
            .def("setup_process_if_necessary", &sogen_windows_emulator::setup_process_if_necessary,
                 nb::call_guard<nb::gil_scoped_release>())
            .def("yield_thread", &sogen_windows_emulator::yield_thread, nb::arg("alertable") = false,
                 nb::call_guard<nb::gil_scoped_release>())
            .def("perform_thread_switch", &sogen_windows_emulator::perform_thread_switch, nb::call_guard<nb::gil_scoped_release>())
            .def("activate_thread", &sogen_windows_emulator::activate_thread)
            .def_prop_ro("executed_instructions",
                         [](const sogen_windows_emulator& self) { return self.native().get_executed_instructions(); })
            .def_prop_ro("last_stop_reason",
                         [](const sogen_windows_emulator& self) { return stop_reason_to_string(self.native().last_stop_reason()); })
            .def_prop_ro("last_stop_reason_code",
                         [](const sogen_windows_emulator& self) { return static_cast<int>(self.native().last_stop_reason()); })
            .def_prop_ro("last_stop_detail", [](const sogen_windows_emulator& self) { return self.native().last_stop_detail(); })
            .def_prop_ro("backend_name", [](const sogen_windows_emulator& self) { return self.native().emu().get_name(); })
            .def_prop_ro("uses_instruction_precision",
                         [](const sogen_windows_emulator& self) { return self.native().uses_instruction_precision(); })
            // The process parameters' ImagePathName: create_application(image_path_name=...) when it names the
            // application, else the case-folded application path.
            .def_prop_ro("image_path_name",
                         [](const sogen_windows_emulator& self) { return u16_to_u8(self.native().application_image_path()); })
            .def_prop_ro("degraded_syscalls",
                         [](const sogen_windows_emulator& self) {
                             nb::list result{};
                             for (const auto& entry : self.callbacks->degraded_syscalls)
                             {
                                 nb::dict item{};
                                 item["id"] = entry.id;
                                 item["name"] = entry.name;
                                 item["count"] = entry.count;
                                 result.append(item);
                             }

                             return result;
                         })
            // child_processes="record": every process start the guest asked for, in order; None when not recording.
            .def_prop_ro("started_processes",
                         [](const sogen_windows_emulator& self) -> nb::object {
                             if (!self.process_recorder)
                             {
                                 return nb::none();
                             }

                             nb::list result{};
                             const auto entries = self.process_recorder->entries();
                             for (size_t i = 0; i < entries.size(); ++i)
                             {
                                 const auto& entry = entries[i];
                                 const auto& request = entry.request;
                                 const auto kinds = entry.injection_kinds();
                                 nb::list ranges{};
                                 for (const auto& range : entry.written_ranges)
                                 {
                                     nb::dict rdict{};
                                     rdict["address"] = range.address;
                                     rdict["size"] = range.size;
                                     rdict["kind"] = range.kind;
                                     ranges.append(rdict);
                                 }

                                 nb::dict item{};
                                 item["index"] = i;
                                 item["application"] = request.application;
                                 item["command_line"] = request.command_line;
                                 item["argument0"] = request.argument0;
                                 item["arguments"] = request.arguments;
                                 item["working_directory"] = request.working_directory;
                                 item["process_id"] = entry.process_id;
                                 item["thread_id"] = entry.thread_id;
                                 item["parent_process_id"] = request.parent_process_id;
                                 item["debugged"] = request.debugged;
                                 item["process_flags"] = request.process_flags;
                                 item["thread_flags"] = request.thread_flags;
                                 item["console_handle"] = request.console_handle;
                                 item["console_flags"] = request.console_flags;
                                 item["window_flags"] = request.window_flags;
                                 item["show_window_flags"] = request.show_window_flags;
                                 item["wall_time"] = entry.wall_time;
                                 item["resumed"] = entry.resumed;
                                 item["memory_allocations"] = entry.allocations;
                                 item["memory_writes"] = entry.memory_writes;
                                 item["memory_bytes_written"] = entry.bytes_written;
                                 item["terminated_with"] =
                                     entry.terminated_with ? nb::object(nb::int_(*entry.terminated_with)) : nb::none();
                                 item["staged"] = entry.staged;
                                 item["stage_error"] = entry.stage_error.empty() ? nb::none() : nb::cast(entry.stage_error);
                                 item["injected"] = !kinds.empty();
                                 item["injection_kinds"] = kinds;
                                 item["context_sets"] = entry.context_sets;
                                 item["remote_threads"] = entry.remote_threads;
                                 item["apcs_queued"] = entry.apcs_queued;
                                 item["mapped_views"] = entry.mapped_views;
                                 item["unmapped_views"] = entry.unmapped_views;
                                 item["written_ranges"] = ranges;
                                 result.append(item);
                             }

                             return result;
                         })
            .def_prop_ro("refused_process_starts",
                         [](const sogen_windows_emulator& self) -> nb::object {
                             return self.process_recorder ? nb::object(nb::int_(self.process_recorder->refused())) : nb::none();
                         })
            .def_prop_ro("child_exit_code",
                         [](const sogen_windows_emulator& self) -> nb::object {
                             return self.process_recorder ? nb::object(nb::int_(self.process_recorder->exit_code())) : nb::none();
                         })
            .def_prop_ro("emulation_root", [](const sogen_windows_emulator& self) { return self.native().emulation_root; })
            .def_prop_ro("process", &sogen_windows_emulator::process, nb::rv_policy::reference_internal)
            .def_prop_ro("memory", &sogen_windows_emulator::memory, nb::rv_policy::reference_internal)
            .def_prop_ro("current_thread", &sogen_windows_emulator::current_thread, nb::rv_policy::reference_internal)
            .def_prop_ro("current_thread_id",
                         [](const sogen_windows_emulator& self) -> nb::object {
                             const auto id = self.current_thread_id();
                             if (!id.has_value())
                             {
                                 return nb::none();
                             }

                             return nb::int_(*id);
                         })
            .def_prop_ro(
                "callbacks", [](sogen_windows_emulator& self) -> callback_registry& { return *self.callbacks; },
                nb::rv_policy::reference_internal)
            .def_prop_ro(
                "hooks", [](sogen_windows_emulator& self) -> hook_registry& { return *self.hooks; }, nb::rv_policy::reference_internal)
            .def("read_memory", &sogen_windows_emulator::read_memory)
            .def("write_memory", &sogen_windows_emulator::write_memory)
            .def("read_register", nb::overload_cast<x86_register>(&sogen_windows_emulator::read_register, nb::const_))
            .def("write_register", nb::overload_cast<x86_register, uint64_t>(&sogen_windows_emulator::write_register, nb::const_))
            .def("read_register", nb::overload_cast<arm64_register>(&sogen_windows_emulator::read_register, nb::const_))
            .def("write_register", nb::overload_cast<arm64_register, uint64_t>(&sogen_windows_emulator::write_register, nb::const_))
            .def("read_register_bytes", nb::overload_cast<x86_register, size_t>(&sogen_windows_emulator::read_register_bytes, nb::const_))
            .def("write_register_bytes",
                 nb::overload_cast<x86_register, const nb::bytes&>(&sogen_windows_emulator::write_register_bytes, nb::const_))
            .def("read_register_bytes", nb::overload_cast<arm64_register, size_t>(&sogen_windows_emulator::read_register_bytes, nb::const_))
            .def("write_register_bytes",
                 nb::overload_cast<arm64_register, const nb::bytes&>(&sogen_windows_emulator::write_register_bytes, nb::const_))
            // Imports a .reg file ("Windows Registry Editor Version 5.00") into the in-memory registry, as the analyzer's
            // --reg-file does after it created the emulator. No hive file on disk is written or changed. Call it before start().
            .def(
                "import_registry_file",
                [](const sogen_windows_emulator& self, const std::filesystem::path& file) {
                    import_registry_file(self.native().registry, file);
                    if (self.imported_reg_files)
                    {
                        self.imported_reg_files->push_back(file);
                    }
                },
                nb::arg("path"))
            .def(
                "read_child_memory",
                [](const sogen_windows_emulator& self, const size_t index, const uint64_t address, const size_t size) {
                    if (!self.process_recorder)
                    {
                        throw std::runtime_error("child process recording is not enabled");
                    }
                    const auto res = self.process_recorder->read_child_memory(index, address, size);
                    if (!res)
                    {
                        if (res.error == process_error::invalid_process)
                        {
                            throw nb::index_error("child process index out of range");
                        }
                        throw std::runtime_error("failed to read child process memory");
                    }
                    return nb::bytes(res.data.data(), res.data.size());
                },
                nb::arg("index"), nb::arg("address"), nb::arg("size"))
            .def(
                "take_staged_process",
                [](const sogen_windows_emulator& self, const size_t index) -> nb::object {
                    if (!self.process_recorder)
                    {
                        return nb::none();
                    }
                    auto taken = self.process_recorder->take_staged_emulator(index);
                    if (!taken)
                    {
                        return nb::none();
                    }
                    auto child_reg_files = self.imported_reg_files
                                               ? std::make_shared<std::vector<std::filesystem::path>>(*self.imported_reg_files)
                                               : std::make_shared<std::vector<std::filesystem::path>>();
                    return nb::cast(
                        sogen_windows_emulator(std::move(taken->emulator), std::move(taken->recorder), std::move(child_reg_files)));
                },
                nb::arg("index"))
            .def_prop_ro(
                "loaded_modules",
                [](const sogen_windows_emulator& self) {
                    std::vector<mapped_module> mods{};
                    const auto& table = self.native().mod_manager.modules();
                    mods.reserve(table.size());
                    for (const auto& mod : table | std::views::values)
                    {
                        mods.push_back(mod);
                    }
                    return mods;
                })
            .def("get_host_port", &sogen_windows_emulator::get_host_port)
            .def("get_emulator_port", &sogen_windows_emulator::get_emulator_port)
            .def("map_port", &sogen_windows_emulator::map_port);

        nb::setattr(m, "WindowsEmulator", m.attr("Emulator"));

        m.def("create_empty", [](nb::kwargs kwargs) { // NOLINT(performance-unnecessary-value-param)
#if defined(_M_ARM64) && !SOGEN_ENABLE_RUST_CODE
            // ARM64 builds have no x86-64 guest backend; applications pick their guest from the executable.
            if (!kwargs.contains("architecture") || nb::cast<std::string>(kwargs["architecture"]) != "arm64")
            {
                throw std::runtime_error("The Windows x86-64 personality is unavailable in this ARM64 build; pass architecture=\"arm64\"");
            }
#endif
            return sogen_windows_emulator(create_empty_emulator(kwargs));
        });
        m.def("create_application", [](nb::object application, nb::kwargs kwargs) { // NOLINT(performance-unnecessary-value-param)
            auto reg_files = std::make_shared<std::vector<std::filesystem::path>>();
            auto recorder = make_process_recorder(kwargs, reg_files);
            auto emulator = create_application_emulator(application, nb::none(), kwargs, recorder.get());
            return sogen_windows_emulator(std::move(emulator), std::move(recorder), std::move(reg_files));
        });
        m.def("create_application",
              [](nb::object application, nb::object application_args, nb::kwargs kwargs) { // NOLINT(performance-unnecessary-value-param)
                  auto reg_files = std::make_shared<std::vector<std::filesystem::path>>();
                  auto recorder = make_process_recorder(kwargs, reg_files);
                  auto emulator = create_application_emulator(application, application_args, kwargs, recorder.get());
                  return sogen_windows_emulator(std::move(emulator), std::move(recorder), std::move(reg_files));
              });
    }

    void register_runtime_bindings(nb::module_& m)
    {
        auto windows = nb::borrow<nb::module_>(m.attr("windows"));

        register_api_call_decorator(m);

        alias_windows_symbol(m, windows, "Hook");
        alias_windows_symbol(m, windows, "ApiHooks");
        alias_windows_symbol(m, windows, "Hooks");
        alias_windows_symbol(m, windows, "MemoryManager");
        alias_windows_symbol(m, windows, "Thread");
        alias_windows_symbol(m, windows, "Callbacks");
        alias_windows_symbol(m, windows, "ProcessContext");
        alias_windows_symbol(m, windows, "Emulator");
        alias_windows_symbol(m, windows, "WindowsEmulator");
        alias_windows_symbol(m, windows, "create_empty");
        alias_windows_symbol(m, windows, "create_application");
    }
}
