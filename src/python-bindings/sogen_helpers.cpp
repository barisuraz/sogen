#include "sogen_internal.hpp"
#include <emulator_process_target.hpp>
#include <managed_process_start.hpp>
#include <registry/registry_file.hpp>
#include <windows_emulator.hpp>

namespace sogen::py
{
    std::string stop_reason_to_string(const stop_reason reason)
    {
        switch (reason)
        {
        case stop_reason::none:
            return "none";
        case stop_reason::unknown_syscall:
            return "unknown_syscall";
        case stop_reason::unimplemented_syscall:
            return "unimplemented_syscall";
        case stop_reason::syscall_exception:
            return "syscall_exception";
        case stop_reason::instruction_limit:
            return "instruction_limit";
        case stop_reason::normal_exit:
            return "normal_exit";
        case stop_reason::signal_termination:
            return "signal_termination";
        case stop_reason::unhandled_memory_violation:
            return "unhandled_memory_violation";
        case stop_reason::explicit_stop:
            return "explicit_stop";
        case stop_reason::backend_error:
            return "backend_error";
        case stop_reason::breakpoint:
            return "breakpoint";
        case stop_reason::watchpoint:
            return "watchpoint";
        case stop_reason::exception_delivery_failed:
            return "exception_delivery_failed";
        }

        return "unknown";
    }

    api_call_continuation coerce_api_continuation(nb::handle result)
    {
        if (result.is_none())
        {
            return api_call_continuation::run_original;
        }

        if (nb::isinstance<nb::bool_>(result))
        {
            return nb::cast<bool>(result) ? api_call_continuation::intercept : api_call_continuation::run_original;
        }

        return nb::cast<api_call_continuation>(result);
    }

    instruction_hook_continuation coerce_instruction_continuation(nb::handle result)
    {
        if (result.is_none())
        {
            return instruction_hook_continuation::run_instruction;
        }

        if (nb::isinstance<nb::bool_>(result))
        {
            return nb::cast<bool>(result) ? instruction_hook_continuation::skip_instruction
                                          : instruction_hook_continuation::run_instruction;
        }

        return nb::cast<instruction_hook_continuation>(result);
    }

    memory_violation_continuation coerce_memory_violation_continuation(nb::handle result)
    {
        if (result.is_none())
        {
            return memory_violation_continuation::resume;
        }

        if (nb::isinstance<nb::bool_>(result))
        {
            return nb::cast<bool>(result) ? memory_violation_continuation::resume : memory_violation_continuation::stop;
        }

        return nb::cast<memory_violation_continuation>(result);
    }

    nb::bytes read_memory_bytes(const memory_interface& memory, const uint64_t address, const size_t size)
    {
        const auto data = memory.read_memory(address, size);
        return nb::bytes(reinterpret_cast<const char*>(data.data()), static_cast<nb::ssize_t>(data.size()));
    }

    void write_memory_bytes(memory_interface& memory, const uint64_t address, const nb::bytes& buffer)
    {
        memory.write_memory(address, buffer.data(), buffer.size());
    }

    nb::bytes serialize_state_bytes(const windows_emulator& emulator)
    {
        utils::buffer_serializer serializer{};
        emulator.serialize(serializer);

        const auto data = serializer.move_buffer();
        return nb::bytes(reinterpret_cast<const char*>(data.data()), static_cast<nb::ssize_t>(data.size()));
    }

    void deserialize_state_bytes(windows_emulator& emulator, const nb::bytes& buffer)
    {
        const auto* begin = reinterpret_cast<const std::byte*>(buffer.data());
        const auto* end = begin + buffer.size();
        utils::buffer_deserializer deserializer{std::span(begin, end)};
        emulator.deserialize(deserializer);
    }

    namespace
    {
        template <typename T>
        T get_kwarg(const nb::kwargs& kwargs, const char* name, T default_value)
        {
            if (!kwargs.contains(name))
            {
                return default_value;
            }

            return nb::cast<T>(kwargs[name]);
        }

        std::vector<std::u16string> parse_arguments(const nb::object& object)
        {
            std::vector<std::u16string> result{};
            if (object.is_none())
            {
                return result;
            }

            const auto seq = nb::cast<nb::sequence>(object);
            result.reserve(static_cast<size_t>(nb::len(seq)));
            for (const auto& item : seq)
            {
                result.emplace_back(u8_to_u16(nb::cast<std::string>(item)));
            }

            return result;
        }

        utils::unordered_insensitive_u16string_map<std::u16string> parse_environment(const nb::object& object)
        {
            utils::unordered_insensitive_u16string_map<std::u16string> result{};
            if (object.is_none())
            {
                return result;
            }

            const auto dict = nb::cast<nb::dict>(object);
            for (const auto& item : dict)
            {
                result.emplace(u8_to_u16(nb::cast<std::string>(item.first)), u8_to_u16(nb::cast<std::string>(item.second)));
            }

            return result;
        }

        filesystem_mode parse_python_filesystem_mode(const std::string& name)
        {
            const auto mode = parse_filesystem_mode(name);
            if (!mode)
            {
                throw std::invalid_argument("Filesystem mode must be 'ro' or 'rw', not '" + name + "'");
            }

            return *mode;
        }

        void parse_path_mappings(const nb::object& object, std::vector<mount_spec>& mounts)
        {
            if (object.is_none())
            {
                return;
            }

            const auto dict = nb::cast<nb::dict>(object);
            for (const auto& item : dict)
            {
                mounts.push_back(mount_spec{
                    .host_path = nb::cast<std::filesystem::path>(item.second),
                    .guest_path = windows_path{nb::cast<std::filesystem::path>(item.first)},
                });
            }
        }

        void parse_mounts(const nb::object& object, std::vector<mount_spec>& mounts)
        {
            if (object.is_none())
            {
                return;
            }

            for (const auto& item : nb::cast<nb::sequence>(object))
            {
                std::vector<nb::object> fields{};
                for (const auto& field : nb::cast<nb::sequence>(item))
                {
                    fields.push_back(nb::borrow(field));
                }

                if (fields.size() != 2 && fields.size() != 3)
                {
                    throw std::invalid_argument("Mounts must be [(host_path, guest_path[, mode]), ...]");
                }

                mount_spec spec{
                    .host_path = nb::cast<std::filesystem::path>(fields[0]),
                    .guest_path = windows_path{nb::cast<std::filesystem::path>(fields[1])},
                };

                if (fields.size() == 3)
                {
                    spec.mode = parse_python_filesystem_mode(nb::cast<std::string>(fields[2]));
                }

                mounts.push_back(std::move(spec));
            }
        }

        std::unordered_map<uint16_t, uint16_t> parse_port_mappings(const nb::object& object)
        {
            std::unordered_map<uint16_t, uint16_t> result{};
            if (object.is_none())
            {
                return result;
            }

            const auto dict = nb::cast<nb::dict>(object);
            for (const auto& item : dict)
            {
                result.emplace(nb::cast<uint16_t>(item.first), nb::cast<uint16_t>(item.second));
            }

            return result;
        }

        network::network_mode get_network_mode(const nb::kwargs& kwargs)
        {
            if (!kwargs.contains("network"))
            {
                return network::network_mode::offline;
            }

            const nb::object value = kwargs["network"];
            if (!nb::isinstance<nb::str>(value))
            {
                throw nb::type_error(R"(network must be a string: "offline" or "live")");
            }

            return network::parse_network_mode(nb::cast<std::string>(value));
        }

        emulator_settings make_emulator_settings(const nb::kwargs& kwargs)
        {
            emulator_settings settings{};
            settings.disable_logging = get_kwarg<bool>(kwargs, "disable_logging", false);
            settings.use_relative_time = get_kwarg<bool>(kwargs, "use_relative_time", false);
            settings.emulation_root = get_kwarg<std::filesystem::path>(kwargs, "emulation_root", {});
            settings.registry_directory =
                get_kwarg<std::filesystem::path>(kwargs, "registry_directory", std::filesystem::path{"./registry"});
            // "cow" keeps the emulation root read-only and puts every write to its drives into root_layer.
            const auto root_mode = get_kwarg<std::string>(kwargs, "root_mode", std::string(to_string(default_root_mode)));
            const auto parsed_root_mode = parse_root_mode(root_mode);
            if (!parsed_root_mode)
            {
                throw std::invalid_argument("root_mode must be 'ro', 'rw' or 'cow', not '" + root_mode + "'");
            }
            settings.root_mode = *parsed_root_mode;
            settings.root_layer = get_kwarg<std::filesystem::path>(kwargs, "root_layer", {});
            parse_path_mappings(kwargs.contains("path_mappings") ? kwargs["path_mappings"] : nb::none(), settings.mounts);
            parse_mounts(kwargs.contains("mounts") ? kwargs["mounts"] : nb::none(), settings.mounts);
            settings.port_mappings = parse_port_mappings(kwargs.contains("port_mappings") ? kwargs["port_mappings"] : nb::none());
            settings.fake_env.number_of_processors = get_kwarg<uint32_t>(kwargs, "number_of_processors", 4);
            settings.fake_env.nt_product_type = static_cast<uint8_t>(get_kwarg<uint32_t>(kwargs, "nt_product_type", 1));
            settings.network = get_network_mode(kwargs);
            settings.stub_unimplemented_win32k_syscalls = get_kwarg<bool>(kwargs, "stub_unimplemented_win32k_syscalls", false);
            // An elevated administrator token (TokenElevation, TokenElevationTypeFull, high integrity, Administrators
            // enabled) instead of the filtered, medium-integrity token of the same administrator member.
            settings.elevated = get_kwarg<bool>(kwargs, "elevated", false);
            // Per-instruction precision (exact instruction counts, a host call per guest instruction on FEX). Off, a
            // JIT backend runs whole translated blocks; syscalls, address hooks and the report are unchanged.
            settings.use_instruction_precision = get_kwarg<bool>(kwargs, "use_instruction_precision", true);
            return settings;
        }

        application_settings make_application_settings(const nb::object& application, const nb::object& args, const nb::kwargs& kwargs)
        {
            application_settings settings{};
            settings.application = nb::cast<std::filesystem::path>(application);
            settings.working_directory = get_kwarg<std::filesystem::path>(kwargs, "working_directory", {});
            settings.arguments = parse_arguments(args);
            settings.environment = parse_environment(kwargs.contains("environment") ? kwargs["environment"] : nb::none());
            if (kwargs.contains("command_line") && !kwargs["command_line"].is_none())
            {
                settings.command_line = u8_to_u16(nb::cast<std::string>(kwargs["command_line"]));
            }
            // The guest's spelling of the application path (C:\Users\...): the process sees it as its image path.
            if (kwargs.contains("image_path_name") && !kwargs["image_path_name"].is_none())
            {
                settings.image_path_name = u8_to_u16(nb::cast<std::string>(kwargs["image_path_name"]));
            }
            return settings;
        }

        backend_type get_backend_type(const nb::kwargs& kwargs)
        {
            return get_kwarg<backend_type>(kwargs, "backend", backend_type::unicorn);
        }

        std::unique_ptr<guest_machine> create_machine(const PEMachineType machine, const nb::kwargs& kwargs)
        {
            if (machine == PEMachineType::ARM64 && !kwargs.contains("backend"))
            {
                return create_emulator_for_machine(get_machine_type(machine));
            }

            return create_emulator_for_machine(get_machine_type(machine), get_backend_type(kwargs));
        }

        PEMachineType get_empty_machine(const nb::kwargs& kwargs)
        {
            const auto architecture = get_kwarg<std::string>(kwargs, "architecture", "x86_64");
            if (architecture == "x86_64")
            {
                return PEMachineType::AMD64;
            }
            if (architecture == "arm64")
            {
                return PEMachineType::ARM64;
            }

            throw std::invalid_argument("architecture must be 'x86_64' or 'arm64'");
        }

        class python_dns_lookup : public network::dns_lookup
        {
          public:
            python_dns_lookup(nb::object callback, std::unique_ptr<network::dns_lookup> fallback)
                : callback_(std::move(callback)),
                  fallback_(std::move(fallback))
            {
            }

            std::vector<network::address> resolve_host(const std::string_view hostname, const std::optional<int> family) override
            {
                const std::string host_str(hostname);
                std::vector<network::address> results{};
                bool fall_back = false;

                {
                    nb::gil_scoped_acquire gil{};
                    try
                    {
                        nb::object fam = family ? nb::cast(*family) : nb::none();
                        nb::object ret = callback_(nb::str(host_str.c_str()), fam);
                        if (ret.is_none())
                        {
                            fall_back = true;
                        }
                        else
                        {
                            for (auto item : ret)
                            {
                                const auto ip = nb::cast<std::string>(item);
                                // Set the bytes via inet_pton; the address(string_view)
                                // ctor re-resolves through the host getaddrinfo, which
                                // would defeat the override.
                                network::address addr{};
                                in_addr v4{};
                                in6_addr v6{};
                                if (inet_pton(AF_INET, ip.c_str(), &v4) == 1)
                                {
                                    addr.set_ipv4(v4);
                                    results.push_back(addr);
                                }
                                else if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1)
                                {
                                    addr.set_ipv6(v6);
                                    results.push_back(addr);
                                }
                            }
                        }
                    }
                    catch (const std::exception& e)
                    {
                        std::fprintf(stderr, "[sogen] dns_resolver failed for %s: %s\n", host_str.c_str(), e.what());
                        fall_back = true;
                    }
                }

                // Outside the GIL: in live mode the fallback blocks on the host
                // getaddrinfo, and start() runs with the GIL released so a
                // Python watchdog thread keeps moving during a slow lookup.
                if (fall_back)
                {
                    return this->fallback_->resolve_host(hostname, family);
                }
                return results;
            }

          private:
            nb::object callback_;
            std::unique_ptr<network::dns_lookup> fallback_;
        };

        struct gil_safe_py_object
        {
            nb::object obj = nb::none();

            gil_safe_py_object() = default;

            explicit gil_safe_py_object(nb::object value)
                : obj(std::move(value))
            {
            }

            gil_safe_py_object(const gil_safe_py_object& other)
            {
                if (Py_IsInitialized())
                {
                    nb::gil_scoped_acquire gil{};
                    this->obj = other.obj;
                }
            }

            gil_safe_py_object(gil_safe_py_object&& other) noexcept = default;

            gil_safe_py_object& operator=(const gil_safe_py_object& other)
            {
                if (this != &other && Py_IsInitialized())
                {
                    nb::gil_scoped_acquire gil{};
                    this->obj = other.obj;
                }
                return *this;
            }

            gil_safe_py_object& operator=(gil_safe_py_object&& other) noexcept = default;

            ~gil_safe_py_object()
            {
                if (Py_IsInitialized())
                {
                    nb::gil_scoped_acquire gil{};
                    this->obj.reset();
                }
                else
                {
                    (void)this->obj.release();
                }
            }

            bool has_value() const
            {
                return Py_IsInitialized() && !this->obj.is_none();
            }

            nb::object clone_with_gil() const
            {
                nb::gil_scoped_acquire gil{};
                return this->obj;
            }
        };

        std::unique_ptr<guest_machine> create_machine_from_params(const PEMachineType machine, const bool has_backend,
                                                                  const backend_type backend)
        {
            if (machine == PEMachineType::ARM64 && !has_backend)
            {
                return create_emulator_for_machine(get_machine_type(machine));
            }
            return create_emulator_for_machine(get_machine_type(machine), backend);
        }

        emulator_interfaces make_emulator_interfaces(const nb::kwargs& kwargs, const network::network_mode network_mode,
                                                     process_manager* processes = nullptr)
        {
            emulator_interfaces interfaces{};
            interfaces.processes = processes;
            if (kwargs.contains("dns_resolver"))
            {
                nb::object resolver = kwargs["dns_resolver"];
                if (!resolver.is_none())
                {
                    interfaces.dns_lookup =
                        std::make_unique<python_dns_lookup>(std::move(resolver), network::create_dns_lookup(network_mode));
                }
            }
            return interfaces;
        }
    }

    staged_child::~staged_child() = default;
    staged_child::staged_child(staged_child&&) noexcept = default;
    staged_child& staged_child::operator=(staged_child&&) noexcept = default;

    std::optional<staged_emulator_handle> recording_process_manager::take_staged_emulator(const size_t index)
    {
        std::unique_ptr<staged_child> taken_child{};
        uint32_t main_tid = 0;
        uint64_t remote_threads = 0;
        uint64_t context_sets = 0;
        uint64_t apcs_queued = 0;
        uint64_t unmapped_views = 0;
        {
            const std::scoped_lock lock{this->mutex_};
            if (index >= this->entries_.size() || !this->entries_[index].child || !this->entries_[index].child->emulator)
            {
                return std::nullopt;
            }
            auto& entry = this->entries_[index];
            main_tid = entry.thread_id;
            remote_threads = entry.remote_threads;
            context_sets = entry.context_sets;
            apcs_queued = entry.apcs_queued;
            unmapped_views = entry.unmapped_views;
            taken_child = std::move(entry.child);
        }

        // Destroy the remote target first: it holds a reference to the child windows_emulator.
        taken_child->target.reset();

        auto& emu = *taken_child->emulator;
        auto& vcpu = emu.vcpu(0);

        emulator_thread* t0 = nullptr;
        for (auto& thread : emu.process.threads | std::views::values)
        {
            if (thread.id == main_tid)
            {
                t0 = &thread;
                break;
            }
        }

        const bool intact_remote_thread =
            remote_threads > 0 && context_sets == 0 && apcs_queued == 0 && unmapped_views == 0;
        if (intact_remote_thread && t0 != nullptr)
        {
            if (!emu.process.is_wow64_process)
            {
                if (const auto* ntdll = emu.mod_manager.find_by_name("ntdll.dll"))
                {
                    if (const auto exit_fn = ntdll->find_export("RtlExitUserThread"))
                    {
                        t0->start_address = exit_fn;
                        t0->argument = 0;
                        t0->setup_done = false;
                        t0->setup_if_necessary(vcpu.cpu, emu.process);
                        t0->save(vcpu.cpu);
                        t0->suspended = 0;
                    }
                }
            }
            else if (emu.process.rtl_user_thread_start32)
            {
                if (const auto* ntdll32 = emu.mod_manager.find_by_address(*emu.process.rtl_user_thread_start32))
                {
                    if (const auto exit_fn32 = ntdll32->find_export("RtlExitUserThread"))
                    {
                        t0->start_address = exit_fn32;
                        t0->argument = 0;
                        if (t0->wow64_cpu_reserved)
                        {
                            t0->wow64_cpu_reserved->access([&](WOW64_CPURESERVED& c) {
                                c.Context.Eax = static_cast<uint32_t>(exit_fn32);
                                c.Context.Ebx = 0;
                            });
                        }
                        t0->setup_done = false;
                        t0->setup_if_necessary(vcpu.cpu, emu.process);
                        t0->save(vcpu.cpu);
                        t0->suspended = 0;
                    }
                }
            }
        }

        bool any_runnable = false;
        for (const auto& thread : emu.process.threads | std::views::values)
        {
            if (!thread.is_terminated() && thread.suspended == 0)
            {
                any_runnable = true;
                break;
            }
        }
        if (!any_runnable && t0 != nullptr)
        {
            t0->suspended = 0;
        }

        emulator_thread* chosen = nullptr;
        for (auto& thread : emu.process.threads | std::views::values)
        {
            if (!thread.is_terminated() && thread.suspended == 0)
            {
                chosen = &thread;
                break;
            }
        }
        if (chosen == nullptr)
        {
            chosen = t0;
        }
        if (chosen != nullptr)
        {
            vcpu.set_active_thread(chosen);
            if (!chosen->setup_done)
            {
                chosen->setup_if_necessary(vcpu.cpu, emu.process);
            }
            else
            {
                chosen->restore(vcpu.cpu, emu.process.gdt_base);
            }
            vcpu.active_thread_saved = false;
            vcpu.switch_thread = false;
        }

        return staged_emulator_handle{
            .recorder = std::move(taken_child->recorder),
            .emulator = std::move(taken_child->emulator),
        };
    }

    std::unique_ptr<recording_process_manager> make_process_recorder(const nb::kwargs& kwargs,
                                                                     std::shared_ptr<std::vector<std::filesystem::path>> reg_files)
    {
        const auto mode = get_kwarg<std::string>(kwargs, "child_processes", "none");
        if (mode == "none")
        {
            return {};
        }

        if (mode != "record")
        {
            throw std::invalid_argument(R"(child_processes must be "none" or "record", not ")" + mode + "\"");
        }

        const auto exit_code = get_kwarg<uint32_t>(kwargs, "child_exit_code", 0);
        const auto settings = make_emulator_settings(kwargs);
        const bool has_backend = kwargs.contains("backend");
        const auto backend = has_backend ? get_backend_type(kwargs) : backend_type::unicorn;

        std::shared_ptr<gil_safe_py_object> dns_cb{};
        if (kwargs.contains("dns_resolver") && !kwargs["dns_resolver"].is_none())
        {
            dns_cb = std::make_shared<gil_safe_py_object>(nb::object(kwargs["dns_resolver"]));
        }

        constexpr uint32_t max_staging_depth = 3;
        auto factory_state = std::make_shared<child_factory>();
        *factory_state = [exit_code, settings, has_backend, backend, reg_files = std::move(reg_files), dns_cb = std::move(dns_cb),
                          weak_self = std::weak_ptr<child_factory>(factory_state)](const process_create_request& req,
                                                                                    const uint32_t depth, std::string& error) -> staged_child {
            if (depth > max_staging_depth)
            {
                error = "child staging depth limit exceeded";
                return {};
            }

            try
            {
                application_settings app_settings{};
                app_settings.application = windows_path(u8_to_u16(req.application));
                apply_managed_request(app_settings, req);

                child_factory nested_factory{};
                if (depth < max_staging_depth)
                {
                    if (const auto locked = weak_self.lock())
                    {
                        nested_factory = *locked;
                    }
                }

                auto child_recorder = std::make_unique<recording_process_manager>(exit_code, std::move(nested_factory), depth);

                emulator_interfaces interfaces{};
                interfaces.processes = child_recorder.get();
                if (dns_cb && dns_cb->has_value())
                {
                    nb::gil_scoped_acquire gil{};
                    interfaces.dns_lookup =
                        std::make_unique<python_dns_lookup>(dns_cb->clone_with_gil(), network::create_dns_lookup(settings.network));
                }

                const auto arch = get_application_machine(settings, app_settings);
                auto machine = create_machine_from_params(arch, has_backend, backend);
                auto child_emu = std::make_unique<windows_emulator>(std::move(machine), std::move(app_settings), settings,
                                                                    emulator_callbacks{}, std::move(interfaces));

                if (!req.registry_state.empty())
                {
                    utils::buffer_deserializer state{req.registry_state};
                    child_emu->registry.deserialize_runtime_state(state);
                }
                else if (reg_files)
                {
                    for (const auto& reg_file : *reg_files)
                    {
                        import_registry_file(child_emu->registry, reg_file);
                    }
                }

                child_emu->setup_process_if_necessary();
                child_emu->process.parent_process_id = req.parent_process_id;

                uint32_t init_tid = req.thread_id;
                auto& vcpu = child_emu->vcpu(0);
                if (auto* t0 = vcpu.active_thread)
                {
                    init_tid = t0->id;
                    t0->suspended = 1;
                    t0->save(vcpu.cpu);
                    // Detach while staged so access_thread_context reads/updates T0's initial CONTEXT64 on stack.
                    vcpu.set_active_thread(nullptr);
                    vcpu.switch_thread = true;
                }

                auto target = std::make_unique<emulator_process_target>(*child_emu);
                staged_child staged{};
                staged.recorder = std::move(child_recorder);
                staged.emulator = std::move(child_emu);
                staged.target = std::move(target);
                staged.initial_thread_id = init_tid;
                return staged;
            }
            catch (const std::exception& e)
            {
                error = e.what();
                return {};
            }
        };

        return std::make_unique<recording_process_manager>(exit_code, *factory_state, 0);
    }

    std::unique_ptr<windows_emulator> create_empty_emulator(const nb::kwargs& kwargs)
    {
        const auto settings = make_emulator_settings(kwargs);
        return std::make_unique<windows_emulator>(create_machine(get_empty_machine(kwargs), kwargs), settings, emulator_callbacks{},
                                                  make_emulator_interfaces(kwargs, settings.network));
    }

    std::unique_ptr<windows_emulator> create_application_emulator(const nb::object& application, const nb::object& args,
                                                                  const nb::kwargs& kwargs, process_manager* processes)
    {
        auto app_settings = make_application_settings(application, args, kwargs);
        const auto settings = make_emulator_settings(kwargs);
        auto machine = create_machine(get_application_machine(settings, app_settings), kwargs);
        return std::make_unique<windows_emulator>(std::move(machine), std::move(app_settings), settings, emulator_callbacks{},
                                                  make_emulator_interfaces(kwargs, settings.network, processes));
    }
}
