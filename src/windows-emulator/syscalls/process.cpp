#include "../decoy_processes.hpp"
#include "../std_include.hpp"
#include "../emulator_utils.hpp"
#include "../syscall_utils.hpp"
#include "../devices/named_pipe.hpp"

#include <utils/finally.hpp>

namespace sogen
{

    namespace syscalls
    {
        NTSTATUS handle_NtAllocateVirtualMemory(const syscall_context& c, handle process_handle, emulator_object<uint64_t> base_address,
                                                uint64_t zero_bits, emulator_object<uint64_t> bytes_to_allocate, uint32_t allocation_type,
                                                uint32_t page_protection);

        namespace
        {
            constexpr ULONG windows_cui_subsystem = 3;
            constexpr USHORT executable_large_address_aware_image = 0x0022;
            constexpr ULONG process_create_flags_inherit_handles = 4;

            struct image_start_info
            {
                uint16_t machine{};
                uint64_t image_base{};
                uint32_t image_size{};
                uint32_t entry_rva{};
                bool pe32{};
            };

            // Reads up to buffer.size() bytes at offset; the count read.
            size_t read_file_at(const open_result& input, const uint64_t offset, const std::span<std::byte> buffer)
            {
                if (!input.file || !input.file->seek(static_cast<int64_t>(offset), SEEK_SET))
                {
                    return 0;
                }
                return input.file->read(buffer);
            }

            template <typename T>
            T read_le(const std::span<const std::byte> bytes, const size_t offset)
            {
                T value{};
                if (offset <= bytes.size() && sizeof(T) <= bytes.size() - offset)
                {
                    std::memcpy(&value, bytes.data() + offset, sizeof(T));
                }
                return value;
            }

            // Machine, ImageBase, SizeOfImage and AddressOfEntryPoint of a program, from its headers. Only an I386 PE32
            // or an AMD64 PE32+ is answered: those are the children an x64 parent can have a context shape for.
            std::optional<image_start_info> read_image_start_info(const file_system& file_sys, const windows_path& path)
            {
                const auto input = file_sys.open_read(path);
                std::array<std::byte, 0x400> header{};
                const auto got = read_file_at(input, 0, header);
                const std::span<const std::byte> bytes{header.data(), got};

                if (got < 0x40 || read_le<uint16_t>(bytes, 0) != 0x5A4D)
                {
                    return std::nullopt;
                }
                const size_t nt = read_le<uint32_t>(bytes, 0x3C);
                const size_t opt = nt + 4 + 20; // signature, IMAGE_FILE_HEADER
                if (nt > got || got - nt < 0x78 || read_le<uint32_t>(bytes, nt) != 0x4550)
                {
                    return std::nullopt;
                }

                image_start_info info{};
                info.machine = read_le<uint16_t>(bytes, nt + 4);
                const auto magic = read_le<uint16_t>(bytes, opt);
                info.entry_rva = read_le<uint32_t>(bytes, opt + 16);
                info.image_size = read_le<uint32_t>(bytes, opt + 56);
                if (magic == 0x10B && info.machine == 0x14C) // IMAGE_FILE_MACHINE_I386
                {
                    info.pe32 = true;
                    info.image_base = read_le<uint32_t>(bytes, opt + 28);
                }
                else if (magic == 0x20B && info.machine == 0x8664) // IMAGE_FILE_MACHINE_AMD64
                {
                    info.image_base = read_le<uint64_t>(bytes, opt + 24);
                }
                else
                {
                    return std::nullopt;
                }
                return info;
            }

            // The address of a named export of a PE32 DLL mapped at its preferred base, read from the file. Used for
            // ntdll32!RtlUserThreadStart when the parent is a native process that has no ntdll32 of its own. Not the exact
            // address: Sogen relocates ntdll32 into its 32-bit image range and Windows moves it per boot; it is plausible.
            std::optional<uint64_t> find_pe32_export_at_preferred_base(const file_system& file_sys, const windows_path& path,
                                                                       const std::string_view name)
            {
                const auto input = file_sys.open_read(path);
                std::array<std::byte, 0x1000> header{};
                const auto got = read_file_at(input, 0, header);
                const std::span<const std::byte> h{header.data(), got};
                if (got < 0x40 || read_le<uint16_t>(h, 0) != 0x5A4D)
                {
                    return std::nullopt;
                }
                const size_t nt = read_le<uint32_t>(h, 0x3C);
                const size_t opt = nt + 4 + 20;
                if (nt > got || got - nt < 0xF8 || read_le<uint32_t>(h, nt) != 0x4550 || read_le<uint16_t>(h, opt) != 0x10B)
                {
                    return std::nullopt;
                }
                const uint64_t image_base = read_le<uint32_t>(h, opt + 28);
                const uint32_t export_rva = read_le<uint32_t>(h, opt + 96);
                const size_t section_count = read_le<uint16_t>(h, nt + 6);
                const size_t sections = opt + read_le<uint16_t>(h, nt + 20);
                if (export_rva == 0)
                {
                    return std::nullopt;
                }

                // The section holding the export directory is read whole; names and tables live there in system DLLs.
                std::vector<std::byte> data{};
                uint32_t section_rva = 0;
                for (size_t i = 0; i < section_count; ++i)
                {
                    const size_t s = sections + i * 40;
                    const uint32_t va = read_le<uint32_t>(h, s + 12);
                    const uint32_t raw_size = read_le<uint32_t>(h, s + 16);
                    const uint32_t raw_ptr = read_le<uint32_t>(h, s + 20);
                    if (raw_size != 0 && export_rva >= va && export_rva - va < raw_size && raw_size <= (16u << 20))
                    {
                        data.resize(raw_size);
                        data.resize(read_file_at(input, raw_ptr, data));
                        section_rva = va;
                        break;
                    }
                }
                const std::span<const std::byte> d{data};
                const auto at = [&](const uint32_t rva) -> size_t { return rva >= section_rva ? rva - section_rva : SIZE_MAX; };
                const size_t dir = at(export_rva);
                const size_t name_count = std::min<size_t>(read_le<uint32_t>(d, dir + 24), d.size() / 4); // a damaged DLL
                const size_t functions = at(read_le<uint32_t>(d, dir + 28));
                const size_t names = at(read_le<uint32_t>(d, dir + 32));
                const size_t ordinals = at(read_le<uint32_t>(d, dir + 36));
                if (data.empty() || dir == SIZE_MAX || functions == SIZE_MAX || names == SIZE_MAX || ordinals == SIZE_MAX)
                {
                    return std::nullopt;
                }
                for (size_t i = 0; i < name_count; ++i)
                {
                    const size_t entry = at(read_le<uint32_t>(d, names + i * size_t{4}));
                    if (entry >= d.size() || d.size() - entry <= name.size() ||
                        std::memcmp(d.data() + entry, name.data(), name.size()) != 0 || d[entry + name.size()] != std::byte{0})
                    {
                        continue;
                    }
                    const uint16_t ordinal = read_le<uint16_t>(d, ordinals + i * size_t{2});
                    const uint32_t rva = read_le<uint32_t>(d, functions + ordinal * size_t{4});
                    return rva != 0 ? std::optional{image_base + rva} : std::nullopt;
                }
                return std::nullopt;
            }

            struct process_io_counters
            {
                uint64_t read_operation_count;
                uint64_t write_operation_count;
                uint64_t other_operation_count;
                uint64_t read_transfer_count;
                uint64_t write_transfer_count;
                uint64_t other_transfer_count;
            };

            static_assert(sizeof(process_io_counters) == 48);

            struct process_handle_information
            {
                ULONG handle_count;
                ULONG handle_count_high_watermark;
            };

            static_assert(sizeof(process_handle_information) == 8);

            NTSTATUS probe_output_buffer(const syscall_context& c, const uint64_t buffer, const uint32_t length)
            {
                return is_writable_range(c.win_emu.memory, buffer, length) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
            }

            template <typename T, typename Fill>
            NTSTATUS query_exact_size(const syscall_context& c, const uint64_t buffer, const uint32_t length,
                                      const emulator_object<uint32_t> return_length, const Fill& fill)
            {
                if (length != sizeof(T))
                {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                if (const auto status = probe_output_buffer(c, buffer, length); status != STATUS_SUCCESS)
                {
                    return status;
                }

                T value{};
                fill(value);
                c.emu.write_memory(buffer, &value, sizeof(value));

                if (return_length)
                {
                    return_length.try_write(static_cast<uint32_t>(sizeof(T)));
                }

                return STATUS_SUCCESS;
            }

            // The defaults of a process without a job: unlimited pools, page file and time. GlobalMemoryStatusEx caps the
            // available page file at PagefileLimit, so zero would report no memory at all.
            template <typename Traits>
            EMU_QUOTA_LIMITS<Traits> default_quota_limits()
            {
                using size_type = Traits::SIZE_T;
                constexpr auto unlimited = static_cast<size_type>(~0ULL);

                return {
                    .PagedPoolLimit = unlimited,
                    .NonPagedPoolLimit = unlimited,
                    .MinimumWorkingSetSize = 0xC8000,
                    .MaximumWorkingSetSize = 0x159000,
                    .PagefileLimit = unlimited,
                    .TimeLimit = -1,
                };
            }

            std::vector<std::u16string> parse_command_line(const std::u16string_view command_line)
            {
                std::vector<std::u16string> arguments{};
                size_t offset = 0;

                while (offset < command_line.size())
                {
                    while (offset < command_line.size() && (command_line[offset] == u' ' || command_line[offset] == u'\t'))
                    {
                        ++offset;
                    }

                    if (offset == command_line.size())
                    {
                        break;
                    }

                    std::u16string argument{};
                    bool quoted = false;
                    while (offset < command_line.size() && (quoted || (command_line[offset] != u' ' && command_line[offset] != u'\t')))
                    {
                        size_t slash_count = 0;
                        while (offset < command_line.size() && command_line[offset] == u'\\')
                        {
                            ++slash_count;
                            ++offset;
                        }

                        if (offset < command_line.size() && command_line[offset] == u'"')
                        {
                            argument.append(slash_count / 2, u'\\');
                            if ((slash_count % 2) != 0)
                            {
                                argument.push_back(u'"');
                            }
                            else
                            {
                                quoted = !quoted;
                            }
                            ++offset;
                            continue;
                        }

                        argument.append(slash_count, u'\\');
                        if (offset < command_line.size() && (quoted || (command_line[offset] != u' ' && command_line[offset] != u'\t')))
                        {
                            argument.push_back(command_line[offset++]);
                        }
                    }

                    arguments.push_back(std::move(argument));
                }

                return arguments;
            }

            std::unordered_map<std::string, std::string> read_environment(const syscall_context& c,
                                                                          const RTL_USER_PROCESS_PARAMETERS64& parameters)
            {
                std::unordered_map<std::string, std::string> environment{};
                if (parameters.Environment == 0 || parameters.EnvironmentSize == 0 || (parameters.EnvironmentSize % sizeof(char16_t)) != 0)
                {
                    return environment;
                }

                constexpr uint64_t maximum_environment_size = 16ULL << 20;
                if (parameters.EnvironmentSize > maximum_environment_size)
                {
                    throw std::runtime_error("Process environment is too large");
                }

                const auto environment_size = static_cast<size_t>(parameters.EnvironmentSize);
                std::u16string block(environment_size / sizeof(char16_t), u'\0');
                c.emu.read_memory(parameters.Environment, block.data(), environment_size);

                for (size_t offset = 0; offset < block.size() && block[offset] != u'\0';)
                {
                    const auto end = block.find(u'\0', offset);
                    if (end == std::u16string::npos)
                    {
                        break;
                    }

                    const std::u16string_view entry{block.data() + offset, end - offset};
                    const auto separator = entry.find(u'=', entry.starts_with(u'=') ? 1 : 0);
                    if (separator != std::u16string_view::npos)
                    {
                        environment.insert_or_assign(u16_to_u8(entry.substr(0, separator)), u16_to_u8(entry.substr(separator + 1)));
                    }

                    offset = end + 1;
                }

                return environment;
            }

            NTSTATUS map_process_error(const process_error error)
            {
                switch (error)
                {
                case process_error::none:
                    return STATUS_SUCCESS;
                case process_error::invalid_process:
                    return STATUS_INVALID_CID;
                case process_error::permission_denied:
                    return STATUS_ACCESS_DENIED;
                case process_error::resource_limit:
                    return STATUS_INSUFFICIENT_RESOURCES;
                case process_error::unavailable:
                    return STATUS_NOT_SUPPORTED;
                case process_error::communication_failure:
                case process_error::internal_failure:
                    return STATUS_INTERNAL_ERROR;
                }

                return STATUS_INTERNAL_ERROR;
            }

            NTSTATUS process_exit_code(const process_exit& exit)
            {
                return exit.kind == process_exit_kind::runtime_failure ? STATUS_UNSUCCESSFUL : static_cast<NTSTATUS>(exit.code);
            }

            NTSTATUS reserve_thread_stack(const syscall_context& c, const handle process_handle, const uint64_t allocation_address)
            {
                const emulator_object<PROCESS_STACK_ALLOCATION_INFORMATION> allocation{c.emu, allocation_address};
                const auto requested = allocation.read();
                const emulator_object<uint64_t> stack_base{c.emu,
                                                           allocation_address + offsetof(PROCESS_STACK_ALLOCATION_INFORMATION, StackBase)};
                const emulator_object<uint64_t> reserve_size{c.emu, allocation_address +
                                                                        offsetof(PROCESS_STACK_ALLOCATION_INFORMATION, ReserveSize)};

                stack_base.write(0);
                const auto status = handle_NtAllocateVirtualMemory(c, process_handle, stack_base, requested.ZeroBits, reserve_size,
                                                                   MEM_RESERVE, PAGE_READWRITE);

                // Windows reports only the stack base and leaves the requested size as the caller passed it.
                reserve_size.write(requested.ReserveSize);
                return status;
            }

            NTSTATUS allocate_thread_stack(const syscall_context& c, const handle process_handle, const uint64_t information,
                                           const uint32_t length)
            {
                if (length == sizeof(PROCESS_STACK_ALLOCATION_INFORMATION))
                {
                    return reserve_thread_stack(c, process_handle, information);
                }

                if (length != sizeof(PROCESS_STACK_ALLOCATION_INFORMATION_EX))
                {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                const auto extended = c.emu.read_memory<PROCESS_STACK_ALLOCATION_INFORMATION_EX>(information);
                if (extended.PreferredNode != 0 || extended.Reserved0 != 0 || extended.Reserved1 != 0 || extended.Reserved2 != 0)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                return reserve_thread_stack(c, process_handle, information + offsetof(PROCESS_STACK_ALLOCATION_INFORMATION_EX, AllocInfo));
            }

            // Explorer opened to write into it or start a thread there: an injector (VirtualAllocEx, WriteProcessMemory,
            // CreateRemoteThread into the shell) needs a process whose memory and threads exist. The first such open
            // starts C:\Windows\explorer.exe as a suspended child of the guest through the process manager; it stays
            // the shell process for this guest and every later open returns it. The guest's writes and remote threads then
            // land in that child, as they do for a child the guest started itself. STATUS_NOT_SUPPORTED when there is no
            // process manager, no 64-bit explorer.exe in the file system or the guest is not x64: the caller then denies
            // the open, as for the other desktop processes.
            NTSTATUS open_shell_process(const syscall_context& c, const emulator_object<handle> process_handle)
            {
                const auto* existing = c.proc.processes.get(c.proc.shell_process);
                if (!existing || existing->process.value != c.proc.shell_process_managed)
                {
                    auto* manager = c.win_emu.processes();
                    if (!manager || c.proc.native_architecture != windows_guest_architecture::x86_64)
                    {
                        return STATUS_NOT_SUPPORTED;
                    }

                    const windows_path image_path{u"C:\\Windows\\explorer.exe"};
                    const auto header = read_image_start_info(c.win_emu.file_sys, image_path);
                    if (!header || header->pe32)
                    {
                        return STATUS_NOT_SUPPORTED;
                    }

                    process_create_request request{};
                    request.application = u16_to_u8(image_path.u16string());
                    request.argument0 = request.application;
                    request.command_line = request.application;
                    request.working_directory = u16_to_u8(windows_path(u"C:\\Windows").u16string());
                    if (const auto parameters = c.proc.process_params64.try_read())
                    {
                        request.environment = read_environment(c, *parameters);
                    }
                    const auto decoy = find_decoy_process(decoy_explorer_pid);
                    request.parent_process_id = decoy ? decoy_processes[*decoy].parent_pid : 0;
                    utils::buffer_serializer registry_state{};
                    c.win_emu.registry.serialize_runtime_state(registry_state);
                    const auto& bytes = registry_state.get_buffer();
                    request.registry_state.assign(reinterpret_cast<const uint8_t*>(bytes.data()),
                                                  reinterpret_cast<const uint8_t*>(bytes.data()) + bytes.size());
                    request.thread_flags = THREAD_CREATE_FLAGS_CREATE_SUSPENDED;
                    request.image_base = header->image_base;
                    request.image_size = header->image_size;
                    request.image_entry_rva = header->entry_rva;
                    request.thread_start = c.proc.rtl_user_thread_start;

                    const auto result = manager->create_process(std::move(request));
                    if (!result)
                    {
                        return map_process_error(result.error);
                    }

                    emulator_process shell{};
                    shell.process = result.process;
                    shell.id = result.process_id;
                    shell.native_environment = result.native_environment;
                    shell.image_name = image_path.leaf();
                    // this context's reference: the process outlives the guest's handles to it
                    c.proc.shell_process = c.proc.processes.store(std::move(shell));
                    c.proc.shell_process_managed = result.process.value;
                }

                if (!c.proc.processes.duplicate(c.proc.shell_process))
                {
                    return STATUS_INVALID_HANDLE;
                }
                process_handle.write(c.proc.shell_process);
                c.win_emu.callbacks.on_suspicious_activity("Opening explorer for writing");
                return STATUS_SUCCESS;
            }
        }

        NTSTATUS handle_NtCreateUserProcess(const syscall_context& c, const emulator_object<handle> process_handle,
                                            const emulator_object<handle> thread_handle, const ACCESS_MASK /*process_desired_access*/,
                                            const ACCESS_MASK /*thread_desired_access*/,
                                            const emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>> /*process_object_attributes*/,
                                            const emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>> /*thread_object_attributes*/,
                                            const ULONG process_flags, const ULONG thread_flags,
                                            const emulator_object<RTL_USER_PROCESS_PARAMETERS64> process_parameters,
                                            const emulator_object<PS_CREATE_INFO<EmulatorTraits<Emu64>>> create_info,
                                            const emulator_object<PS_ATTRIBUTE_LIST<EmulatorTraits<Emu64>>> attribute_list)
        {
            auto* manager = c.win_emu.processes();
            if (!manager)
            {
                return STATUS_NOT_SUPPORTED;
            }

            if (!process_handle || !thread_handle || !process_parameters || !create_info)
            {
                return STATUS_INVALID_PARAMETER;
            }

            const auto parameters = process_parameters.read();
            auto creation = create_info.read();
            if (creation.Size < sizeof(creation))
            {
                return STATUS_INVALID_PARAMETER;
            }

            size_t attribute_count = 0;
            if (attribute_list)
            {
                constexpr auto entry_size = sizeof(PS_ATTRIBUTE<EmulatorTraits<Emu64>>);
                constexpr auto header_size = sizeof(PS_ATTRIBUTE_LIST<EmulatorTraits<Emu64>>) - entry_size;
                const auto total_length = attribute_list.read().TotalLength;
                if (total_length < header_size || (total_length - header_size) % entry_size != 0)
                {
                    return STATUS_INVALID_PARAMETER;
                }
                attribute_count = static_cast<size_t>((total_length - header_size) / entry_size);
            }

            const auto original_command_line = read_unicode_string(c.emu, parameters.CommandLine);
            auto command_line = parse_command_line(original_command_line);

            process_create_request request{};
            request.command_line = u16_to_u8(original_command_line);
            request.parent_process_id = c.proc.process_id;
            utils::buffer_serializer registry_state{};
            c.win_emu.registry.serialize_runtime_state(registry_state);
            const auto& bytes = registry_state.get_buffer();
            request.registry_state.assign(reinterpret_cast<const uint8_t*>(bytes.data()),
                                          reinterpret_cast<const uint8_t*>(bytes.data()) + bytes.size());
            const windows_path application_path{read_unicode_string(c.emu, parameters.ImagePathName)};
            request.application = u16_to_u8(application_path.u16string());
            request.working_directory =
                u16_to_u8(windows_path(read_unicode_string(c.emu, parameters.CurrentDirectory.DosPath)).u16string());
            request.environment = read_environment(c, parameters);
            request.standard_input = parameters.StandardInput;
            request.standard_output = parameters.StandardOutput;
            request.standard_error = parameters.StandardError;
            request.process_flags = process_flags;
            request.thread_flags = thread_flags;
            request.console_handle = parameters.ConsoleHandle;
            request.console_flags = parameters.ConsoleFlags;
            request.window_flags = parameters.WindowFlags;
            request.show_window_flags = parameters.ShowWindowFlags;
            std::unordered_map<const io_device*, uint64_t> inherited_files;
            const auto inherit_pipe = [&](const handle h) -> NTSTATUS {
                if (std::ranges::any_of(request.inherited_pipes, [&](const auto& entry) { return entry.guest_handle == h.bits; }))
                {
                    return STATUS_SUCCESS;
                }
                const auto* container = c.proc.devices.get(h);
                const auto* pipe = container ? container->get_internal_device<named_pipe>() : nullptr;
                if (pipe && pipe->endpoint)
                {
                    if (pipe->read_mode != 0)
                    {
                        return STATUS_NOT_SUPPORTED;
                    }
                    const auto [file, inserted] = inherited_files.try_emplace(pipe, h.bits);
                    request.inherited_pipes.push_back(
                        {.guest_handle = h.bits,
                         .file_id = file->second,
                         .endpoint = pipe->endpoint,
                         .name = u16_to_u8(pipe->name),
                         .access = container->granted_access,
                         .pipe_type = pipe->pipe_type,
                         .read_mode = pipe->read_mode,
                         .completion_mode = pipe->completion_mode,
                         .create_options = pipe->create_options,
                         .completion_notification_flags =
                             container->prepare_io_context(io_device_context{c.emu}).completion_notification_flags,
                         .inherit = container->inherit});
                }
                return STATUS_SUCCESS;
            };
            handle debug_object_handle{};
            for (size_t i = 0; i < attribute_count; ++i)
            {
                const emulator_object<PS_ATTRIBUTE<EmulatorTraits<Emu64>>> attributes{
                    c.emu, attribute_list.value() + offsetof(PS_ATTRIBUTE_LIST<EmulatorTraits<Emu64>>, Attributes)};
                const auto attribute = attributes.read(i);
                if ((attribute.Attribute & PS_ATTRIBUTE_NUMBER_MASK) == PsAttributeDebugObject)
                {
                    debug_object_handle.bits = attribute.Value;
                }
            }

            if (debug_object_handle.bits)
            {
                if (!c.proc.debug_objects.get(debug_object_handle))
                {
                    return STATUS_INVALID_HANDLE;
                }
                request.debugged = true;
            }

            bool explicit_handle_list{};
            for (size_t i = 0; i < attribute_count; ++i)
            {
                const emulator_object<PS_ATTRIBUTE<EmulatorTraits<Emu64>>> attributes{
                    c.emu, attribute_list.value() + offsetof(PS_ATTRIBUTE_LIST<EmulatorTraits<Emu64>>, Attributes)};
                const auto attribute = attributes.read(i);
                if ((attribute.Attribute & PS_ATTRIBUTE_NUMBER_MASK) != PsAttributeHandleList)
                {
                    continue;
                }
                if (!(process_flags & process_create_flags_inherit_handles))
                {
                    continue;
                }
                explicit_handle_list = true;
                if (attribute.Size % sizeof(handle) != 0)
                {
                    return STATUS_INVALID_PARAMETER;
                }
                const emulator_object<handle> handles{c.emu, attribute.ValuePtr};
                for (size_t j = 0; j < attribute.Size / sizeof(handle); ++j)
                {
                    const auto status = inherit_pipe(handles.read(j));
                    if (!NT_SUCCESS(status))
                    {
                        return status;
                    }
                }
            }
            if (!explicit_handle_list && (process_flags & process_create_flags_inherit_handles))
            {
                for (const auto& [index, device] : c.proc.devices)
                {
                    if (device.get_internal_device<named_pipe>() && device.inherit)
                    {
                        const auto status = inherit_pipe(c.proc.devices.make_handle(index));
                        if (!NT_SUCCESS(status))
                        {
                            return status;
                        }
                    }
                }
            }
            for (auto* standard : {&request.standard_input, &request.standard_output, &request.standard_error})
            {
                const auto* device = c.proc.devices.get(*standard);
                if (device && device->get_internal_device<named_pipe>() &&
                    std::ranges::none_of(request.inherited_pipes, [&](const auto& pipe) { return pipe.guest_handle == *standard; }))
                {
                    *standard = 0;
                }
            }

            if (!command_line.empty())
            {
                request.argument0 = u16_to_u8(command_line.front());
                command_line.erase(command_line.begin());
            }
            request.arguments.reserve(command_line.size());
            for (const auto& argument : command_line)
            {
                request.arguments.push_back(u16_to_u8(argument));
            }

            if (request.application.empty())
            {
                return STATUS_INVALID_PARAMETER;
            }

            const auto image = pe_architecture_detector::detect_from_file(c.win_emu.file_sys, application_path);
            const auto child_is_wow64 = image.is_valid() && image.architecture == winpe::pe_arch::pe32;
            // What an unstaged child answers is laid out as an x64 or WOW64 context, so only an x64 parent passes
            // the image on; an ARM64 parent's child keeps no PEB and no context, as before.
            if (c.proc.native_architecture == windows_guest_architecture::x86_64)
            {
                if (const auto header = read_image_start_info(c.win_emu.file_sys, application_path))
                {
                    request.image_base = header->image_base;
                    request.image_size = header->image_size;
                    request.image_entry_rva = header->entry_rva;
                    request.image_is_pe32 = header->pe32;
                    request.thread_start = c.proc.rtl_user_thread_start;
                    request.thread_start32 = c.proc.rtl_user_thread_start32.value_or(0);
                    if (header->pe32 && request.thread_start32 == 0)
                    {
                        request.thread_start32 =
                            find_pe32_export_at_preferred_base(
                                c.win_emu.file_sys, windows_path(c.win_emu.version.get_system_root()) / "SysWOW64" / "ntdll.dll",
                                "RtlUserThreadStart")
                                .value_or(0);
                    }
                }
            }

            const auto result = manager->create_process(std::move(request));
            if (!result)
            {
                return map_process_error(result.error);
            }
            const auto process_id = result.process_id;
            const auto thread_id = result.thread_id;

            emulator_process child{};
            child.process = result.process;
            child.id = process_id;
            child.is_wow64_process =
                result.native_environment != 0 ? (result.compatibility_environment != 0) : child_is_wow64;
            child.native_environment = result.native_environment;
            child.compatibility_environment = result.compatibility_environment;
            child.image_name = application_path.leaf();
            const auto child_process_handle = c.proc.processes.store(std::move(child));

            if (auto* debugger = c.proc.debug_objects.get(debug_object_handle))
            {
                debugger->debuggees.push_back({.process = result.process.value, .process_id = process_id, .thread_ids = {thread_id}});
            }

            managed_process_thread initial_thread{};
            initial_thread.process = result.process;
            initial_thread.process_id = process_id;
            initial_thread.thread_id = thread_id;
            const auto child_thread_handle = c.proc.managed_threads.store(std::move(initial_thread));

            process_handle.write(child_process_handle);
            thread_handle.write(child_thread_handle);

            creation.State = PsCreateSuccess;
            creation.SuccessState = {};
            creation.SuccessState.CurrentParameterFlags = parameters.Flags;
            creation.SuccessState.PebAddressNative = result.native_environment;
            creation.SuccessState.PebAddressWow64 = static_cast<uint32_t>(result.compatibility_environment);
            creation.SuccessState.UserProcessParametersNative = result.native_parameters;
            creation.SuccessState.UserProcessParametersWow64 = static_cast<uint32_t>(result.compatibility_parameters);
            create_info.write(creation);

            if (attribute_list)
            {
                const emulator_object<PS_ATTRIBUTE<EmulatorTraits<Emu64>>> attributes{
                    c.emu, attribute_list.value() + offsetof(PS_ATTRIBUTE_LIST<EmulatorTraits<Emu64>>, Attributes)};
                for (size_t i = 0; i < attribute_count; ++i)
                {
                    const auto attribute = attributes.read(i);
                    const auto type = attribute.Attribute & PS_ATTRIBUTE_NUMBER_MASK;
                    if (type == PsAttributeClientId && attribute.ValuePtr && attribute.Size >= sizeof(CLIENT_ID64))
                    {
                        c.emu.write_memory<CLIENT_ID64>(attribute.ValuePtr, {.UniqueProcess = process_id, .UniqueThread = thread_id});
                        if (attribute.ReturnLength)
                        {
                            c.emu.write_memory<EmulatorTraits<Emu64>::SIZE_T>(attribute.ReturnLength, sizeof(CLIENT_ID64));
                        }
                    }
                    else if (type == PsAttributeImageInfo && attribute.ValuePtr &&
                             attribute.Size >= sizeof(SECTION_IMAGE_INFORMATION<EmulatorTraits<Emu64>>))
                    {
                        SECTION_IMAGE_INFORMATION<EmulatorTraits<Emu64>> image_info{};
                        image_info.MaximumStackSize = 1ULL << 20;
                        image_info.CommittedStackSize = 0x1000;
                        image_info.SubSystemType = windows_cui_subsystem;
                        image_info.SubSystemMajorVersion = 6;
                        image_info.MajorOperatingSystemVersion = 6;
                        image_info.ImageCharacteristics = executable_large_address_aware_image;
                        image_info.Machine = child_is_wow64 ? PEMachineType::I386 : PEMachineType::AMD64;
                        image_info.ImageContainsCode = TRUE;
                        c.emu.write_memory(attribute.ValuePtr, &image_info, sizeof(image_info));
                        if (attribute.ReturnLength)
                        {
                            c.emu.write_memory<EmulatorTraits<Emu64>::SIZE_T>(attribute.ReturnLength, sizeof(image_info));
                        }
                    }
                }
            }

            return STATUS_SUCCESS;
        }

        NTSTATUS handle_NtQueryInformationProcess(const syscall_context& c, const handle process_handle, const uint32_t info_class,
                                                  const uint64_t process_information, const uint32_t process_information_length,
                                                  const emulator_object<uint32_t> return_length)
        {
            if (info_class >= MaxProcessInfoClass)
            {
                c.win_emu.log.error("Unsupported NtQueryInformationProcess info class: 0x%X\n", info_class);
                return STATUS_INVALID_INFO_CLASS;
            }

            if (!c.proc.is_current_process_handle(process_handle))
            {
                const auto* managed = c.proc.processes.get(process_handle);
                if (managed && managed->process)
                {
                    if (!c.win_emu.processes())
                    {
                        return STATUS_NOT_SUPPORTED;
                    }

                    if (info_class == ProcessWow64Information)
                    {
                        return handle_query<EmulatorTraits<Emu64>::ULONG_PTR>(
                            c.emu, process_information, process_information_length, return_length,
                            [&](EmulatorTraits<Emu64>::ULONG_PTR& peb32) { peb32 = managed->compatibility_environment; });
                    }

                    if (info_class == ProcessImageInformation)
                    {
                        auto img = c.win_emu.processes()->image_information(managed->process);
                        if (!img && img.error == process_error::unavailable)
                        {
                            img = {};
                            img.error = process_error::none;
                            img.maximum_stack_size = 1ULL << 20;
                            img.committed_stack_size = 0x1000;
                            img.subsystem_type = windows_cui_subsystem;
                            img.subsystem_major_version = 6;
                            img.major_os_version = 6;
                            img.image_characteristics = executable_large_address_aware_image;
                            img.machine =
                                static_cast<uint16_t>(managed->compatibility_environment ? PEMachineType::I386 : PEMachineType::AMD64);
                            img.image_contains_code = true;
                        }
                        else if (!img)
                        {
                            return map_process_error(img.error);
                        }

                        return handle_query<SECTION_IMAGE_INFORMATION<EmulatorTraits<Emu64>>>(
                            c.emu, process_information, process_information_length, return_length,
                            [&](SECTION_IMAGE_INFORMATION<EmulatorTraits<Emu64>>& i) {
                                i = {};
                                i.TransferAddress = img.transfer_address;
                                i.MaximumStackSize = img.maximum_stack_size;
                                i.CommittedStackSize = img.committed_stack_size;
                                i.SubSystemType = img.subsystem_type;
                                i.SubSystemMinorVersion = img.subsystem_minor_version;
                                i.SubSystemMajorVersion = img.subsystem_major_version;
                                i.MajorOperatingSystemVersion = img.major_os_version;
                                i.MinorOperatingSystemVersion = img.minor_os_version;
                                i.ImageCharacteristics = img.image_characteristics;
                                i.DllCharacteristics = img.dll_characteristics;
                                i.Machine = static_cast<PEMachineType>(img.machine);
                                i.ImageContainsCode = img.image_contains_code ? TRUE : FALSE;
                                i.ImageFlags = img.image_flags;
                                i.LoaderFlags = img.loader_flags;
                                i.ImageFileSize = img.image_file_size;
                                i.CheckSum = img.check_sum;
                            });
                    }

                    if (info_class != ProcessBasicInformation)
                    {
                        return STATUS_NOT_SUPPORTED;
                    }

                    const auto status = c.win_emu.processes()->exit_status(managed->process);
                    if (!status)
                    {
                        return map_process_error(status.error);
                    }

                    const auto init_process_info = [&](PROCESS_BASIC_INFORMATION64& basic_info) {
                        basic_info = {};
                        basic_info.ExitStatus = status.status ? process_exit_code(*status.status) : STATUS_PENDING;
                        basic_info.PebBaseAddress = managed->native_environment;
                        basic_info.UniqueProcessId = managed->id;
                        basic_info.InheritedFromUniqueProcessId = c.proc.process_id;
                    };

                    switch (process_information_length)
                    {
                    case sizeof(PROCESS_BASIC_INFORMATION64):
                        return handle_query<PROCESS_BASIC_INFORMATION64>(c.emu, process_information, process_information_length,
                                                                         return_length, init_process_info);
                    case sizeof(PROCESS_EXTENDED_BASIC_INFORMATION):
                        return handle_query<PROCESS_EXTENDED_BASIC_INFORMATION>(c.emu, process_information, process_information_length,
                                                                                return_length,
                                                                                [&](PROCESS_EXTENDED_BASIC_INFORMATION& ext) {
                                                                                    ext = {};
                                                                                    ext.Size = sizeof(PROCESS_EXTENDED_BASIC_INFORMATION);
                                                                                    init_process_info(ext.BasicInfo);
                                                                                });
                    default:
                        return STATUS_INFO_LENGTH_MISMATCH;
                    }
                }

                // A process of the desktop session (decoy_processes.hpp): basic information, image name and session.
                if (const auto decoy_index = decoy_process_from_handle(process_handle))
                {
                    const auto& d = decoy_processes[*decoy_index];
                    const auto write_image_name = [&](const std::u16string& name) -> NTSTATUS {
                        const auto string_length = name.size() * sizeof(char16_t);
                        const auto required_length = sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>) + string_length + sizeof(char16_t);
                        if (return_length)
                        {
                            return_length.try_write(static_cast<uint32_t>(required_length));
                        }
                        if (process_information_length < required_length)
                        {
                            return STATUS_INFO_LENGTH_MISMATCH;
                        }
                        const auto buffer = process_information + sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>);
                        const UNICODE_STRING<EmulatorTraits<Emu64>> str{
                            .Length = static_cast<USHORT>(string_length),
                            .MaximumLength = name.empty() ? USHORT{0} : static_cast<USHORT>(string_length + sizeof(char16_t)),
                            .Buffer = name.empty() ? 0 : buffer,
                        };
                        if (!c.emu.try_write_memory(buffer, name.c_str(), string_length + sizeof(char16_t)) ||
                            !c.emu.try_write_memory(process_information, &str, sizeof(str)))
                        {
                            return STATUS_ACCESS_VIOLATION;
                        }
                        return STATUS_SUCCESS;
                    };

                    // The answer goes to the caller's buffer: an unwritable one is STATUS_ACCESS_VIOLATION, as on Windows.
                    if (const auto status = probe_output_buffer(c, process_information, process_information_length);
                        status != STATUS_SUCCESS)
                    {
                        return status;
                    }

                    switch (info_class)
                    {
                    case ProcessWow64Information: // a native 64-bit process: no 32-bit PEB
                        return query_exact_size<EmulatorTraits<Emu64>::ULONG_PTR>(
                            c, process_information, process_information_length, return_length,
                            [](EmulatorTraits<Emu64>::ULONG_PTR& peb32) { peb32 = 0; });
                    case ProcessTimes:
                        return query_exact_size<KERNEL_USER_TIMES>(c, process_information, process_information_length, return_length,
                                                                   [&](KERNEL_USER_TIMES& times) {
                                                                   const auto values = times_of_decoy(c.win_emu.clock(), c.proc.decoy_boot_time, d);
                                                                   times = {};
                                                                   times.CreateTime.QuadPart = values.create;
                                                                   times.UserTime.QuadPart = values.user;
                                                                   times.KernelTime.QuadPart = values.kernel;
                                                               });
                    case ProcessBasicInformation: {
                        const auto init_decoy_info = [&](PROCESS_BASIC_INFORMATION64& basic_info) {
                            basic_info = {};
                            basic_info.ExitStatus = STATUS_PENDING; // STILL_ACTIVE
                            basic_info.UniqueProcessId = d.pid;
                            basic_info.InheritedFromUniqueProcessId = d.parent_pid;
                        };
                        switch (process_information_length)
                        {
                        case sizeof(PROCESS_BASIC_INFORMATION64):
                            return handle_query<PROCESS_BASIC_INFORMATION64>(c.emu, process_information, process_information_length,
                                                                             return_length, init_decoy_info);
                        case sizeof(PROCESS_EXTENDED_BASIC_INFORMATION):
                            return handle_query<PROCESS_EXTENDED_BASIC_INFORMATION>(c.emu, process_information,
                                                                                    process_information_length, return_length,
                                                                                    [&](PROCESS_EXTENDED_BASIC_INFORMATION& ext) {
                                                                                        ext = {};
                                                                                        ext.Size = sizeof(PROCESS_EXTENDED_BASIC_INFORMATION);
                                                                                        init_decoy_info(ext.BasicInfo);
                                                                                    });
                        default:
                            return STATUS_INFO_LENGTH_MISMATCH;
                        }
                    }
                    case ProcessImageFileName: {
                        std::u16string device_path{};
                        if (d.path.size() > 2 && d.path[1] == u':')
                        {
                            device_path = u"\\Device\\HarddiskVolume3" + std::u16string{d.path.substr(2)};
                        }
                        return write_image_name(device_path);
                    }
                    case ProcessImageFileNameWin32:
                        return write_image_name(std::u16string{d.path});
                    case ProcessSessionInformation:
                        return query_exact_size<ULONG>(c, process_information, process_information_length, return_length,
                                                       [&](ULONG& session_id) {
                                                           const auto peb = c.proc.peb64.try_read();
                                                           session_id = d.interactive_session && peb ? peb->SessionId : 0;
                                                       });
                    default:
                        return STATUS_ACCESS_DENIED;
                    }
                }

                // Both handles are synthetic and report an active process; Steam's guest API relies on this for
                // its GetExitCodeProcess liveness check. Only ProcessBasicInformation is supported, as falling
                // through to the default for other classes would stop the emulator.
                if (process_handle == STEAM_PROCESS_HANDLE || process_handle == PARENT_PROCESS_HANDLE)
                {
                    if (info_class != ProcessBasicInformation)
                    {
                        return STATUS_NOT_SUPPORTED;
                    }

                    const auto init_external_process_info = [&](PROCESS_BASIC_INFORMATION64& basic_info) {
                        basic_info = {};
                        basic_info.ExitStatus = STATUS_PENDING; // STILL_ACTIVE
                        basic_info.UniqueProcessId =
                            process_handle == PARENT_PROCESS_HANDLE ? c.proc.parent_process_id : STEAM_FAKE_PROCESS_ID;
                    };

                    switch (process_information_length)
                    {
                    case sizeof(PROCESS_BASIC_INFORMATION64):
                        return handle_query<PROCESS_BASIC_INFORMATION64>(c.emu, process_information, process_information_length,
                                                                         return_length, init_external_process_info);
                    case sizeof(PROCESS_EXTENDED_BASIC_INFORMATION):
                        return handle_query<PROCESS_EXTENDED_BASIC_INFORMATION>(c.emu, process_information, process_information_length,
                                                                                return_length,
                                                                                [&](PROCESS_EXTENDED_BASIC_INFORMATION& ext) {
                                                                                    ext = {};
                                                                                    ext.Size = sizeof(PROCESS_EXTENDED_BASIC_INFORMATION);
                                                                                    init_external_process_info(ext.BasicInfo);
                                                                                });
                    default:
                        return STATUS_INFO_LENGTH_MISMATCH;
                    }
                }

                auto* store = c.proc.get_handle_store(process_handle);
                const auto is_object = c.proc.is_object_pseudo_handle(process_handle) || (store && store->get_object(process_handle));
                if (!is_object)
                {
                    return STATUS_INVALID_HANDLE;
                }

                return process_handle.value.type == handle_types::process ? STATUS_NOT_SUPPORTED : STATUS_OBJECT_TYPE_MISMATCH;
            }

            const auto return_length_info = c.win_emu.memory.get_region_info(return_length.value());

            switch (info_class)
            {
            case ProcessExecuteFlags:
                return handle_query<ULONG>(c.emu, process_information, process_information_length, return_length, [&](ULONG& flags) {
                    constexpr ULONG dep_enabled_execute_flags = 0x0D;
                    constexpr ULONG dep_disabled_execute_flags = 0x32;
                    flags = c.win_emu.memory.is_dep_enabled() ? dep_enabled_execute_flags : dep_disabled_execute_flags;
                });
            case ProcessGroupInformation: {
                constexpr uint32_t group_count = 1;
                constexpr uint32_t required_length = group_count * sizeof(USHORT);

                if (return_length)
                {
                    return_length.write(required_length);
                }

                // ProcessGroupInformation is a variable-length USHORT array,
                // so a larger buffer is valid.
                if (process_information_length < required_length)
                {
                    return STATUS_BUFFER_TOO_SMALL;
                }

                constexpr USHORT group = 0; // The process belongs to processor group 0.
                if (!c.emu.try_write_memory(process_information, &group, sizeof(group)))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                return STATUS_SUCCESS;
            }
            case ProcessMitigationPolicy: {
                // ProcessMitigationPolicy requires special handling because the caller
                // specifies which policy to query via the Policy field in the input buffer.
                // We need to read this field first to determine what's being queried.

                // Ensure we have at least enough space to read the Policy field
                if (process_information_length < sizeof(PROCESS_MITIGATION_POLICY))
                {
                    return STATUS_BUFFER_TOO_SMALL;
                }

                // Read the policy type from the input buffer using safe emulator memory access
                PROCESS_MITIGATION_POLICY policy{};
                if (!c.emu.try_read_memory(process_information, &policy, sizeof(policy)))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                // We only support querying ProcessDynamicCodePolicy
                if (policy != ProcessDynamicCodePolicy)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                return handle_query<PROCESS_MITIGATION_POLICY_RAW_DATA>(c.emu, process_information, process_information_length,
                                                                        return_length,
                                                                        [policy](PROCESS_MITIGATION_POLICY_RAW_DATA& policy_data) {
                                                                            policy_data.Policy = policy;
                                                                            policy_data.Value = 0;
                                                                        });
            }
            case ProcessEnclaveInformation:
            case ProcessTelemetryIdInformation:
                return STATUS_NOT_SUPPORTED;

            case ProcessTimes:
                return handle_query<KERNEL_USER_TIMES>(c.emu, process_information, process_information_length, return_length,
                                                       [](KERNEL_USER_TIMES& t) {
                                                           t = {}; //
                                                       });

            case ProcessIoCounters:
                return query_exact_size<process_io_counters>(c, process_information, process_information_length, return_length,
                                                             [](process_io_counters&) {});

            case ProcessHandleCount: {
                const auto count = static_cast<ULONG>(c.proc.handle_count());

                if (process_information_length == sizeof(process_handle_information))
                {
                    if (const auto status = probe_output_buffer(c, process_information, process_information_length);
                        status != STATUS_SUCCESS)
                    {
                        return status;
                    }

                    // Windows reports the size of the count alone, although both fields are written.
                    c.emu.write_memory<process_handle_information>(process_information,
                                                                   {.handle_count = count, .handle_count_high_watermark = count});

                    if (return_length)
                    {
                        return_length.try_write(static_cast<uint32_t>(sizeof(ULONG)));
                    }

                    return STATUS_SUCCESS;
                }

                return query_exact_size<ULONG>(c, process_information, process_information_length, return_length,
                                               [&](ULONG& value) { value = count; });
            }

            case ProcessSessionInformation:
                return query_exact_size<ULONG>(c, process_information, process_information_length, return_length,
                                               [&](ULONG& session_id) { session_id = c.proc.peb64.read().SessionId; });

            case ProcessBreakOnTermination:
                return query_exact_size<ULONG>(c, process_information, process_information_length, return_length, [](ULONG&) {});

            case ProcessCookie:
                return handle_query<uint32_t>(c.emu, process_information, process_information_length, return_length, [](uint32_t& cookie) {
                    cookie = 0x01234567; //
                });

            case ProcessDebugObjectHandle: {
                const std::string proc_name = c.win_emu.mod_manager.executable ? c.win_emu.mod_manager.executable->name : std::string{};
                c.win_emu.callbacks.on_suspicious_activity(std::string("Anti-debug check with ProcessDebugObjectHandle [") + proc_name +
                                                           "]");

                if (process_information_length != 0 && (process_information & 3) != 0)
                {
                    return STATUS_DATATYPE_MISALIGNMENT;
                }

                if (process_information_length != sizeof(handle))
                {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                if (return_length.value() != 0 && !return_length_info.is_reserved)
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                const handle debug_object = NULL_HANDLE;
                if (process_information == 0 || !c.win_emu.memory.try_write_memory(process_information, &debug_object, sizeof(debug_object)))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                if (return_length.value() != 0 && !return_length.try_write(static_cast<ULONG>(sizeof(handle))))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                return STATUS_PORT_NOT_SET;
            }

            case ProcessDebugFlags:
            case ProcessWx86Information:
                return handle_query<ULONG>(c.emu, process_information, process_information_length, return_length, [&](ULONG& res) {
                    res = (info_class == ProcessDebugFlags ? 1 : 0); //
                });

            case ProcessDefaultHardErrorMode:
                return handle_query<ULONG>(c.emu, process_information, process_information_length, return_length,
                                           [&](ULONG& res) { res = c.proc.hard_error_mode; });

            case ProcessDebugPort: {
                const auto& proc_name = c.win_emu.mod_manager.executable->name;
                c.win_emu.callbacks.on_suspicious_activity(std::string("Anti-debug check with ProcessDebugPort [") + proc_name + "]");

                return handle_query<EmulatorTraits<Emu64>::PVOID>(c.emu, process_information, process_information_length, return_length,
                                                                  [](EmulatorTraits<Emu64>::PVOID& ptr) {
                                                                      ptr = 0; //
                                                                  });
            }

            case ProcessDeviceMap: {
                struct device_map_query
                {
                    ULONG drive_map;
                    std::array<uint8_t, 32> drive_types;
                };

                struct device_map_query_ex
                {
                    device_map_query query;
                    ULONG reserved;
                    ULONG flags;
                    ULONG padding;
                };

                static_assert(sizeof(device_map_query) == 36);
                static_assert(sizeof(device_map_query_ex) == 48);
                if (process_information_length != sizeof(device_map_query) && process_information_length != sizeof(device_map_query_ex))
                {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                device_map_query_ex response{};
                if (process_information_length == sizeof(response))
                {
                    if (!c.emu.try_read_memory(process_information + offsetof(device_map_query_ex, flags), &response.flags,
                                               sizeof(response.flags)))
                    {
                        return STATUS_ACCESS_VIOLATION;
                    }
                    if (response.flags & ~1u)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                }
                for (const auto drive : c.win_emu.file_sys.list_drives())
                {
                    if (drive < 'a' || drive > 'z')
                    {
                        continue;
                    }
                    const auto index = static_cast<size_t>(drive - 'a');
                    response.query.drive_map |= 1u << index;
                    response.query.drive_types[index] = c.win_emu.file_sys.drive_type(drive);
                }
                if (!c.emu.try_write_memory(process_information, &response, process_information_length))
                {
                    return STATUS_ACCESS_VIOLATION;
                }
                return_length.write_if_valid(process_information_length);
                return STATUS_SUCCESS;
            }

            case ProcessEnableAlignmentFaultFixup:
                return handle_query<BOOLEAN>(c.emu, process_information, process_information_length, return_length, [](BOOLEAN& b) {
                    b = FALSE; //
                });

            case ProcessPriorityClass:
                return handle_query<PROCESS_PRIORITY_CLASS>(c.emu, process_information, process_information_length, return_length,
                                                            [](PROCESS_PRIORITY_CLASS& c) {
                                                                c.Foreground = 1;
                                                                c.PriorityClass = 32; // Normal
                                                            });

            case ProcessWow64Information:
                return handle_query<EmulatorTraits<Emu64>::ULONG_PTR>(
                    c.emu, process_information, process_information_length, return_length,
                    [&](EmulatorTraits<Emu64>::ULONG_PTR& peb32) { peb32 = c.proc.peb32 ? c.proc.peb32->value() : 0; });

            case ProcessConsoleHostProcess:
                return handle_query<EmulatorTraits<Emu64>::ULONG_PTR>(
                    c.emu, process_information, process_information_length, return_length,
                    [&](EmulatorTraits<Emu64>::ULONG_PTR& process_id) { process_id = c.proc.process_id; });

            case ProcessBasicInformation: {
                const auto init_basic_info = [&](PROCESS_BASIC_INFORMATION64& basic_info) {
                    // The process asking about itself is running: STILL_ACTIVE, as Windows answers. Left at 0,
                    // GetExitCodeProcess reported exit code 0 and .NET Process.Handle / HasExited took the
                    // process for exited.
                    basic_info.ExitStatus = STATUS_PENDING;
                    basic_info.PebBaseAddress = c.proc.peb64.value();
                    const auto processor_count =
                        c.proc.kusd.access([](const KUSER_SHARED_DATA64& kusd) { return kusd.ActiveProcessorCount; });
                    basic_info.AffinityMask = processor_count >= 64 ? ~0ull : ((1ull << processor_count) - 1);
                    basic_info.UniqueProcessId = c.proc.process_id;
                    basic_info.InheritedFromUniqueProcessId = c.proc.parent_process_id;
                };

                switch (process_information_length)
                {
                case sizeof(PROCESS_BASIC_INFORMATION64):
                    return handle_query<PROCESS_BASIC_INFORMATION64>(c.emu, process_information, process_information_length, return_length,
                                                                     init_basic_info);
                case sizeof(PROCESS_EXTENDED_BASIC_INFORMATION):
                    return handle_query<PROCESS_EXTENDED_BASIC_INFORMATION>(
                        c.emu, process_information, process_information_length, return_length,
                        [&](PROCESS_EXTENDED_BASIC_INFORMATION& ext_basic_info) {
                            ext_basic_info.Size = sizeof(PROCESS_EXTENDED_BASIC_INFORMATION);
                            init_basic_info(ext_basic_info.BasicInfo);
                        });
                default:
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
            }

            case ProcessImageInformation: {
                // The answer goes to the caller's buffer: an unwritable one is STATUS_ACCESS_VIOLATION, as on Windows.
                if (process_information_length >= sizeof(SECTION_IMAGE_INFORMATION<EmulatorTraits<Emu64>>))
                {
                    const SECTION_IMAGE_INFORMATION<EmulatorTraits<Emu64>> probe{};
                    if (!c.emu.try_write_memory(process_information, &probe, sizeof(probe)))
                    {
                        return STATUS_ACCESS_VIOLATION;
                    }
                }

                return handle_query<SECTION_IMAGE_INFORMATION<EmulatorTraits<Emu64>>>(
                    c.emu, process_information, process_information_length, return_length,
                    [&](SECTION_IMAGE_INFORMATION<EmulatorTraits<Emu64>>& i) {
                        const auto& mod = *c.win_emu.mod_manager.executable;

                        PEDosHeader_t dos_header{};
                        PENTHeaders_t<uint64_t> nt_headers{};
                        if (!c.emu.try_read_memory(mod.image_base, &dos_header, sizeof(dos_header)) ||
                            !c.emu.try_read_memory(mod.image_base + dos_header.e_lfanew, &nt_headers, sizeof(nt_headers)))
                        {
                            i = {};
                            i.MaximumStackSize = mod.size_of_stack_reserve ? mod.size_of_stack_reserve : (1ULL << 20);
                            i.CommittedStackSize = mod.size_of_stack_commit ? mod.size_of_stack_commit : 0x1000;
                            i.SubSystemType = 3; // IMAGE_SUBSYSTEM_WINDOWS_CUI, as the child-process answer
                            i.SubSystemMajorVersion = 6;
                            i.MajorOperatingSystemVersion = 6;
                            i.ImageCharacteristics = mod.characteristics;
                            i.DllCharacteristics = mod.dll_characteristics;
                            i.Machine = static_cast<PEMachineType>(mod.machine);
                            i.ImageContainsCode = TRUE;
                            i.ImageFileSize = static_cast<ULONG>(mod.size_of_image);
                            return;
                        }

                        const auto& file_header = nt_headers.FileHeader;
                        const auto& optional_header = nt_headers.OptionalHeader;

                        i.TransferAddress = 0;
                        i.MaximumStackSize = optional_header.SizeOfStackReserve;
                        i.CommittedStackSize = optional_header.SizeOfStackCommit;
                        i.SubSystemType = optional_header.Subsystem;
                        i.SubSystemMajorVersion = optional_header.MajorSubsystemVersion;
                        i.SubSystemMinorVersion = optional_header.MinorSubsystemVersion;
                        i.MajorOperatingSystemVersion = optional_header.MajorOperatingSystemVersion;
                        i.MinorOperatingSystemVersion = optional_header.MinorOperatingSystemVersion;
                        i.ImageCharacteristics = file_header.Characteristics;
                        i.DllCharacteristics = optional_header.DllCharacteristics;
                        i.Machine = file_header.Machine;
                        i.ImageContainsCode = TRUE;
                        i.ImageFlags = 0; // TODO
                        i.ImageFileSize = optional_header.SizeOfImage;
                        i.LoaderFlags = optional_header.LoaderFlags;
                        i.CheckSum = optional_header.CheckSum;
                    });
            }

            case ProcessQuotaLimits: {
                constexpr uint32_t quota_limits32_size = sizeof(EMU_QUOTA_LIMITS<EmulatorTraits<Emu32>>);
                constexpr uint32_t quota_limits64_size = sizeof(EMU_QUOTA_LIMITS<EmulatorTraits<Emu64>>);

                if (process_information_length != quota_limits32_size && process_information_length != quota_limits64_size)
                {
                    if (return_length)
                    {
                        return_length.write(quota_limits64_size);
                    }
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                if (process_information_length == quota_limits64_size)
                {
                    const auto limits = default_quota_limits<EmulatorTraits<Emu64>>();
                    c.emu.write_memory(process_information, &limits, sizeof(limits));
                }
                else
                {
                    const auto limits = default_quota_limits<EmulatorTraits<Emu32>>();
                    c.emu.write_memory(process_information, &limits, sizeof(limits));
                }

                if (return_length)
                {
                    return_length.write(process_information_length);
                }

                return STATUS_SUCCESS;
            }

            case ProcessVmCounters: {
                constexpr uint32_t vm_counters_size = 88;
                constexpr uint32_t vm_counters_ex_size = 96;
                constexpr uint32_t vm_counters_ex2_size = 112;

                if (process_information_length != vm_counters_size && process_information_length != vm_counters_ex_size &&
                    process_information_length != vm_counters_ex2_size)
                {
                    if (return_length)
                    {
                        return_length.write(vm_counters_ex_size);
                    }
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                const std::vector<std::byte> zeroed(process_information_length, std::byte{0});
                c.emu.write_memory(process_information, zeroed.data(), zeroed.size());

                if (return_length)
                {
                    return_length.write(process_information_length);
                }

                return STATUS_SUCCESS;
            }

            case ProcessImageFileName: {
                const auto image_path = c.win_emu.mod_manager.executable->module_path.to_device_path();
                const auto string_length = image_path.size() * sizeof(char16_t);
                const auto required_length = sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>) + string_length + sizeof(char16_t);

                if (return_length)
                {
                    return_length.write(static_cast<uint32_t>(required_length));
                }

                if (process_information_length < required_length)
                {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                const auto buffer = process_information + sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>);
                c.emu.write_memory(buffer, image_path.c_str(), string_length + sizeof(char16_t));
                emulator_object<UNICODE_STRING<EmulatorTraits<Emu64>>>{c.emu, process_information}.write({
                    .Length = static_cast<USHORT>(string_length),
                    .MaximumLength = static_cast<USHORT>(string_length + sizeof(char16_t)),
                    .Buffer = buffer,
                });
                return STATUS_SUCCESS;
            }

            case ProcessImageFileNameWin32: {
                // Read through the PEB and the process parameters (the guest's spelling of its path); when that memory
                // is gone, the executable's own path.
                std::u16string image_path{};
                PEB64 peb{};
                RTL_USER_PROCESS_PARAMETERS64 params{};
                if (c.emu.try_read_memory(c.proc.peb64.value(), &peb, sizeof(peb)) &&
                    c.emu.try_read_memory(peb.ProcessParameters, &params, sizeof(params)) && params.ImagePathName.Buffer)
                {
                    image_path.resize(params.ImagePathName.Length / sizeof(char16_t));
                    if (!c.emu.try_read_memory(params.ImagePathName.Buffer, image_path.data(), image_path.size() * sizeof(char16_t)))
                    {
                        image_path.clear();
                    }
                }
                if (image_path.empty() && c.win_emu.mod_manager.executable)
                {
                    image_path = c.win_emu.mod_manager.executable->module_path.u16string();
                }

                const auto string_bytes = image_path.size() * sizeof(char16_t);
                const auto length = string_bytes + sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>) + 2;

                if (return_length)
                {
                    return_length.write(static_cast<uint32_t>(length));
                }

                if (process_information_length < length)
                {
                    return STATUS_BUFFER_OVERFLOW;
                }

                const auto buffer_start = static_cast<uint64_t>(process_information) + sizeof(UNICODE_STRING<EmulatorTraits<Emu64>>);
                const UNICODE_STRING<EmulatorTraits<Emu64>> str{
                    .Length = static_cast<USHORT>(string_bytes),
                    .MaximumLength = static_cast<USHORT>(string_bytes),
                    .Buffer = buffer_start,
                };
                if (!c.emu.try_write_memory(buffer_start, image_path.c_str(), string_bytes + sizeof(char16_t)) ||
                    !c.emu.try_write_memory(process_information, &str, sizeof(str)))
                {
                    return STATUS_ACCESS_VIOLATION;
                }

                return STATUS_SUCCESS;
            }

            default:
                c.win_emu.log.error("Unsupported process info class: 0x%X\n", info_class);
                c.emu.stop();

                return STATUS_NOT_SUPPORTED;
            }
        }

        NTSTATUS handle_NtSetInformationProcess(const syscall_context& c, const handle process_handle, const uint32_t info_class,
                                                const uint64_t process_information, const uint32_t process_information_length)
        {
            if (info_class >= MaxProcessInfoClass)
            {
                c.win_emu.log.error("Unsupported NtSetInformationProcess info class: 0x%X\n", info_class);
                return STATUS_INVALID_INFO_CLASS;
            }

            if (!c.proc.is_current_process_handle(process_handle))
            {
                return STATUS_NOT_SUPPORTED;
            }

            if (info_class == ProcessSchedulerSharedData                     //
                || info_class == ProcessConsoleHostProcess                   //
                || info_class == ProcessFaultInformation                     //
                || info_class == ProcessRaiseUMExceptionOnInvalidHandleClose //
                || info_class == ProcessDynamicFunctionTableInformation      //
                || info_class == ProcessPriorityBoost                        //
                || info_class == ProcessPriorityClassEx                      //
                || info_class == ProcessQuotaLimits                          //
                || info_class == ProcessPriorityClass                        //
                || info_class == ProcessAffinityMask                         //
                || info_class == ProcessMitigationPolicy                     //
                || info_class == ProcessTelemetryCoverage)
            {
                return STATUS_SUCCESS;
            }

            if (info_class == ProcessDefaultHardErrorMode)
            {
                if (process_information_length < sizeof(ULONG))
                {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                ULONG mode{};
                c.emu.read_memory(process_information, &mode, sizeof(mode));
                c.proc.hard_error_mode = mode;
                return STATUS_SUCCESS;
            }

            if (info_class == ProcessExecuteFlags)
            {
                return STATUS_NOT_SUPPORTED;
            }

            if (info_class == ProcessTlsInformation)
            {
                constexpr auto thread_data_offset = offsetof(PROCESS_TLS_INFORMATION, ThreadData);
                const auto total_thread_data_size = process_information_length - thread_data_offset;

                if (process_information_length < sizeof(PROCESS_TLS_INFORMATION) || total_thread_data_size % sizeof(THREAD_TLS_INFORMATION))
                {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                PROCESS_TLS_INFORMATION tls_info{};
                c.emu.read_memory(process_information, &tls_info, thread_data_offset);

                if (tls_info.OperationType >= MaxProcessTlsOperation || tls_info.Flags & ~PROCESS_TLS_FLAG_VALID_MASK ||
                    tls_info.ThreadDataCount == 0 || total_thread_data_size / sizeof(THREAD_TLS_INFORMATION) != tls_info.ThreadDataCount)
                {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }

                auto use_teb32 = false;

                if (tls_info.Flags & PROCESS_TLS_FLAG_USE_TEB32)
                {
                    if (!c.win_emu.process.is_wow64_process)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                    use_teb32 = true;
                }

                const emulator_object<THREAD_TLS_INFORMATION> data{c.emu, process_information + thread_data_offset};

                for (uint32_t i = 0; i < tls_info.ThreadDataCount; i++)
                {
                    const auto entry = data.read(i);

                    if (entry.Flags)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                }

                for (size_t i = 0; const auto& cur_thread : c.proc.threads | std::views::values)
                {
                    if (cur_thread.is_terminated())
                    {
                        continue;
                    }

                    if (i >= tls_info.ThreadDataCount)
                    {
                        break;
                    }

                    size_t pointer_size{};
                    uint64_t tls_vector{};
                    uint64_t tls_vector_address{};

                    if (use_teb32)
                    {
                        pointer_size = sizeof(EmulatorTraits<Emu32>::PVOID);
                        tls_vector_address = cur_thread.teb32->value() + offsetof(TEB32, ThreadLocalStoragePointer);
                        cur_thread.teb32->access([&tls_vector](const TEB32& teb32) { tls_vector = teb32.ThreadLocalStoragePointer; });
                    }
                    else
                    {
                        pointer_size = sizeof(EmulatorTraits<Emu64>::PVOID);
                        tls_vector_address = cur_thread.teb64->value() + offsetof(TEB64, ThreadLocalStoragePointer);
                        cur_thread.teb64->access([&tls_vector](const TEB64& teb64) { tls_vector = teb64.ThreadLocalStoragePointer; });
                    }

                    if (!tls_vector)
                    {
                        continue;
                    }

                    uint64_t previous_tls_vector = tls_vector;
                    auto entry = data.read(i);

                    if (tls_info.OperationType == ProcessTlsReplaceVector)
                    {
                        const auto new_tls_vector = entry.NewTlsData;

                        if (tls_vector == tls_vector_address)
                        {
                            previous_tls_vector = 0;
                        }
                        else
                        {
                            if ((pointer_size - 1) & tls_vector)
                            {
                                return STATUS_DATATYPE_MISALIGNMENT;
                            }

                            c.emu.move_memory(new_tls_vector, tls_vector, pointer_size * tls_info.PreviousCount);
                        }

                        if (use_teb32)
                        {
                            cur_thread.teb32->access([&new_tls_vector](TEB32& teb32) {
                                teb32.ThreadLocalStoragePointer = static_cast<uint32_t>(new_tls_vector);
                            });
                        }
                        else
                        {
                            cur_thread.teb64->access([&new_tls_vector](TEB64& teb64) { teb64.ThreadLocalStoragePointer = new_tls_vector; });
                        }

                        cur_thread.teb64->access([&entry](TEB64& teb64) { entry.ThreadId = teb64.ClientId.UniqueThread; });
                        entry.OldTlsData = previous_tls_vector;
                    }
                    else if (tls_info.OperationType == ProcessTlsReplaceIndex)
                    {
                        const auto tls_entry_ptr = tls_vector + (tls_info.TlsIndex * pointer_size);
                        uint64_t old_entry{};

                        if (use_teb32)
                        {
                            old_entry = c.emu.read_memory<EmulatorTraits<Emu32>::PVOID>(tls_entry_ptr);
                            c.emu.write_memory<EmulatorTraits<Emu32>::PVOID>(tls_entry_ptr, static_cast<uint32_t>(entry.NewTlsData));
                        }
                        else
                        {
                            old_entry = c.emu.read_memory<EmulatorTraits<Emu64>::PVOID>(tls_entry_ptr);
                            c.emu.write_memory<EmulatorTraits<Emu64>::PVOID>(tls_entry_ptr, entry.NewTlsData);
                        }

                        entry.OldTlsData = old_entry;
                    }

                    entry.Flags = 2;
                    data.write(entry, i++);
                }

                return STATUS_SUCCESS;
            }

            if (info_class == ProcessInstrumentationCallback)
            {
                if (process_information_length != sizeof(PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION))
                {
                    return STATUS_BUFFER_OVERFLOW;
                }

                PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION info;

                c.emu.read_memory(process_information, &info, sizeof(PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION));
                c.win_emu.callbacks.on_suspicious_activity("Setting ProcessInstrumentationCallback");

                c.proc.instrumentation_callback = info.Callback;

                return STATUS_SUCCESS;
            }

            if (info_class == ProcessThreadStackAllocation)
            {
                return allocate_thread_stack(c, process_handle, process_information, process_information_length);
            }

            c.win_emu.log.error("Unsupported info process class: 0x%X\n", info_class);
            c.emu.stop();

            return STATUS_NOT_SUPPORTED;
        }

        NTSTATUS handle_NtOpenProcess(const syscall_context& c, const emulator_object<handle> process_handle,
                                      const ACCESS_MASK desired_access,
                                      const emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>> /*object_attributes*/,
                                      const emulator_object<CLIENT_ID64> client_id)
        {
            if (!process_handle || !client_id)
            {
                return STATUS_INVALID_PARAMETER;
            }

            const auto id = client_id.read();

            // The guest opening its own pid resolves to the real guest process handle.
            if (id.UniqueProcess == c.proc.process_id)
            {
                process_handle.write(GUEST_PROCESS_HANDLE);
                return STATUS_SUCCESS;
            }

            for (const auto& [index, process] : c.proc.processes)
            {
                if (process.process && process.id == id.UniqueProcess)
                {
                    const auto handle = c.proc.processes.make_handle(index);
                    if (!c.proc.processes.duplicate(handle))
                    {
                        return STATUS_INVALID_HANDLE;
                    }
                    process_handle.write(handle);
                    return STATUS_SUCCESS;
                }
            }

            // A process of the desktop session (decoy_processes.hpp, the root's parent among them): query rights only.
            if (const auto decoy = find_decoy_process(id.UniqueProcess))
            {
                constexpr ACCESS_MASK query_rights = 0x00000400 /*PROCESS_QUERY_INFORMATION*/ |
                                                     0x00001000 /*PROCESS_QUERY_LIMITED_INFORMATION*/ |
                                                     0x00100000 /*SYNCHRONIZE*/ | 0x00020000 /*READ_CONTROL*/;
                constexpr ACCESS_MASK maximum_allowed = 0x02000000;
                if ((desired_access & ~(query_rights | maximum_allowed)) != 0)
                {
                    // PROCESS_CREATE_THREAD, PROCESS_VM_OPERATION, PROCESS_VM_WRITE: what an injector asks for
                    constexpr ACCESS_MASK injection_rights = 0x0002 | 0x0008 | 0x0020;
                    if (decoy_processes[*decoy].pid == decoy_explorer_pid && (desired_access & injection_rights) != 0)
                    {
                        const auto status = open_shell_process(c, process_handle);
                        if (status != STATUS_NOT_SUPPORTED)
                        {
                            return status;
                        }
                    }
                    return STATUS_ACCESS_DENIED;
                }
                process_handle.write(make_decoy_process_handle(*decoy));
                return STATUS_SUCCESS;
            }

            if (c.proc.parent_process_id != 0 && id.UniqueProcess == c.proc.parent_process_id)
            {
                process_handle.write(PARENT_PROCESS_HANDLE);
                return STATUS_SUCCESS;
            }

            // The one synthetic external process we vouch for: the Steam client. A guest steam_api reads
            // this pid from HKCU\...\Valve\Steam\ActiveProcess and opens it to confirm Steam is running.
            if (id.UniqueProcess == STEAM_FAKE_PROCESS_ID)
            {
                process_handle.write(STEAM_PROCESS_HANDLE);
                return STATUS_SUCCESS;
            }

            return STATUS_INVALID_CID;
        }

        NTSTATUS handle_NtOpenProcessToken(const syscall_context& c, const handle process_handle, const ACCESS_MASK /*desired_access*/,
                                           const emulator_object<handle> token_handle)
        {
            if (!c.proc.is_current_process_handle(process_handle))
            {
                return STATUS_NOT_SUPPORTED;
            }

            token_handle.write(CURRENT_PROCESS_TOKEN);

            return STATUS_SUCCESS;
        }

        NTSTATUS handle_NtOpenProcessTokenEx(const syscall_context& c, const handle process_handle, const ACCESS_MASK desired_access,
                                             const ULONG /*handle_attributes*/, const emulator_object<handle> token_handle)
        {
            return handle_NtOpenProcessToken(c, process_handle, desired_access, token_handle);
        }

        NTSTATUS handle_NtTerminateProcess(const syscall_context& c, const handle process_handle, NTSTATUS exit_status)
        {
            if (process_handle == 0)
            {
                for (auto& thread : c.proc.threads | std::views::values)
                {
                    if (&thread != c.vcpu.active_thread)
                    {
                        c.proc.terminate_thread(thread, exit_status);
                        registry_notification::end_thread_requests(c, thread.id);
                    }
                }

                return STATUS_SUCCESS;
            }

            if (c.proc.is_current_process_handle(process_handle))
            {
                c.win_emu.report_debug_event({
                    .kind = process_debug_event_kind::exit_process,
                    .thread_id = c.thread().id,
                    .exit_status = static_cast<uint32_t>(exit_status),
                });

                c.proc.exit_status = exit_status;
                c.win_emu.stop();
                return STATUS_SUCCESS;
            }

            const auto* managed = c.proc.processes.get(process_handle);
            if (managed && managed->process && c.win_emu.processes())
            {
                sync_remote_section_mappings(c.win_emu, managed->process);
                return map_process_error(c.win_emu.processes()->terminate_process(managed->process, static_cast<uint32_t>(exit_status)));
            }

            return STATUS_NOT_SUPPORTED;
        }

        NTSTATUS handle_NtSuspendProcess(const syscall_context& c, const handle process_handle)
        {
            if (c.proc.is_current_process_handle(process_handle))
            {
                for (auto& thread : c.proc.threads | std::views::values)
                {
                    if (!thread.is_terminated() && thread.suspended < 0x7F)
                    {
                        thread.suspended += 1;
                    }
                }
                if (c.vcpu.active_thread && !c.vcpu.active_thread->is_terminated())
                {
                    c.win_emu.yield_thread(c.vcpu);
                }
                return STATUS_SUCCESS;
            }

            const auto* managed = c.proc.processes.get(process_handle);
            if (managed && managed->process)
            {
                auto* manager = c.win_emu.processes();
                if (!manager)
                {
                    return STATUS_NOT_SUPPORTED;
                }
                const auto err = manager->suspend_process(managed->process);
                return err == process_error::unavailable ? STATUS_NOT_SUPPORTED : map_process_error(err);
            }

            if (decoy_process_from_handle(process_handle) || process_handle == PARENT_PROCESS_HANDLE ||
                process_handle == STEAM_PROCESS_HANDLE)
            {
                return STATUS_ACCESS_DENIED;
            }

            return STATUS_INVALID_HANDLE;
        }

        NTSTATUS handle_NtResumeProcess(const syscall_context& c, const handle process_handle)
        {
            if (c.proc.is_current_process_handle(process_handle))
            {
                bool woke = false;
                for (auto& thread : c.proc.threads | std::views::values)
                {
                    if (!thread.is_terminated() && thread.suspended > 0)
                    {
                        --thread.suspended;
                        if (thread.suspended == 0)
                        {
                            woke = true;
                        }
                    }
                }
                if (woke)
                {
                    c.win_emu.wake_idle_vcpu();
                }
                return STATUS_SUCCESS;
            }

            const auto* managed = c.proc.processes.get(process_handle);
            if (managed && managed->process)
            {
                auto* manager = c.win_emu.processes();
                if (!manager)
                {
                    return STATUS_NOT_SUPPORTED;
                }
                sync_remote_section_mappings(c.win_emu, managed->process);
                return map_process_error(manager->resume_process(managed->process));
            }

            if (decoy_process_from_handle(process_handle) || process_handle == PARENT_PROCESS_HANDLE ||
                process_handle == STEAM_PROCESS_HANDLE)
            {
                return STATUS_ACCESS_DENIED;
            }

            return STATUS_INVALID_HANDLE;
        }

        NTSTATUS handle_NtFlushProcessWriteBuffers(const syscall_context& /*c*/)
        {
            return STATUS_SUCCESS;
        }

        NTSTATUS handle_NtFlushInstructionCache(const syscall_context& c, const handle process_handle,
                                                const emulator_object<uint64_t> base_address, const uint64_t region_size)
        {
            // Only the backend can act on it (see memory_interface::invalidate_translated_code). A flush without a range
            // (base 0: the whole process) or of another process is left as before.
            const auto base = base_address.value();
            if (base != 0 && region_size != 0 && c.proc.is_current_process_handle(process_handle))
            {
                c.emu.memory().invalidate_translated_code(base, static_cast<size_t>(region_size));
            }
            return STATUS_SUCCESS;
        }
    }

} // namespace sogen
