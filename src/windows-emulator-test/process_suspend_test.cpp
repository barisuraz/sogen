#include "emulation_test_utils.hpp"

#include <decoy_processes.hpp>
#include <syscall_utils.hpp>

#include <vector>

namespace sogen::syscalls
{
    NTSTATUS handle_NtSuspendProcess(const syscall_context& c, handle process_handle);
    NTSTATUS handle_NtResumeProcess(const syscall_context& c, handle process_handle);
}

namespace sogen::test
{
    namespace
    {
        class suspend_recording_process_manager final : public process_manager
        {
          public:
            std::vector<managed_process> suspended{};
            std::vector<managed_process> resumed{};

            process_create_result create_process(process_create_request) override
            {
                return {.error = process_error::unavailable};
            }

            process_error resume_process(const managed_process process) override
            {
                this->resumed.push_back(process);
                return process_error::none;
            }

            process_error suspend_process(const managed_process process) override
            {
                this->suspended.push_back(process);
                return process_error::none;
            }

            process_error terminate_process(managed_process, uint64_t) override
            {
                return process_error::unavailable;
            }

            process_exit_status_result exit_status(managed_process) const override
            {
                return {.error = process_error::unavailable};
            }

            process_memory_result allocate_memory(managed_process, uint64_t, uint64_t, memory_permission, bool, bool) override
            {
                return {.error = process_error::unavailable};
            }

            process_error free_memory(managed_process, uint64_t, uint64_t, bool) override
            {
                return process_error::unavailable;
            }

            process_memory_result protect_memory(managed_process, uint64_t, uint64_t, memory_permission) override
            {
                return {.error = process_error::unavailable};
            }

            process_memory_read_result read_memory(managed_process, uint64_t, uint64_t) const override
            {
                return {.error = process_error::unavailable};
            }

            process_memory_result write_memory(managed_process, uint64_t, std::span<const uint8_t>) override
            {
                return {.error = process_error::unavailable};
            }
        };

        class ProcessSuspendTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                emulator_interfaces interfaces{};
                interfaces.audio = std::make_unique<null_audio_backend>();
                interfaces.console = std::make_unique<null_console_backend>();
                interfaces.ui = std::make_unique<null_ui_backend>();
                interfaces.processes = &this->manager;
                this->emu = std::make_unique<windows_emulator>(
                    create_x86_64_emulator_from_environment(),
                    emulator_settings{.disable_logging = true, .emulation_root = get_emulator_root(), .load_registry = false},
                    emulator_callbacks{}, std::move(interfaces));
                this->primary_handle =
                    this->emu->process.threads.store(emulator_thread{this->emu->memory, this->emu->process, 0, 0, 0x100000, 0, 8, true});
                this->emu->vcpu(0).active_thread = this->emu->process.threads.get(this->primary_handle);
            }

            syscall_context context()
            {
                return {.win_emu = *this->emu, .emu = this->emu->vcpu(0).cpu, .vcpu = this->emu->vcpu(0), .proc = this->emu->process};
            }

            NTSTATUS suspend_process(const handle process_handle)
            {
                return this->emu->synchronize([&] { return syscalls::handle_NtSuspendProcess(this->context(), process_handle); });
            }

            NTSTATUS resume_process(const handle process_handle)
            {
                return this->emu->synchronize([&] { return syscalls::handle_NtResumeProcess(this->context(), process_handle); });
            }

            suspend_recording_process_manager manager{};
            std::unique_ptr<windows_emulator> emu{};
            handle primary_handle{};
        };
    }

    TEST_F(ProcessSuspendTest, CurrentProcessSuspendAndResumeUpdatesThreadCounts)
    {
        const auto secondary_handle =
            this->emu->process.threads.store(emulator_thread{this->emu->memory, this->emu->process, 0, 0, 0x100000, 0, 8, true});
        const auto terminated_handle =
            this->emu->process.threads.store(emulator_thread{this->emu->memory, this->emu->process, 0, 0, 0x100000, 0, 8, true});
        auto* primary = this->emu->process.threads.get(this->primary_handle);
        auto* secondary = this->emu->process.threads.get(secondary_handle);
        auto* terminated = this->emu->process.threads.get(terminated_handle);
        ASSERT_NE(primary, nullptr);
        ASSERT_NE(secondary, nullptr);
        ASSERT_NE(terminated, nullptr);

        secondary->suspended = 0x7E;
        this->emu->process.terminate_thread(*terminated, 0);

        EXPECT_EQ(STATUS_SUCCESS, this->suspend_process(CURRENT_PROCESS));
        EXPECT_EQ(1u, primary->suspended);
        EXPECT_EQ(0x7Fu, secondary->suspended);
        EXPECT_EQ(0u, terminated->suspended);

        EXPECT_EQ(STATUS_SUCCESS, this->suspend_process(GUEST_PROCESS_HANDLE));
        EXPECT_EQ(2u, primary->suspended);
        EXPECT_EQ(0x7Fu, secondary->suspended);

        EXPECT_EQ(STATUS_SUCCESS, this->resume_process(CURRENT_PROCESS));
        EXPECT_EQ(1u, primary->suspended);
        EXPECT_EQ(0x7Eu, secondary->suspended);
        EXPECT_EQ(0u, terminated->suspended);

        EXPECT_EQ(STATUS_SUCCESS, this->resume_process(CURRENT_PROCESS));
        EXPECT_EQ(0u, primary->suspended);
        EXPECT_EQ(STATUS_SUCCESS, this->resume_process(CURRENT_PROCESS));
        EXPECT_EQ(0u, primary->suspended);
    }

    TEST_F(ProcessSuspendTest, InvalidAndQueryOnlyHandlesReturnExpectedStatus)
    {
        EXPECT_EQ(STATUS_INVALID_HANDLE, this->suspend_process({}));
        EXPECT_EQ(STATUS_INVALID_HANDLE, this->resume_process({}));
        EXPECT_EQ(STATUS_INVALID_HANDLE, this->suspend_process(make_handle(0x1234, handle_types::process, false)));
        EXPECT_EQ(STATUS_INVALID_HANDLE, this->resume_process(make_handle(0x1234, handle_types::process, false)));

        for (const auto query_only : {PARENT_PROCESS_HANDLE, STEAM_PROCESS_HANDLE, make_decoy_process_handle(1)})
        {
            EXPECT_EQ(STATUS_ACCESS_DENIED, this->suspend_process(query_only));
            EXPECT_EQ(STATUS_ACCESS_DENIED, this->resume_process(query_only));
        }
    }

    TEST_F(ProcessSuspendTest, ManagedChildDelegatesToProcessManager)
    {
        emulator_process child{};
        child.process.value = 42;
        const auto child_handle = this->emu->process.processes.store(std::move(child));

        EXPECT_EQ(STATUS_SUCCESS, this->suspend_process(child_handle));
        EXPECT_EQ(STATUS_SUCCESS, this->resume_process(child_handle));
        ASSERT_EQ(1u, this->manager.suspended.size());
        ASSERT_EQ(1u, this->manager.resumed.size());
        EXPECT_EQ(42u, this->manager.suspended[0].value);
        EXPECT_EQ(42u, this->manager.resumed[0].value);
    }
}
