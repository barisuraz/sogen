#include "emulation_test_utils.hpp"
#include <syscall_utils.hpp>
#include <utils/finally.hpp>

#include <cstdlib>
#include <future>
#include <string>

namespace
{
    void set_test_env(const char* name, const char* value)
    {
#ifdef _WIN32
        _putenv_s(name, value ? value : "");
#else
        if (value)
        {
            setenv(name, value, 1);
        }
        else
        {
            unsetenv(name);
        }
#endif
    }
}

namespace sogen::syscalls
{
    NTSTATUS handle_NtGetContextThread(const syscall_context& c, handle thread_handle, emulator_object<CONTEXT64> thread_context);
    NTSTATUS handle_NtAlertResumeThread(const syscall_context& c, handle thread_handle, emulator_object<ULONG> previous_suspend_count);
    NTSTATUS handle_NtDelayExecution(const syscall_context& c, BOOLEAN alertable, emulator_object<LARGE_INTEGER> delay_interval);
    NTSTATUS handle_NtCreateIoCompletion(const syscall_context& c, emulator_object<handle> io_completion_handle,
                                         ACCESS_MASK desired_access,
                                         emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>> object_attributes,
                                         ULONG number_of_concurrent_threads);
    NTSTATUS handle_NtRemoveIoCompletion(const syscall_context& c, handle io_completion_handle,
                                         emulator_object<emulator_pointer> key_context,
                                         emulator_object<emulator_pointer> apc_context,
                                         emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>> io_status_block,
                                         emulator_object<LARGE_INTEGER> timeout);
}

namespace sogen::test
{
    namespace
    {
        class idle_ui_backend final : public ui_backend
        {
          public:
            std::function<void()> on_pump{};
            size_t polls{};

            void set_event_sink(event_sink) override
            {
            }

            void pump_events() override
            {
                ++this->polls;
                if (this->on_pump)
                {
                    this->on_pump();
                }
            }
        };

        class IdleSchedulerTest : public testing::Test
        {
          protected:
            void create(bool relative_time = false)
            {
                emulator_interfaces interfaces{};
                auto backend = std::make_unique<idle_ui_backend>();
                this->ui = backend.get();
                interfaces.ui = std::move(backend);
                interfaces.audio = std::make_unique<null_audio_backend>();
                interfaces.console = std::make_unique<null_console_backend>();
                this->emu = std::make_unique<windows_emulator>(create_x86_64_emulator_from_environment(),
                                                               emulator_settings{.disable_logging = true,
                                                                                 .use_relative_time = relative_time,
                                                                                 .emulation_root = get_emulator_root(),
                                                                                 .load_registry = false},
                                                               emulator_callbacks{}, std::move(interfaces));
                const auto handle =
                    this->emu->process.threads.store(emulator_thread{this->emu->memory, this->emu->process, 0, 0, 0x100000, 0, 8, true});
                this->thread = this->emu->process.threads.get(handle);
                this->emu->vcpu(0).active_thread = this->thread;
                this->thread->setup_if_necessary(this->emu->vcpu(0).cpu, this->emu->process);
            }

            void stop_after(std::chrono::milliseconds duration)
            {
                const auto deadline = std::chrono::steady_clock::now() + duration;
                this->ui->on_pump = [this, deadline] {
                    if (std::chrono::steady_clock::now() >= deadline)
                    {
                        this->emu->stop();
                    }
                };
            }

            std::unique_ptr<windows_emulator> emu{};
            idle_ui_backend* ui{};
            emulator_thread* thread{};
        };
    }

    TEST_F(IdleSchedulerTest, PendingFileIoDoesNotBusyPoll)
    {
        this->create();
        const auto storage = this->emu->memory.allocate_memory(0x1000, memory_permission::read_write);
        emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>>{this->emu->memory, storage}.write(
            {.Status = STATUS_PENDING, .Information = 0});
        this->thread->await_file_io = storage;
        this->stop_after(std::chrono::milliseconds(50));
        EXPECT_FALSE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_GT(this->ui->polls, 0u);
        EXPECT_LT(this->ui->polls, 1000u);
        EXPECT_EQ(this->thread->await_file_io, storage);
    }

    TEST_F(IdleSchedulerTest, PendingHostConditionDoesNotBusyPoll)
    {
        this->create();
        size_t polls{};
        this->thread->await_host_condition = [&polls] {
            ++polls;
            return false;
        };
        this->stop_after(std::chrono::milliseconds(50));
        EXPECT_FALSE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_GT(polls, 0u);
        EXPECT_LT(polls, 1000u);
    }

    TEST_F(IdleSchedulerTest, HostConditionMakesParkedThreadRunnable)
    {
        this->create();
        size_t polls{};
        this->thread->await_host_condition = [&polls] { return ++polls == 3; };
        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_EQ(polls, 3u);
        EXPECT_FALSE(this->thread->await_host_condition);
        EXPECT_EQ(STATUS_SUCCESS, this->emu->vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax));
    }

    // A host predicate cannot be saved: a thread parked on one comes back from a snapshot still parked, until the device
    // that parked it sets its condition again.
    TEST_F(IdleSchedulerTest, HostConditionWaitStaysParkedAcrossASnapshot)
    {
        this->create();
        this->thread->await_host_condition = [] { return false; };
        const auto thread_id = this->thread->id;

        utils::buffer_serializer snapshot{};
        this->emu->serialize(snapshot);
        utils::buffer_deserializer input{snapshot};
        this->emu->deserialize(input);

        auto* restored = this->emu->process.find_thread_by_id(thread_id);
        ASSERT_NE(restored, nullptr);
        EXPECT_FALSE(restored->await_host_condition);
        EXPECT_FALSE(this->emu->synchronize([&] { return restored->is_thread_ready(*this->emu); }));

        restored->await_host_condition = [] { return true; };
        EXPECT_TRUE(this->emu->synchronize([&] { return restored->is_thread_ready(*this->emu); }));
        EXPECT_FALSE(restored->awaits_restored_host_condition);
    }

    TEST_F(IdleSchedulerTest, FileCompletionMakesParkedThreadRunnable)
    {
        this->create();
        const auto storage = this->emu->memory.allocate_memory(0x1000, memory_permission::read_write);
        const emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>> status{this->emu->memory, storage};
        status.write({.Status = STATUS_PENDING, .Information = 0});
        this->thread->await_file_io = storage;
        this->ui->on_pump = [status] { status.write({.Status = STATUS_SUCCESS, .Information = 0}); };
        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_FALSE(this->thread->await_file_io.has_value());
        EXPECT_EQ(STATUS_SUCCESS, this->emu->vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax));
    }

    TEST_F(IdleSchedulerTest, TimerMakesParkedThreadRunnable)
    {
        this->create();
        const auto deadline = this->emu->clock().steady_now() + std::chrono::milliseconds(20);
        this->thread->await_time = deadline;
        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_GE(this->emu->clock().steady_now(), deadline);
        EXPECT_FALSE(this->thread->await_time.has_value());
    }

    TEST_F(IdleSchedulerTest, RelativeTimeStillAdvancesWhileHostConditionIsPending)
    {
        this->create(true);
        const auto before = this->emu->clock().steady_now();
        this->thread->await_host_condition = [this, before] { return this->emu->clock().steady_now() > before; };
        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_GT(this->emu->get_executed_instructions(), 0u);
        EXPECT_FALSE(this->thread->await_host_condition);
    }

    TEST_F(IdleSchedulerTest, StopEndsParkedFileWait)
    {
#ifdef __EMSCRIPTEN__
        GTEST_SKIP() << "Threadless WebAssembly does not support cross-thread stop";
#else
        this->create();
        if (!this->emu->vcpu(0).cpu.is_stop_thread_safe())
        {
            GTEST_SKIP() << "Backend does not support cross-thread stop";
        }
        const auto storage = this->emu->memory.allocate_memory(0x1000, memory_permission::read_write);
        emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>>{this->emu->memory, storage}.write(
            {.Status = STATUS_PENDING, .Information = 0});
        this->thread->await_file_io = storage;
        std::promise<void> parked;
        auto parked_future = parked.get_future();
        this->ui->on_pump = [this, &parked] {
            if (this->ui->polls == 1)
            {
                parked.set_value();
            }
        };
        auto result = std::async(std::launch::async, [this] { return this->emu->perform_thread_switch(this->emu->vcpu(0)); });
        const auto cleanup = utils::finally([this] { this->emu->stop(); });
        ASSERT_EQ(std::future_status::ready, parked_future.wait_for(std::chrono::seconds(2)));
        this->emu->stop();
        ASSERT_EQ(std::future_status::ready, result.wait_for(std::chrono::seconds(2)));
        EXPECT_FALSE(result.get());
#endif
    }

    TEST_F(IdleSchedulerTest, IdleScanPollsEachThreadOnceStartingAfterActive)
    {
        this->create();

        auto& threads = this->emu->process.threads;
        auto* second = threads.get(threads.store(emulator_thread{this->emu->memory, this->emu->process, 0, 0, 0x100000, 0, 8, true}));
        auto* third = threads.get(threads.store(emulator_thread{this->emu->memory, this->emu->process, 0, 0, 0x100000, 0, 8, true}));
        this->emu->vcpu(0).active_thread = second;

        std::string polls{};
        this->thread->await_host_condition = [&polls] {
            polls += 'a';
            return false;
        };
        second->await_host_condition = [&polls] {
            polls += 'b';
            return false;
        };
        third->await_host_condition = [&polls] {
            polls += 'c';
            return false;
        };
        this->ui->on_pump = [&polls, second] {
            polls += '|';
            second->await_host_condition = [] { return true; };
        };

        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_EQ(polls, "cab|ca");
        EXPECT_EQ(this->emu->vcpu(0).active_thread, second);
    }

    TEST_F(IdleSchedulerTest, ContextAccessWaitsForAnInFlightRegisterTransfer)
    {
#ifdef __EMSCRIPTEN__
        GTEST_SKIP() << "Threadless WebAssembly does not support register transfers";
#else
        this->create();
        this->emu->process.default_register_set = this->emu->vcpu(0).cpu.save_registers();
        const auto other_handle =
            this->emu->process.threads.store(emulator_thread{this->emu->memory, this->emu->process, 0, 0, 0x100000, 0, 8, true});
        auto* other = this->emu->process.threads.get(other_handle);
        other->registers_in_transit = true;
        const auto storage = this->emu->memory.allocate_memory(0x1000, memory_permission::read_write);
        const emulator_object<CONTEXT64> context{this->emu->memory, storage};
        CONTEXT64 requested{};
        requested.ContextFlags = CONTEXT64_ALL;
        context.write(requested);
        const syscall_context call{
            .win_emu = *this->emu, .emu = this->emu->vcpu(0).cpu, .vcpu = this->emu->vcpu(0), .proc = this->emu->process};

        std::promise<void> access_started;
        auto started = access_started.get_future();
        bool transfer_finished{};
        auto transfer = std::async(std::launch::async, [&] {
            started.wait();
            this->emu->synchronize([&] {
                other->registers_in_transit = false;
                transfer_finished = true;
            });
        });

        this->emu->dispatch_on_cpu(this->emu->vcpu(0).cpu, [&] {
            access_started.set_value();
            EXPECT_EQ(STATUS_SUCCESS, syscalls::handle_NtGetContextThread(call, other_handle, context));
            EXPECT_TRUE(transfer_finished);
        });
        transfer.get();
#endif
    }

    TEST_F(IdleSchedulerTest, AlertResumeThreadDecrementsSuspendCountAndSetsAlert)
    {
        this->create();
        const auto other_handle =
            this->emu->process.threads.store(emulator_thread{this->emu->memory, this->emu->process, 0, 0, 0x100000, 0, 8, true});
        auto* other = this->emu->process.threads.get(other_handle);
        ASSERT_NE(other, nullptr);
        other->suspended = 2;

        const auto storage = this->emu->memory.allocate_memory(0x1000, memory_permission::read_write);
        const emulator_object<ULONG> previous_count{this->emu->memory, storage};
        const syscall_context call{
            .win_emu = *this->emu, .emu = this->emu->vcpu(0).cpu, .vcpu = this->emu->vcpu(0), .proc = this->emu->process};

        previous_count.write(999);
        EXPECT_EQ(STATUS_INVALID_HANDLE, syscalls::handle_NtAlertResumeThread(call, make_handle(0xdead), previous_count));

        EXPECT_EQ(STATUS_SUCCESS, syscalls::handle_NtAlertResumeThread(call, other_handle, previous_count));
        EXPECT_EQ(2u, previous_count.read());
        EXPECT_EQ(1u, other->suspended);
        EXPECT_TRUE(other->alerted);

        other->alerted = false;
        EXPECT_EQ(STATUS_SUCCESS, syscalls::handle_NtAlertResumeThread(call, other_handle, previous_count));
        EXPECT_EQ(1u, previous_count.read());
        EXPECT_EQ(0u, other->suspended);
        EXPECT_TRUE(other->alerted);
    }

    TEST_F(IdleSchedulerTest, AlertResumeThreadWakesAlertableDelayWaitWithStatusAlerted)
    {
        this->create();
        const auto storage = this->emu->memory.allocate_memory(0x1000, memory_permission::read_write);
        const emulator_object<LARGE_INTEGER> delay{this->emu->memory, storage};
        delay.write({.QuadPart = -50000000LL});
        const emulator_object<ULONG> previous_count{this->emu->memory, storage + 0x10};
        const syscall_context call{
            .win_emu = *this->emu, .emu = this->emu->vcpu(0).cpu, .vcpu = this->emu->vcpu(0), .proc = this->emu->process};

        EXPECT_EQ(STATUS_SUCCESS, syscalls::handle_NtDelayExecution(call, TRUE, delay));
        EXPECT_EQ(STATUS_SUCCESS, syscalls::handle_NtAlertResumeThread(call, CURRENT_THREAD, previous_count));
        EXPECT_EQ(0u, previous_count.read());
        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_FALSE(this->thread->alerted);
        EXPECT_EQ(static_cast<uint64_t>(STATUS_ALERTED), this->emu->vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax));
    }

    TEST_F(IdleSchedulerTest, SignaledObjectWinsOverAlertAndAlertWinsOverTimeout)
    {
        this->create();
        sogen::event signaled_event{};
        signaled_event.signaled = true;
        signaled_event.type = NotificationEvent;
        const auto ev = this->emu->process.events.store(std::move(signaled_event));

        this->thread->await_objects = {ev};
        this->thread->await_any = true;
        this->thread->apc_alertable = true;
        this->thread->alerted = true;
        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_EQ(static_cast<uint64_t>(STATUS_WAIT_0), this->emu->vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax));
        EXPECT_TRUE(this->thread->alerted);

        this->emu->process.events.get(ev)->signaled = false;
        this->thread->await_objects = {ev};
        this->thread->await_any = true;
        this->thread->apc_alertable = true;
        this->thread->await_time = this->emu->clock().steady_now();
        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_EQ(static_cast<uint64_t>(STATUS_ALERTED), this->emu->vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax));
        EXPECT_FALSE(this->thread->alerted);
    }

    TEST_F(IdleSchedulerTest, IoCompletionTimeoutIsIncludedInIdleTimeSkip)
    {
        const char* prev_env = std::getenv("SOGEN_TIME_SKIP");
        const std::optional<std::string> saved = prev_env ? std::optional<std::string>{prev_env} : std::nullopt;
        set_test_env("SOGEN_TIME_SKIP", "1");
        const auto restore_env = utils::finally([&] {
            if (saved)
            {
                set_test_env("SOGEN_TIME_SKIP", saved->c_str());
            }
            else
            {
                set_test_env("SOGEN_TIME_SKIP", nullptr);
            }
        });

        this->create(false);
        const auto storage = this->emu->memory.allocate_memory(0x1000, memory_permission::read_write);
        const emulator_object<handle> port_out{this->emu->memory, storage};
        const emulator_object<emulator_pointer> key_out{this->emu->memory, storage + 0x10};
        const emulator_object<emulator_pointer> apc_out{this->emu->memory, storage + 0x20};
        const emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>> iosb{this->emu->memory, storage + 0x30};
        const emulator_object<LARGE_INTEGER> timeout{this->emu->memory, storage + 0x50};
        timeout.write({.QuadPart = -150000000LL});

        const syscall_context call{
            .win_emu = *this->emu, .emu = this->emu->vcpu(0).cpu, .vcpu = this->emu->vcpu(0), .proc = this->emu->process};
        ASSERT_EQ(STATUS_SUCCESS,
                  syscalls::handle_NtCreateIoCompletion(call, port_out, 0x1F0003u,
                                                        emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>>{this->emu->memory}, 1));
        const auto port = port_out.read();
        const auto before = this->emu->clock().steady_now();

        ASSERT_EQ(STATUS_SUCCESS, syscalls::handle_NtRemoveIoCompletion(call, port, key_out, apc_out, iosb, timeout));
        EXPECT_TRUE(this->emu->perform_thread_switch(this->emu->vcpu(0)));
        EXPECT_GE(this->emu->clock().steady_now(), before + std::chrono::seconds(15));
        EXPECT_EQ(static_cast<uint64_t>(STATUS_TIMEOUT), this->emu->vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax));

        const auto* completion = this->emu->process.io_completions.get(port);
        ASSERT_NE(nullptr, completion);
        EXPECT_TRUE(completion->waiters.empty());
    }
}
