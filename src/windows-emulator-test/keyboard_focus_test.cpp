#include "emulation_test_utils.hpp"
#include <syscall_utils.hpp>

namespace sogen::syscalls
{
    BOOL handle_NtUserPeekMessage(const syscall_context& c, emulator_object<msg> message, hwnd hwnd, UINT msg_filter_min,
                                  UINT msg_filter_max, UINT remove_message);
    BOOL handle_NtUserInvalidateRect(const syscall_context& c, hwnd hwnd, emulator_object<RECT> rect, BOOL erase);
    BOOL handle_NtUserValidateRect(const syscall_context& c, hwnd hwnd, emulator_object<RECT> rect);
}

namespace sogen::test
{
    namespace
    {
        class KeyboardFocusTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                emulator_interfaces interfaces{};
                interfaces.ui = std::make_unique<null_ui_backend>();
                interfaces.audio = std::make_unique<null_audio_backend>();
                interfaces.console = std::make_unique<null_console_backend>();
                emu = std::make_unique<windows_emulator>(
                    create_x86_64_emulator_from_environment(),
                    emulator_settings{.disable_logging = true, .emulation_root = get_emulator_root(), .load_registry = false},
                    emulator_callbacks{}, std::move(interfaces));
                const auto base = emu->memory.allocate_memory(0x10000, memory_permission::read_write);
                emu->process.base_allocator = emulator_allocator{emu->memory, base, 0x10000};
                emu->process.user_handles.setup(false);
                const auto thread_handle =
                    emu->process.threads.store(emulator_thread{emu->memory, emu->process, 0, 0, 0x100000, 0, 8, true});
                thread = emu->process.threads.get(thread_handle);
                emu->vcpu(0).active_thread = thread;
                auto [parent_handle, parent_window] = emu->process.windows.create(emu->memory);
                parent = parent_handle.bits;
                parent_window.handle = parent;
                parent_window.thread_id = thread->id;
                auto [child_handle, child_window] = emu->process.windows.create(emu->memory);
                child = child_handle.bits;
                child_window.handle = child;
                child_window.thread_id = thread->id;
                child_window.parent_handle = parent;
                thread->set_focus_window(child);
            }

            std::unique_ptr<windows_emulator> emu{};
            emulator_thread* thread{};
            hwnd parent{};
            hwnd child{};
        };
    }

    TEST_F(KeyboardFocusTest, HostKeyboardAndCharacterMessagesReachTheFocusedChild)
    {
        emu->handle_ui_event({.window = parent, .message = WM_KEYDOWN, .wParam = 'A'});
        emu->handle_ui_event({.window = parent, .message = WM_CHAR, .wParam = 'a'});
        emu->handle_ui_event({.window = parent, .message = WM_KEYUP, .wParam = 'A'});

        ASSERT_EQ(3u, thread->message_queue.size());
        for (const auto& message : thread->message_queue)
        {
            EXPECT_EQ(child, message.window);
        }
        EXPECT_EQ(WM_KEYDOWN, thread->message_queue[0].message);
        EXPECT_EQ(WM_CHAR, thread->message_queue[1].message);
        EXPECT_EQ('a', thread->message_queue[1].wParam);
        EXPECT_EQ(WM_KEYUP, thread->message_queue[2].message);
    }

    TEST_F(KeyboardFocusTest, InputFallsBackToItsWindowWhenNothingHasFocus)
    {
        thread->set_focus_window(0);
        emu->handle_ui_event({.window = parent, .message = WM_CHAR, .wParam = 'a'});
        ASSERT_EQ(1u, thread->message_queue.size());
        EXPECT_EQ(parent, thread->message_queue.front().window);
    }

    TEST_F(KeyboardFocusTest, PeekMessageRefreshesClientThreadInfoAndResetsSpinCount)
    {
        auto* parent_win = emu->process.windows.get(parent);
        ASSERT_NE(parent_win, nullptr);
        parent_win->style |= WS_VISIBLE;

        syscall_context ctx{
            .win_emu = *emu,
            .emu = emu->vcpu(0).cpu,
            .vcpu = emu->vcpu(0),
            .proc = emu->process,
        };

        // 32-bit change_bits preserves bits above 16 without truncation.
        thread->mark_queue_status_changed(0x00010000u);
        ASSERT_TRUE(thread->client_thread_info.has_value());
        EXPECT_EQ(0x00010000u, thread->client_thread_info->read().change_bits);

        // InvalidateRect adds QS_PAINT to both change_bits and synthesized wake_bits.
        ASSERT_TRUE(syscalls::handle_NtUserInvalidateRect(ctx, parent, emulator_object<RECT>{emu->memory, 0}, FALSE));
        auto cti = thread->client_thread_info->read();
        EXPECT_EQ(0x00010000u | QS_PAINT, cti.change_bits);
        EXPECT_NE(0u, cti.wake_bits & QS_PAINT);

        // Simulate user32 incrementing cSpins (Win32ClientInfo[1]) before entering NtUserPeekMessage.
        thread->teb64->access([](TEB64& teb) { teb.Win32ClientInfo.arr[1] = 42; });

        const auto msg_addr = emu->memory.allocate_memory(0x1000, memory_permission::read_write);
        const emulator_object<msg> msg_obj{emu->memory, msg_addr};

        // Unfiltered PeekMessage returns synthesized WM_PAINT, clears ALL change_bits (incl. QS_ALLPOSTMESSAGE 0x100 & high bits),
        // resets cSpins, and keeps QS_PAINT in wake_bits while unvalidated.
        thread->mark_queue_status_changed(0x0100u);
        EXPECT_TRUE(syscalls::handle_NtUserPeekMessage(ctx, msg_obj, 0, 0, 0, PM_REMOVE));
        EXPECT_EQ(WM_PAINT, msg_obj.read().message);
        EXPECT_EQ(0u, thread->teb64->read().Win32ClientInfo.arr[1]);
        cti = thread->client_thread_info->read();
        EXPECT_EQ(0u, cti.change_bits);
        EXPECT_NE(0u, cti.wake_bits & QS_PAINT);

        // ValidateRect clears update_pending and drops QS_PAINT from wake_bits.
        ASSERT_TRUE(syscalls::handle_NtUserValidateRect(ctx, parent, emulator_object<RECT>{emu->memory, 0}));
        cti = thread->client_thread_info->read();
        EXPECT_EQ(0u, cti.wake_bits & QS_PAINT);

        // Advance clock by 2500ms (with KUSD initialized) and invoke empty-queue PeekMessage miss with cSpins == 0x64:
        // verifies time_last_read updates, cSpins resets to 0, and CI_SPINNING (0x400 << 32) is set in Win32ClientInfo[3].
        emu->process.kusd.access([](KUSER_SHARED_DATA64& kusd) { kusd.TickCountMultiplier = 0x0fa00000; });
        emu->scheduling_clock().skip(std::chrono::milliseconds(100));
        EXPECT_FALSE(syscalls::handle_NtUserPeekMessage(ctx, msg_obj, 0, 0, 0, PM_REMOVE));
        const uint32_t tick_before = thread->client_thread_info->read().time_last_read;

        emu->scheduling_clock().skip(std::chrono::milliseconds(2500));
        thread->teb64->access([](TEB64& teb) { teb.Win32ClientInfo.arr[1] = 0x64; });
        EXPECT_FALSE(syscalls::handle_NtUserPeekMessage(ctx, msg_obj, 0, 0, 0, PM_REMOVE));
        constexpr uint64_t k_ci_spinning_flag = 0x400ULL << 32;
        EXPECT_EQ(0u, thread->teb64->read().Win32ClientInfo.arr[1]);
        EXPECT_NE(0ULL, thread->teb64->read().Win32ClientInfo.arr[3] & k_ci_spinning_flag);
        cti = thread->client_thread_info->read();
        EXPECT_GE(static_cast<uint32_t>(cti.time_last_read - tick_before), 2400u);

        // Subsequent PeekMessage hit clears CI_SPINNING.
        emu->handle_ui_event({.window = parent, .message = WM_CHAR, .wParam = 'a'});
        EXPECT_TRUE(syscalls::handle_NtUserPeekMessage(ctx, msg_obj, 0, 0, 0, PM_REMOVE));
        EXPECT_EQ(0ULL, thread->teb64->read().Win32ClientInfo.arr[3] & k_ci_spinning_flag);
    }

}
