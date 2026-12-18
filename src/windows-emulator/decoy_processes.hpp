#pragma once

#include "handles.hpp"

#include <utils/time.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string_view>

namespace sogen
{
    // The other processes of a Windows 11 desktop session, as SystemProcessInformation lists them. A guest that looks
    // up a host or shell process by name (explorer, svchost, ...) or its own parent found only itself. They exist for
    // listing and identity queries only: NtOpenProcess grants query rights (basic information, image name, session),
    // anything that would touch their memory or threads is STATUS_ACCESS_DENIED. Explorer is the exception: opened
    // to write into it or start a thread there (an injector into the shell), it becomes a real child process of the
    // guest (process_context::shell_process, NtOpenProcess).
    struct decoy_process
    {
        uint32_t pid;
        uint32_t parent_pid;
        bool interactive_session; // the user's session (the guest's own) rather than session 0
        uint32_t thread_count;
        std::u16string_view name;  // SYSTEM_PROCESS_INFORMATION ImageName
        std::u16string_view path;  // Win32 image path; empty for the kernel's own entries
    };

    // pids below the guest's own (4096), not the Steam stand-in (0x8B0), even like Windows pids.
    constexpr uint32_t decoy_explorer_pid = 3556;
    // The explorer thread that owns the shell's windows (Progman, Shell_TrayWnd): GetWindowThreadProcessId on them
    // answers explorer's pid and this thread, never the guest's own thread or 0. Not a guest thread id (thread ids are
    // allocated around it).
    constexpr uint32_t decoy_explorer_shell_thread_id = 3560;

    constexpr std::array<decoy_process, 22> decoy_processes{{
        {0, 0, false, 4, u"", u""},
        {4, 0, false, 8, u"System", u""},
        {108, 4, false, 4, u"Registry", u""},
        {392, 4, false, 2, u"smss.exe", u"C:\\Windows\\System32\\smss.exe"},
        {492, 480, false, 11, u"csrss.exe", u"C:\\Windows\\System32\\csrss.exe"},
        {568, 480, false, 2, u"wininit.exe", u"C:\\Windows\\System32\\wininit.exe"},
        {580, 560, true, 12, u"csrss.exe", u"C:\\Windows\\System32\\csrss.exe"},
        {664, 560, true, 5, u"winlogon.exe", u"C:\\Windows\\System32\\winlogon.exe"},
        {704, 568, false, 8, u"services.exe", u"C:\\Windows\\System32\\services.exe"},
        {724, 568, false, 9, u"lsass.exe", u"C:\\Windows\\System32\\lsass.exe"},
        {868, 704, false, 16, u"svchost.exe", u"C:\\Windows\\System32\\svchost.exe"},
        {972, 704, false, 11, u"svchost.exe", u"C:\\Windows\\System32\\svchost.exe"},
        {1012, 664, true, 18, u"dwm.exe", u"C:\\Windows\\System32\\dwm.exe"},
        {1132, 704, false, 20, u"svchost.exe", u"C:\\Windows\\System32\\svchost.exe"},
        {1444, 704, false, 9, u"svchost.exe", u"C:\\Windows\\System32\\svchost.exe"},
        {2936, 1444, true, 12, u"sihost.exe", u"C:\\Windows\\System32\\sihost.exe"},
        {3016, 704, true, 7, u"svchost.exe", u"C:\\Windows\\System32\\svchost.exe"},
        {3348, 1132, true, 9, u"taskhostw.exe", u"C:\\Windows\\System32\\taskhostw.exe"},
        {decoy_explorer_pid, 3532, true, 64, u"explorer.exe", u"C:\\Windows\\explorer.exe"},
        {3792, 868, true, 40, u"SearchHost.exe",
         u"C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\SearchHost.exe"},
        {3888, 868, true, 14, u"StartMenuExperienceHost.exe",
         u"C:\\Windows\\SystemApps\\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\\StartMenuExperienceHost.exe"},
        {4012, 868, true, 6, u"RuntimeBroker.exe", u"C:\\Windows\\System32\\RuntimeBroker.exe"},
    }};

    // Thread ids of the listed processes: far above the guest's own (which count up from 8 in steps of 4).
    constexpr uint64_t decoy_thread_id(const size_t process_index, const uint32_t thread_index)
    {
        return 0x40000 + process_index * 0x400 + static_cast<uint64_t>(thread_index) * 4;
    }

    // A listed process's creation and CPU times, as FILETIME values. The processes started with the system, one
    // millisecond apart in pid order, from the boot time the guest sees (system now minus its uptime), taken once per
    // process (`boot_time`, 0 until first used) so that every query of one process gives the same start.
    struct decoy_times
    {
        int64_t create;
        int64_t user;
        int64_t kernel;
    };

    inline decoy_times times_of_decoy(utils::clock& clock, int64_t& boot_time, const decoy_process& d)
    {
        if (boot_time == 0)
        {
            const auto boot = clock.system_now() - clock.steady_now().time_since_epoch();
            boot_time = std::chrono::duration_cast<std::chrono::nanoseconds>(boot.time_since_epoch()).count() / 100 +
                        WINDOWS_EPOCH_DIFFERENCE;
        }
        return {.create = boot_time + static_cast<int64_t>(d.pid) * 10'000,
                .user = static_cast<int64_t>(d.thread_count) * 1'560'000,
                .kernel = static_cast<int64_t>(d.thread_count) * 2'340'000};
    }

    constexpr uint32_t decoy_handle_base = 0x100;

    inline std::optional<size_t> find_decoy_process(const uint64_t pid)
    {
        for (size_t i = 1; i < decoy_processes.size(); ++i) // pid 0 cannot be opened
        {
            if (decoy_processes[i].pid == pid)
            {
                return i;
            }
        }
        return std::nullopt;
    }

    inline handle make_decoy_process_handle(const size_t index)
    {
        return make_pseudo_handle(decoy_handle_base + static_cast<uint32_t>(index), handle_types::process);
    }

    inline std::optional<size_t> decoy_process_from_handle(const handle h)
    {
        const auto value = h.value;
        if (!value.is_pseudo || value.type != handle_types::process || value.id < decoy_handle_base)
        {
            return std::nullopt;
        }
        const auto index = static_cast<size_t>(value.id - decoy_handle_base);
        if (index == 0 || index >= decoy_processes.size())
        {
            return std::nullopt;
        }
        return index;
    }

} // namespace sogen
