#include "../std_include.hpp"
#include <platform/ui_backend.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

// A UI backend without a screen that stands in for a cautious user. Unattended, a GUI program that shows a window and
// then waits for input (an installer page, a crypter stub's form, a dialog asking to continue) waits until the run ends.
// Once a visible top-level window has had no UI activity for a while, this backend moves the mouse over it and then,
// one step at a time, clicks a button whose label goes forward (Next, Install, OK, Yes, I agree, ...) or, failing that,
// the default push button, or presses Enter. It never clicks a button that cancels, closes or goes back, and it stops
// after a fixed number of steps. Sandboxes do the same with their "human" modules.
//
// It is chosen by create_default_ui_backend when SOGEN_AUTO_INPUT is set to a value other than 0. With
// SOGEN_AUTO_INPUT_LOG naming a file, it appends one JSON line per window it was told about (the first 64) and per step.

namespace sogen
{
    namespace
    {
        using steady = std::chrono::steady_clock;

        constexpr uint32_t k_wm_keydown = 0x0100;
        constexpr uint32_t k_wm_keyup = 0x0101;
        constexpr uint32_t k_wm_mousemove = 0x0200;
        constexpr uint32_t k_wm_lbuttondown = 0x0201;
        constexpr uint32_t k_wm_lbuttonup = 0x0202;
        constexpr uint64_t k_mk_lbutton = 0x0001;
        constexpr uint64_t k_vk_return = 0x0D;
        constexpr uint64_t k_return_scan = 0x1C;

        constexpr uint32_t k_bs_typemask = 0x0F;
        constexpr uint32_t k_bs_pushbutton = 0x0;
        constexpr uint32_t k_bs_defpushbutton = 0x1;
        constexpr uint32_t k_bs_checkbox = 0x2;
        constexpr uint32_t k_bs_autocheckbox = 0x3;
        constexpr uint32_t k_bs_radiobutton = 0x4;
        constexpr uint32_t k_bs_autoradiobutton = 0x9;

        // The window must have been quiet this long (no create, show, move, title or paint call) before a step, and
        // steps are this far apart: the program gets time to react to each one.
        constexpr auto k_quiet = std::chrono::milliseconds(2000);
        constexpr auto k_step_gap = std::chrono::milliseconds(1500);
        constexpr size_t k_max_steps = 16;
        constexpr size_t k_max_clicks_per_button = 2;
        constexpr size_t k_max_enters_per_window = 2;
        constexpr size_t k_max_logged_windows = 64;
        constexpr size_t k_max_logged_titles = 64;
        constexpr size_t k_max_logged_candidates = 8;

        // Dialog control ids (winuser.h): the buttons a dialog box uses to go on, and the ones that refuse.
        constexpr uint32_t k_idok = 1;
        constexpr uint32_t k_idcancel = 2;
        constexpr uint32_t k_idabort = 3;
        constexpr uint32_t k_idyes = 6;
        constexpr uint32_t k_idno = 7;
        constexpr uint32_t k_idclose = 8;

        struct tracked_window
        {
            hwnd parent{};
            int32_t x{}, y{}, width{}, height{};
            std::u16string class_name{};
            std::u16string title{};
            uint32_t style{};
            uint32_t control_id{};
            bool visible{};
            bool enabled{true};
            bool top_level{};
            uint64_t order{};
            size_t clicks{};
            size_t enters{};
            size_t moves{};
        };

        std::string to_utf8(const std::u16string_view text, const size_t max_chars)
        {
            std::string out{};
            size_t count = 0;
            for (size_t i = 0; i < text.size() && count < max_chars; ++i, ++count)
            {
                uint32_t c = text[i];
                if (c >= 0xD800 && c <= 0xDBFF && i + 1 < text.size() && text[i + 1] >= 0xDC00 && text[i + 1] <= 0xDFFF)
                {
                    c = 0x10000 + ((c - 0xD800) << 10) + (text[i + 1] - 0xDC00);
                    ++i;
                }
                if (c < 0x80)
                {
                    out.push_back(static_cast<char>(c));
                }
                else if (c < 0x800)
                {
                    out.push_back(static_cast<char>(0xC0 | (c >> 6)));
                    out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
                }
                else if (c < 0x10000)
                {
                    out.push_back(static_cast<char>(0xE0 | (c >> 12)));
                    out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
                }
                else
                {
                    out.push_back(static_cast<char>(0xF0 | (c >> 18)));
                    out.push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
                }
            }
            return out;
        }

        std::string json_string(const std::string_view text)
        {
            std::string out = "\"";
            for (const auto ch : text)
            {
                const auto c = static_cast<unsigned char>(ch);
                if (c == '"' || c == '\\')
                {
                    out.push_back('\\');
                    out.push_back(static_cast<char>(c));
                }
                else if (c < 0x20)
                {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                }
            }
            out.push_back('"');
            return out;
        }

        // The label as a user reads it: lower case, without the & accelerator marks, the trailing "..." or ">" of
        // "Next >", and surrounding blanks.
        std::string plain_label(const std::u16string_view title)
        {
            std::string out{};
            for (const auto ch : title)
            {
                if (ch == u'&')
                {
                    continue;
                }
                if (ch < 0x80)
                {
                    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
                }
                else
                {
                    out.push_back('?');
                }
            }
            const auto is_trim = [](const char c) { return c == ' ' || c == '.' || c == '>' || c == '<' || c == '\t' || c == '!'; };
            while (!out.empty() && is_trim(out.back()))
            {
                out.pop_back();
            }
            size_t start = 0;
            while (start < out.size() && is_trim(out[start]))
            {
                ++start;
            }
            return out.substr(start);
        }

        bool has_word(const std::string& label, const std::string_view word)
        {
            size_t pos = 0;
            while ((pos = label.find(word, pos)) != std::string::npos)
            {
                const auto before_ok = pos == 0 || !std::isalpha(static_cast<unsigned char>(label[pos - 1]));
                const auto end = pos + word.size();
                const auto after_ok = end >= label.size() || !std::isalpha(static_cast<unsigned char>(label[end]));
                if (before_ok && after_ok)
                {
                    return true;
                }
                pos = end;
            }
            return false;
        }

        // Labels that would end, undo or refuse what the program asks: never clicked.
        bool is_backward_label(const std::string& label)
        {
            for (const auto word : {"cancel", "close", "exit", "quit", "back", "no", "decline", "abort", "uninstall", "remove",
                                    "browse", "help", "do not", "don't", "don?t", "disagree", "reject", "deny", "later", "minimize"})
            {
                if (has_word(label, word))
                {
                    return true;
                }
            }
            return false;
        }

        bool is_forward_label(const std::string& label)
        {
            for (const auto word : {"next", "install", "ok", "yes", "accept", "agree", "continue", "run", "finish", "start",
                                    "open", "allow", "proceed", "confirm", "enable", "launch", "submit", "go", "retry",
                                    "update", "download", "view", "play", "show", "unlock", "verify"})
            {
                if (has_word(label, word))
                {
                    return true;
                }
            }
            return false;
        }

        bool is_button_class(const std::u16string_view class_name)
        {
            std::string lower{};
            for (const auto ch : class_name)
            {
                lower.push_back(ch < 0x80 ? static_cast<char>(std::tolower(static_cast<unsigned char>(ch))) : '?');
            }
            return lower.find("button") != std::string::npos || lower.find("btn") != std::string::npos;
        }

        uint64_t pack_point(const int32_t x, const int32_t y)
        {
            return (static_cast<uint64_t>(static_cast<uint16_t>(y)) << 16) | static_cast<uint16_t>(x);
        }

        class auto_input_ui_backend final : public ui_backend
        {
          public:
            auto_input_ui_backend()
            {
                if (const char* path = std::getenv("SOGEN_AUTO_INPUT_LOG"); path && *path)
                {
                    this->log_ = std::fopen(path, "a");
                }
                this->started_ = steady::now();
                this->last_activity_ = this->started_;
                this->last_step_ = this->started_;
            }

            ~auto_input_ui_backend() override
            {
                if (this->log_)
                {
                    std::fclose(this->log_);
                }
            }

            void set_event_sink(event_sink sink) override
            {
                const std::scoped_lock lock(this->mutex_);
                this->sink_ = std::move(sink);
            }

            void reset() override
            {
                const std::scoped_lock lock(this->mutex_);
                this->windows_.clear();
            }

            void create_window(const ui_window_desc& desc) override
            {
                const std::scoped_lock lock(this->mutex_);
                auto& w = this->windows_[desc.handle];
                w.parent = desc.top_level ? 0 : desc.parent;
                w.x = desc.rect.left;
                w.y = desc.rect.top;
                w.width = desc.rect.right - desc.rect.left;
                w.height = desc.rect.bottom - desc.rect.top;
                w.class_name = desc.class_name;
                w.title = desc.title;
                w.style = desc.style;
                w.control_id = desc.control_id;
                w.visible = desc.visible;
                w.enabled = desc.enabled;
                w.top_level = desc.top_level;
                w.order = ++this->order_;
                this->touch();
                if (this->logged_windows_ < k_max_logged_windows)
                {
                    ++this->logged_windows_;
                    this->write_log("\"event\":\"window\",\"hwnd\":" + std::to_string(desc.handle) +
                                    ",\"parent\":" + std::to_string(w.parent) + ",\"class\":" +
                                    json_string(to_utf8(desc.class_name, 64)) + ",\"title\":" + json_string(to_utf8(desc.title, 64)) +
                                    ",\"style\":" + std::to_string(desc.style) + ",\"id\":" + std::to_string(desc.control_id) +
                                    ",\"top\":" + (desc.top_level ? "true" : "false") +
                                    ",\"visible\":" + (desc.visible ? "true" : "false"));
                }
            }

            void destroy_window(const hwnd window) override
            {
                const std::scoped_lock lock(this->mutex_);
                this->windows_.erase(window);
                this->touch();
            }

            void set_window_relationship(const hwnd window, const hwnd parent, const hwnd /*owner*/, const bool top_level) override
            {
                const std::scoped_lock lock(this->mutex_);
                if (const auto it = this->windows_.find(window); it != this->windows_.end())
                {
                    it->second.parent = top_level ? 0 : parent;
                    it->second.top_level = top_level;
                }
                this->touch();
            }

            void set_window_rect(const hwnd window, const RECT& rect) override
            {
                const std::scoped_lock lock(this->mutex_);
                if (const auto it = this->windows_.find(window); it != this->windows_.end())
                {
                    it->second.x = rect.left;
                    it->second.y = rect.top;
                    it->second.width = rect.right - rect.left;
                    it->second.height = rect.bottom - rect.top;
                }
                this->touch();
            }

            void set_window_visible(const hwnd window, const bool visible, const bool /*activate*/) override
            {
                const std::scoped_lock lock(this->mutex_);
                if (const auto it = this->windows_.find(window); it != this->windows_.end())
                {
                    if (visible && !it->second.visible)
                    {
                        it->second.order = ++this->order_;
                    }
                    it->second.visible = visible;
                }
                this->touch();
            }

            void set_window_enabled(const hwnd window, const bool enabled) override
            {
                const std::scoped_lock lock(this->mutex_);
                if (const auto it = this->windows_.find(window); it != this->windows_.end())
                {
                    it->second.enabled = enabled;
                }
                this->touch();
            }

            void set_window_title(const hwnd window, const std::u16string_view title) override
            {
                const std::scoped_lock lock(this->mutex_);
                if (const auto it = this->windows_.find(window); it != this->windows_.end())
                {
                    it->second.title = std::u16string{title};
                    if (this->logged_titles_ < k_max_logged_titles)
                    {
                        ++this->logged_titles_;
                        this->write_log("\"event\":\"title\",\"hwnd\":" + std::to_string(window) + ",\"title\":" +
                                        json_string(to_utf8(title, 64)));
                    }
                }
                this->touch();
            }

            void invalidate(const hwnd /*window*/, const std::optional<RECT>& /*rect*/) override
            {
                const std::scoped_lock lock(this->mutex_);
                this->touch();
            }

            void present_surface(const hwnd /*window*/, const ui_surface_desc& /*surface*/) override
            {
                const std::scoped_lock lock(this->mutex_);
                this->touch();
            }

            void pump_events() override
            {
                std::vector<ui_event> events{};
                event_sink sink{};
                {
                    const std::scoped_lock lock(this->mutex_);
                    if (!this->sink_ || this->steps_ >= k_max_steps)
                    {
                        return;
                    }
                    const auto now = steady::now();
                    if (now - this->last_activity_ < k_quiet || now - this->last_step_ < k_step_gap)
                    {
                        return;
                    }
                    events = this->next_step(now);
                    if (events.empty())
                    {
                        return;
                    }
                    this->last_step_ = now;
                    ++this->steps_;
                    sink = this->sink_;
                }

                // The sink takes the emulator's kernel lock, which the emulator holds while it calls into this backend.
                for (const auto& event : events)
                {
                    sink(event);
                }
            }

          private:
            std::mutex mutex_{};
            event_sink sink_{};
            std::unordered_map<hwnd, tracked_window> windows_{};
            steady::time_point started_{};
            steady::time_point last_activity_{};
            steady::time_point last_step_{};
            uint64_t order_{};
            size_t steps_{};
            size_t logged_windows_{};
            size_t logged_titles_{};
            FILE* log_{};

            void touch()
            {
                this->last_activity_ = steady::now();
            }

            void write_log(const std::string& body)
            {
                if (!this->log_)
                {
                    return;
                }
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - this->started_).count();
                std::fprintf(this->log_, "{\"t_ms\":%lld,%s}\n", static_cast<long long>(ms), body.c_str());
                std::fflush(this->log_);
            }

            bool shown(const hwnd handle) const
            {
                auto current = handle;
                for (size_t guard = 0; current != 0 && guard < 32; ++guard)
                {
                    const auto it = this->windows_.find(current);
                    if (it == this->windows_.end() || !it->second.visible || !it->second.enabled)
                    {
                        return false;
                    }
                    if (it->second.top_level)
                    {
                        return true;
                    }
                    current = it->second.parent;
                }
                return false;
            }

            // The window's position in the client area of its top-level window, and that top-level window. Child
            // positions are relative to their parent's client area; frames of nested children are not counted.
            std::optional<std::pair<hwnd, std::pair<int32_t, int32_t>>> in_top_level(const hwnd handle) const
            {
                int32_t x = 0;
                int32_t y = 0;
                auto current = handle;
                for (size_t guard = 0; current != 0 && guard < 32; ++guard)
                {
                    const auto it = this->windows_.find(current);
                    if (it == this->windows_.end())
                    {
                        return std::nullopt;
                    }
                    if (it->second.top_level)
                    {
                        return std::pair{current, std::pair{x, y}};
                    }
                    x += it->second.x;
                    y += it->second.y;
                    current = it->second.parent;
                }
                return std::nullopt;
            }

            bool is_descendant(const hwnd handle, const hwnd top) const
            {
                const auto where = this->in_top_level(handle);
                return where && where->first == top && handle != top;
            }

            int button_score(const hwnd handle, const tracked_window& w) const
            {
                if ((!is_button_class(w.class_name) && !is_choice(w)) || w.width <= 0 || w.height <= 0 || !this->shown(handle))
                {
                    return 0;
                }
                const auto label = plain_label(w.title);
                if (is_backward_label(label))
                {
                    return 0;
                }
                const auto builtin = w.class_name == u"Button";
                if (w.control_id == k_idcancel || w.control_id == k_idabort || w.control_id == k_idno || w.control_id == k_idclose)
                {
                    return 0;
                }
                const auto type = w.style & k_bs_typemask;
                if (is_choice(w))
                {
                    // "I accept the agreement" style choices: picked before the button that goes on.
                    return (has_word(label, "accept") || has_word(label, "agree")) ? 5 : 0;
                }
                if (builtin && type != k_bs_pushbutton && type != k_bs_defpushbutton)
                {
                    return 0;
                }
                if (is_forward_label(label))
                {
                    return (builtin && type == k_bs_defpushbutton) ? 4 : 3;
                }
                // A dialog's OK or Yes button (an installer's "Next" is IDOK too) goes on even with a label not listed.
                if ((builtin && type == k_bs_defpushbutton) || w.control_id == k_idok || w.control_id == k_idyes)
                {
                    return 2;
                }
                return 0;
            }

            // A checkbox or radio button: the builtin Button class and its superclasses (WinForms
            // WindowsForms10.BUTTON.app.*, Delphi TButton...) by style, and classes named for it (Inno TNewCheckBox,
            // TNewRadioButton) whatever their style. A style changed after creation (BM_SETSTYLE) is not seen.
            static bool is_choice(const tracked_window& w)
            {
                std::string lower{};
                for (const auto ch : w.class_name)
                {
                    lower.push_back(ch < 0x80 ? static_cast<char>(std::tolower(static_cast<unsigned char>(ch))) : '?');
                }
                if (lower.find("checkbox") != std::string::npos || lower.find("radio") != std::string::npos)
                {
                    return true;
                }
                const auto type = w.style & k_bs_typemask;
                return is_button_class(w.class_name) && (type == k_bs_checkbox || type == k_bs_autocheckbox ||
                                                         type == k_bs_radiobutton || type == k_bs_autoradiobutton);
            }

            // Enter presses the dialog's default button: not when that one cancels, closes or says no (a Yes/No box with
            // MB_DEFBUTTON2). The style is the one the button was created with.
            bool default_goes_back(const hwnd top) const
            {
                for (const auto& [handle, w] : this->windows_)
                {
                    if (!is_button_class(w.class_name) || (w.style & k_bs_typemask) != k_bs_defpushbutton ||
                        !this->is_descendant(handle, top))
                    {
                        continue;
                    }
                    if (is_backward_label(plain_label(w.title)) || w.control_id == k_idcancel || w.control_id == k_idabort ||
                        w.control_id == k_idno || w.control_id == k_idclose)
                    {
                        return true;
                    }
                }
                return false;
            }

            static ui_event pointer(const hwnd top, const uint32_t message, const uint64_t w_param, const int32_t x, const int32_t y)
            {
                return ui_event{.window = top, .message = message, .wParam = w_param, .lParam = pack_point(x, y)};
            }

            std::vector<ui_event> next_step(const steady::time_point /*now*/)
            {
                // The most recently shown visible, enabled top-level window with a size.
                hwnd top{};
                const tracked_window* top_window{};
                for (const auto& [handle, w] : this->windows_)
                {
                    if (w.top_level && w.visible && w.enabled && w.width > 0 && w.height > 0 && (!top_window || w.order > top_window->order))
                    {
                        top = handle;
                        top_window = &w;
                    }
                }
                if (!top_window)
                {
                    return {};
                }
                auto& tw = this->windows_[top];

                // The first step over a window only moves the mouse across it: some programs wait for that alone.
                if (tw.moves == 0)
                {
                    ++tw.moves;
                    const auto w = std::max(tw.width, 2);
                    const auto h = std::max(tw.height, 2);
                    this->write_log("\"event\":\"move\",\"hwnd\":" + std::to_string(top));
                    return {pointer(top, k_wm_mousemove, 0, w / 3, h / 3), pointer(top, k_wm_mousemove, 0, w / 2, h / 2),
                            pointer(top, k_wm_mousemove, 0, (2 * w) / 3, (2 * h) / 3)};
                }

                hwnd best{};
                int best_score = 0;
                for (const auto& [handle, w] : this->windows_)
                {
                    if (w.clicks >= (is_choice(w) ? size_t{1} : k_max_clicks_per_button) || !this->is_descendant(handle, top))
                    {
                        continue; // a checkbox clicked twice would be unticked again
                    }
                    const auto score = this->button_score(handle, w);
                    if (score > best_score || (score == best_score && score > 0 && w.order < this->windows_.at(best).order))
                    {
                        best = handle;
                        best_score = score;
                    }
                }

                if (best_score > 0)
                {
                    auto& bw = this->windows_[best];
                    const auto where = this->in_top_level(best);
                    if (where)
                    {
                        ++bw.clicks;
                        const auto cx = where->second.first + bw.width / 2;
                        const auto cy = where->second.second + bw.height / 2;
                        this->write_log("\"event\":\"click\",\"hwnd\":" + std::to_string(best) + ",\"class\":" +
                                        json_string(to_utf8(bw.class_name, 64)) + ",\"title\":" + json_string(to_utf8(bw.title, 64)) +
                                        ",\"score\":" + std::to_string(best_score));
                        return {pointer(top, k_wm_mousemove, 0, cx, cy), pointer(top, k_wm_lbuttondown, k_mk_lbutton, cx, cy),
                                pointer(top, k_wm_lbuttonup, 0, cx, cy)};
                    }
                }

                if (tw.enters < k_max_enters_per_window && !this->default_goes_back(top))
                {
                    ++tw.enters;
                    // Why no button was clicked: the first buttons under the window, as this backend sees them.
                    std::string candidates{};
                    size_t listed = 0;
                    for (const auto& [handle, w] : this->windows_)
                    {
                        if (listed >= k_max_logged_candidates || !is_button_class(w.class_name) || !this->is_descendant(handle, top))
                        {
                            continue;
                        }
                        ++listed;
                        candidates += std::string(candidates.empty() ? "" : ",") + "{\"title\":" + json_string(to_utf8(w.title, 32)) +
                                      ",\"id\":" + std::to_string(w.control_id) + ",\"style\":" + std::to_string(w.style) +
                                      ",\"shown\":" + (this->shown(handle) ? "true" : "false") + ",\"clicks\":" +
                                      std::to_string(w.clicks) + "}";
                    }
                    this->write_log("\"event\":\"enter\",\"hwnd\":" + std::to_string(top) + ",\"buttons\":[" + candidates + "]");
                    return {ui_event{.window = top, .message = k_wm_keydown, .wParam = k_vk_return, .lParam = 1 | (k_return_scan << 16)},
                            ui_event{.window = top,
                                     .message = k_wm_keyup,
                                     .wParam = k_vk_return,
                                     .lParam = 1 | (k_return_scan << 16) | (1ull << 30) | (1ull << 31)}};
                }

                return {};
            }
        };
    }

    std::unique_ptr<ui_backend> create_auto_input_ui_backend()
    {
        return std::make_unique<auto_input_ui_backend>();
    }
}
