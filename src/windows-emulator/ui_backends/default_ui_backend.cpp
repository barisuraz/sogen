#include "../std_include.hpp"
#include <platform/ui_backend.hpp>

namespace sogen
{
    std::unique_ptr<ui_backend> create_default_ui_backend()
    {
        // An unattended run (no screen) may ask for a backend that stands in for a user: auto_input_ui_backend.cpp.
        if (const char* auto_input = std::getenv("SOGEN_AUTO_INPUT"); auto_input && *auto_input && std::string_view{auto_input} != "0")
        {
            return create_auto_input_ui_backend();
        }

#ifdef OS_EMSCRIPTEN
        return create_web_ui_backend();
#elif defined(SOGEN_HAS_SDL3)
        return create_sdl_ui_backend();
#else
        return std::make_unique<null_ui_backend>();
#endif
    }
}
