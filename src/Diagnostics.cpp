#include "pch.h"
#include <Windows.h>
#include <atomic>
#include <cstring>

namespace
{
    constexpr char SETTINGS_FILE[] = "MGSV_ExtendedLanguage.ini";
    constexpr char SETTINGS_SECTION[] = "Debug";
#ifdef _DEBUG
    constexpr char SETTINGS_KEY[] = "Diagnostics";
#else
    // Release stays quiet by default; allow an explicit live troubleshooting run.
    constexpr char SETTINGS_KEY[] = "ReleaseDiagnostics";
#endif

    std::atomic<int> gDiagnostics{ -1 };

    int ReadSetting()
    {
        char path[MAX_PATH] = {};
        if (!GetModuleFileNameA(nullptr, path, MAX_PATH))
            return 0;
        char* slash = strrchr(path, '\\');
        if (!slash)
            return 0;
        slash[1] = '\0';
        if (strcat_s(path, SETTINGS_FILE) != 0)
            return 0;
        return GetPrivateProfileIntA(SETTINGS_SECTION, SETTINGS_KEY, 0, path) != 0 ? 1 : 0;
    }
}

bool RL_DiagnosticsEnabled()
{
    int value = gDiagnostics.load(std::memory_order_relaxed);
    if (value < 0)
    {
        value = ReadSetting();
        gDiagnostics.store(value, std::memory_order_relaxed);
    }
    return value != 0;
}
