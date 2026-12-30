#include "pch.h"
#include "LoaderConfig.h"

#if VRL_ENABLE_XINPUT13_PROXY

#include <Xinput.h>
#include <cwchar>
#include "XInput13Proxy.h"
#include "log.h"

extern "C" DWORD WINAPI ProxyXInputGetState(DWORD user, XINPUT_STATE* state);

// MGSV imports XInputGetState by ordinal 2. Preserve the complete XInput 1.3
// export map, including its four ordinal-only functions.
#pragma comment(linker, "/EXPORT:DllMain=ProxyXInputDllMain,@1,PRIVATE")
#pragma comment(linker, "/EXPORT:XInputGetState=ProxyXInputGetState,@2")
#pragma comment(linker, "/EXPORT:XInputSetState=ProxyXInputSetState,@3")
#pragma comment(linker, "/EXPORT:XInputGetCapabilities=ProxyXInputGetCapabilities,@4")
#pragma comment(linker, "/EXPORT:XInputEnable=ProxyXInputEnable,@5")
#pragma comment(linker, "/EXPORT:XInputGetDSoundAudioDeviceGuids=ProxyXInputGetDSoundAudioDeviceGuids,@6")
#pragma comment(linker, "/EXPORT:XInputGetBatteryInformation=ProxyXInputGetBatteryInformation,@7")
#pragma comment(linker, "/EXPORT:XInputGetKeystroke=ProxyXInputGetKeystroke,@8")
#pragma comment(linker, "/EXPORT:ProxyXInputGetStateEx,@100,NONAME")
#pragma comment(linker, "/EXPORT:ProxyXInputWaitForGuideButton,@101,NONAME")
#pragma comment(linker, "/EXPORT:ProxyXInputCancelGuideButtonWait,@102,NONAME")
#pragma comment(linker, "/EXPORT:ProxyXInputPowerOffController,@103,NONAME")

namespace
{
    using DllMain_t = BOOL(WINAPI*)(HINSTANCE, DWORD, LPVOID);
    using GetState_t = DWORD(WINAPI*)(DWORD, XINPUT_STATE*);
    using SetState_t = DWORD(WINAPI*)(DWORD, XINPUT_VIBRATION*);
    using GetCapabilities_t = DWORD(WINAPI*)(DWORD, DWORD, XINPUT_CAPABILITIES*);
    using Enable_t = void(WINAPI*)(BOOL);
    using GetAudioGuids_t = DWORD(WINAPI*)(DWORD, GUID*, GUID*);
    using GetBattery_t = DWORD(WINAPI*)(DWORD, BYTE, XINPUT_BATTERY_INFORMATION*);
    using GetKeystroke_t = DWORD(WINAPI*)(DWORD, DWORD, XINPUT_KEYSTROKE*);
    // Undocumented 1.3 signatures: DsHidMini's XInputBridge and Durazno agree.
    // Local xinput1_3.dll ordinal 101 also preserves the second argument as EDX.
    // https://github.com/nefarius/DsHidMini/blob/master/XInputBridge/XInputBridge.cpp
    // https://github.com/KrossX/Durazno/blob/master/durazno/durazno.h
    using WaitForGuide_t = DWORD(WINAPI*)(DWORD, DWORD, void*);
    using UserIndex_t = DWORD(WINAPI*)(DWORD);

    struct Exports
    {
        DllMain_t dllMain = nullptr;
        GetState_t getState = nullptr;
        SetState_t setState = nullptr;
        GetCapabilities_t getCapabilities = nullptr;
        Enable_t enable = nullptr;
        GetAudioGuids_t getAudioGuids = nullptr;
        GetBattery_t getBattery = nullptr;
        GetKeystroke_t getKeystroke = nullptr;
        GetState_t getStateEx = nullptr;
        WaitForGuide_t waitForGuide = nullptr;
        UserIndex_t cancelGuideWait = nullptr;
        UserIndex_t powerOff = nullptr;
    };

    HMODULE gRealXInput13 = nullptr;
    Exports gReal;

    template<typename T>
    T FindOrdinal(HMODULE module, WORD ordinal)
    {
        return reinterpret_cast<T>(GetProcAddress(module, MAKEINTRESOURCEA(ordinal)));
    }
}

bool LoadRealXInput13()
{
    if (gRealXInput13)
        return true;

    wchar_t path[MAX_PATH] = {};
    const UINT length = GetSystemDirectoryW(path, _countof(path));
    if (!length || length >= _countof(path) || wcscat_s(path, L"\\xinput1_3.dll") != 0)
    {
        Log("[DLL] Failed to build the system xinput1_3.dll path.\n");
        return false;
    }

    HMODULE module = LoadLibraryW(path);
    if (!module)
    {
        Log("[DLL] Failed to load system xinput1_3.dll (error %lu).\n", GetLastError());
        return false;
    }

    Exports found;
    found.dllMain = FindOrdinal<DllMain_t>(module, 1);
    found.getState = FindOrdinal<GetState_t>(module, 2);
    found.setState = FindOrdinal<SetState_t>(module, 3);
    found.getCapabilities = FindOrdinal<GetCapabilities_t>(module, 4);
    found.enable = FindOrdinal<Enable_t>(module, 5);
    found.getAudioGuids = FindOrdinal<GetAudioGuids_t>(module, 6);
    found.getBattery = FindOrdinal<GetBattery_t>(module, 7);
    found.getKeystroke = FindOrdinal<GetKeystroke_t>(module, 8);
    found.getStateEx = FindOrdinal<GetState_t>(module, 100);
    found.waitForGuide = FindOrdinal<WaitForGuide_t>(module, 101);
    found.cancelGuideWait = FindOrdinal<UserIndex_t>(module, 102);
    found.powerOff = FindOrdinal<UserIndex_t>(module, 103);
    if (found.getState == &ProxyXInputGetState)
    {
        Log("[DLL] System xinput1_3.dll resolved to this proxy; refusing recursive forwarding.\n");
        FreeLibrary(module);
        return false;
    }
    if (!found.dllMain || !found.getState || !found.setState || !found.getCapabilities || !found.enable ||
        !found.getAudioGuids || !found.getBattery || !found.getKeystroke || !found.getStateEx)
    {
        Log("[DLL] System xinput1_3.dll is missing a required export.\n");
        FreeLibrary(module);
        return false;
    }

    // Wine/Proton provides ordinals 1-8 and 100, but not 101-103. Keep those
    // optional APIs available in our export map and forward them when supported.
    // https://github.com/ValveSoftware/wine/blob/proton_10.0/dlls/xinput1_3/xinput1_3.spec
    if (!found.waitForGuide || !found.cancelGuideWait || !found.powerOff)
        Log("[DLL] System xinput1_3.dll omits optional exports; unsupported calls return ERROR_NOT_SUPPORTED.\n");

    gReal = found;
    gRealXInput13 = module;
    Log("[DLL] System xinput1_3.dll loaded; named and ordinal exports are ready.\n");
    return true;
}

void FreeRealXInput13()
{
    HMODULE module = gRealXInput13;
    gRealXInput13 = nullptr;
    gReal = {};
    if (module)
        FreeLibrary(module);
}

extern "C" BOOL WINAPI ProxyXInputDllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    return gReal.dllMain ? gReal.dllMain(instance, reason, reserved) : FALSE;
}

extern "C" DWORD WINAPI ProxyXInputGetState(DWORD user, XINPUT_STATE* state)
{
    return gReal.getState ? gReal.getState(user, state) : ERROR_DLL_INIT_FAILED;
}

extern "C" DWORD WINAPI ProxyXInputSetState(DWORD user, XINPUT_VIBRATION* vibration)
{
    return gReal.setState ? gReal.setState(user, vibration) : ERROR_DLL_INIT_FAILED;
}

extern "C" DWORD WINAPI ProxyXInputGetCapabilities(DWORD user, DWORD flags, XINPUT_CAPABILITIES* capabilities)
{
    return gReal.getCapabilities ? gReal.getCapabilities(user, flags, capabilities) : ERROR_DLL_INIT_FAILED;
}

extern "C" void WINAPI ProxyXInputEnable(BOOL enable)
{
    if (gReal.enable)
        gReal.enable(enable);
}

extern "C" DWORD WINAPI ProxyXInputGetDSoundAudioDeviceGuids(DWORD user, GUID* render, GUID* capture)
{
    return gReal.getAudioGuids ? gReal.getAudioGuids(user, render, capture) : ERROR_DLL_INIT_FAILED;
}

extern "C" DWORD WINAPI ProxyXInputGetBatteryInformation(DWORD user, BYTE device, XINPUT_BATTERY_INFORMATION* battery)
{
    return gReal.getBattery ? gReal.getBattery(user, device, battery) : ERROR_DLL_INIT_FAILED;
}

extern "C" DWORD WINAPI ProxyXInputGetKeystroke(DWORD user, DWORD reserved, XINPUT_KEYSTROKE* keystroke)
{
    return gReal.getKeystroke ? gReal.getKeystroke(user, reserved, keystroke) : ERROR_DLL_INIT_FAILED;
}

extern "C" DWORD WINAPI ProxyXInputGetStateEx(DWORD user, XINPUT_STATE* state)
{
    return gReal.getStateEx ? gReal.getStateEx(user, state) : ERROR_DLL_INIT_FAILED;
}

extern "C" DWORD WINAPI ProxyXInputWaitForGuideButton(DWORD user, DWORD flags, void* state)
{
    return gReal.waitForGuide ? gReal.waitForGuide(user, flags, state) :
        (gRealXInput13 ? ERROR_NOT_SUPPORTED : ERROR_DLL_INIT_FAILED);
}

extern "C" DWORD WINAPI ProxyXInputCancelGuideButtonWait(DWORD user)
{
    return gReal.cancelGuideWait ? gReal.cancelGuideWait(user) :
        (gRealXInput13 ? ERROR_NOT_SUPPORTED : ERROR_DLL_INIT_FAILED);
}

extern "C" DWORD WINAPI ProxyXInputPowerOffController(DWORD user)
{
    return gReal.powerOff ? gReal.powerOff(user) :
        (gRealXInput13 ? ERROR_NOT_SUPPORTED : ERROR_DLL_INIT_FAILED);
}

#endif
