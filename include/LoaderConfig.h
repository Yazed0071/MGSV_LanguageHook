#pragma once

// All variants use the same mod code. Only the host loader's export surface differs.
// Keep the normal project build compatible with the existing dinput8/plugin DLL.
#ifndef VRL_LOADER_KIND
#define VRL_LOADER_KIND 0
#endif

#if VRL_LOADER_KIND < 0 || VRL_LOADER_KIND > 3
#error VRL_LOADER_KIND must be 0 (dinput8), 1 (xinput1_3), 2 (ASI), or 3 (plugin DLL).
#endif

#define VRL_ENABLE_DINPUT8_PROXY (VRL_LOADER_KIND == 0)
#define VRL_ENABLE_XINPUT13_PROXY (VRL_LOADER_KIND == 1)

#ifndef VRL_ENABLE_AUTO_INIT_THREAD
#define VRL_ENABLE_AUTO_INIT_THREAD 1
#endif

#ifndef VRL_PROXY_ONLY_IF_NAMED_DINPUT8
#define VRL_PROXY_ONLY_IF_NAMED_DINPUT8 1
#endif
