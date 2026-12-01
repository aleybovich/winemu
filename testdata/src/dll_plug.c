/* The plugin of c/dll_unload.c: DllMain fails while PLUG_FAIL is set. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static int attached;
static __thread int tcount = 5;
static void bye(void) { printf("  plug atexit\n"); fflush(stdout); }
__declspec(dllexport) int plug_add(int a, int b) { tcount++; return a + b + attached * 1000; }
__declspec(dllexport) int plug_tcount(void) { return tcount; }
__declspec(dllexport) DWORD WINAPI plug_thread(void *h) {
    tcount += 10;
    Sleep(20);
    FreeLibraryAndExitThread((HMODULE)h, (DWORD)tcount);
    return 0;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    if (reason == DLL_PROCESS_ATTACH) {
        char v[8];
        attached = 1;
        printf("  plug attach\n");
        atexit(bye);
        if (GetEnvironmentVariableA("PLUG_FAIL", v, sizeof v)) { fflush(stdout); return FALSE; }
    }
    if (reason == DLL_PROCESS_DETACH) printf("  plug detach%s\n", r ? " at exit" : "");
    fflush(stdout);
    return TRUE;
}
