/* Loading and unloading dll_plug.dll: failing DllMain, reference counts,
   reload, a thread that frees its own DLL, data-file mappings. */
#include <windows.h>
#include <stdio.h>
typedef int (*addfn)(int, int);
typedef int (*cntfn)(void);
static const char *loaded(void) { return GetModuleHandleA("dll_plug.dll") ? "loaded" : "not loaded"; }
static int run(HMODULE h) {
    addfn add = (addfn)GetProcAddress(h, "plug_add");
    int s = 0;
    for (int i = 0; i < 200000; i++) s = add(i, 1);
    return s;
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    SetEnvironmentVariableA("PLUG_FAIL", "1");
    for (int i = 0; i < 2; i++) {
        HMODULE h = LoadLibraryA("dll_plug.dll");
        printf("failing load: %d error %lu, %s\n", h != NULL, GetLastError(), loaded());
    }
    SetEnvironmentVariableA("PLUG_FAIL", NULL);
    for (int i = 0; i < 3; i++) {
        HMODULE h = LoadLibraryA("dll_plug.dll"), h2 = LoadLibraryA("dll_plug.dll");
        printf("load %d: same %d, add %d", i, h == h2, run(h));
        printf(", tcount %d", ((cntfn)GetProcAddress(h, "plug_tcount"))());
        printf(", free %d, %s", FreeLibrary(h), loaded());
        printf("\n");
        printf("free %d\n", FreeLibrary(h));
        BOOL again = FreeLibrary(h);
        printf("%s, free again %d error %lu\n", loaded(), again, GetLastError());
    }
    HMODULE h = LoadLibraryA("dll_plug.dll");
    HANDLE t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)GetProcAddress(h, "plug_thread"), h, 0, NULL);
    DWORD code = 0;
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    printf("thread %lu, %s\n", code, loaded());
    HMODULE d = LoadLibraryExA("dll_plug.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    printf("data file %d, %s", d != NULL, loaded());
    printf(", free %d\n", FreeLibrary(d));
    h = LoadLibraryA("dll_plug.dll");
    printf("end, %s\n", loaded());
    return 0;
}
