// Console input as C programs use it; the first argument selects the part.
#include <conio.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static volatile LONG ticks;
static HANDLE stop;

static DWORD WINAPI ticker(void *p) {
	while (WaitForSingleObject(stop, 10) == WAIT_TIMEOUT)
		InterlockedIncrement(&ticks);
	return 0;
}

static BOOL WINAPI first(DWORD ev) {
	printf("first %lu\n", ev);
	fflush(stdout);
	return FALSE;
}

static BOOL WINAPI second(DWORD ev) {
	printf("second %lu\n", ev);
	fflush(stdout);
	SetEvent(stop);
	return TRUE;
}

static void on_signal(int sig) {
	printf("signal %d\n", sig);
	fflush(stdout);
	SetEvent(stop);
}

static void workers(int n) {
	while (n--)
		CloseHandle(CreateThread(NULL, 0, ticker, NULL, 0, NULL));
}

int main(int argc, char **argv) {
	HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
	const char *part = argv[1];
	DWORD mode, n;
	setvbuf(stdout, NULL, _IONBF, 0);
	stop = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!strcmp(part, "handlers")) { // a server: several threads, two handlers
		workers(3);
		SetConsoleCtrlHandler(second, TRUE);
		SetConsoleCtrlHandler(first, TRUE);
		Sleep(100);
		printf("ready\n");
		WaitForSingleObject(stop, INFINITE);
		Sleep(50);
		printf("stopped, ticks %d\n", ticks > 0);
		return 5;
	}
	if (!strcmp(part, "signal")) {
		workers(1);
		signal(SIGINT, on_signal);
		signal(SIGBREAK, on_signal);
		printf("ready\n");
		WaitForSingleObject(stop, INFINITE);
		Sleep(50);
		return 6;
	}
	if (!strcmp(part, "none")) { // a server without handlers
		workers(3);
		printf("ready\n");
		WaitForSingleObject(CreateEvent(NULL, TRUE, FALSE, NULL), INFINITE);
		return 1;
	}
	if (!strcmp(part, "busy")) { // never at rest, and no handler
		volatile unsigned long long x = 0;
		printf("ready\n");
		for (;;)
			x++;
	}
	if (!strcmp(part, "slow")) { // a handler that does not return
		extern BOOL WINAPI slow_handler(DWORD);
		SetConsoleCtrlHandler(slow_handler, TRUE);
		printf("ready\n");
		Sleep(INFINITE);
	}
	if (!strcmp(part, "deny")) { // a handler that handles everything
		extern BOOL WINAPI deny_handler(DWORD);
		SetConsoleCtrlHandler(deny_handler, TRUE);
		printf("ready\n");
		Sleep(INFINITE);
	}
	if (!strcmp(part, "system")) { // the shell waits for a program that handles Ctrl+C
		char exe[MAX_PATH], cmd[MAX_PATH + 32];
		signal(SIGINT, SIG_IGN);
		GetModuleFileNameA(NULL, exe, sizeof exe);
		snprintf(cmd, sizeof cmd, "%s handlers", exe);
		printf("system %d\n", system(cmd));
		return 8;
	}
	if (!strcmp(part, "ignore")) {
		SetConsoleCtrlHandler(NULL, TRUE);
		printf("ready\n");
		Sleep(700);
		printf("done\n");
		return 7;
	}
	if (!strcmp(part, "keys")) { // input records until q
		SetConsoleMode(in, ENABLE_PROCESSED_INPUT | ENABLE_WINDOW_INPUT);
		printf("ready\n");
		for (;;) {
			INPUT_RECORD r;
			if (!ReadConsoleInputW(in, &r, 1, &n) || n != 1)
				return 2;
			if (r.EventType == WINDOW_BUFFER_SIZE_EVENT)
				printf("size %dx%d\n", r.Event.WindowBufferSizeEvent.dwSize.X, r.Event.WindowBufferSizeEvent.dwSize.Y);
			if (r.EventType != KEY_EVENT || !r.Event.KeyEvent.bKeyDown)
				continue;
			printf("key %02x %02x %04x %lx\n", r.Event.KeyEvent.wVirtualKeyCode, r.Event.KeyEvent.wVirtualScanCode,
				r.Event.KeyEvent.uChar.UnicodeChar, r.Event.KeyEvent.dwControlKeyState);
			if (r.Event.KeyEvent.uChar.UnicodeChar == 'q')
				break;
		}
		return 0;
	}
	if (!strcmp(part, "getch")) { // codes until q
		int c;
		printf("ready\n");
		while (!_kbhit())
			Sleep(5);
		while ((c = _getch()) != 'q')
			printf("%x ", c);
		printf("\n");
		return 0;
	}
	if (!strcmp(part, "rawc")) { // without processed input Ctrl+C is a key
		GetConsoleMode(in, &mode);
		SetConsoleMode(in, 0);
		printf("ready\n");
		printf("read %x\n", getchar());
		SetConsoleMode(in, mode);
		printf("ready\n");
		Sleep(10000);
		return 1;
	}
	if (!strcmp(part, "lines")) { // lines while another thread runs; Ctrl+C ends a read
		wchar_t w[64];
		workers(1);
		extern BOOL WINAPI deny_handler(DWORD);
		SetConsoleCtrlHandler(deny_handler, TRUE);
		printf("ready\n");
		for (int i = 0; i < 3; i++) {
			LONG t0 = ticks;
			SetLastError(0);
			BOOL ok = ReadConsoleW(in, w, 63, &n, NULL);
			DWORD err = GetLastError();
			w[n] = 0;
			while (n && w[n - 1] < ' ')
				w[--n] = 0;
			printf("read %d [%ls] err %lu ticks %d\n", ok, w, err, ticks - t0 >= 3);
		}
		return 0;
	}
	if (!strcmp(part, "peek")) { // leaves what it has only peeked at
		INPUT_RECORD r[16];
		DWORD want = atoi(argv[2]);
		printf("ready\n");
		do {
			Sleep(10);
			PeekConsoleInputW(in, r, 16, &n);
		} while (n < want);
		ReadConsoleInputW(in, r, 2, &n);
		printf("consumed %c\n", r[0].Event.KeyEvent.uChar.AsciiChar);
		if (argc > 3) { // a child reads the rest as a line
			char exe[MAX_PATH], cmd[] = "con_input line";
			STARTUPINFOA si = {sizeof si};
			PROCESS_INFORMATION pi;
			GetModuleFileNameA(NULL, exe, sizeof exe);
			if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
				return 3;
			WaitForSingleObject(pi.hProcess, INFINITE);
		}
		return 0;
	}
	if (!strcmp(part, "line")) {
		char b[64] = "";
		printf("child\n");
		fgets(b, sizeof b, stdin);
		printf("line [%s]\n", strtok(b, "\r\n"));
		return 0;
	}
	return 9;
}

BOOL WINAPI slow_handler(DWORD ev) {
	printf("slow %lu\n", ev);
	Sleep(INFINITE);
	return TRUE;
}

BOOL WINAPI deny_handler(DWORD ev) {
	printf("deny %lu\n", ev);
	return TRUE;
}
