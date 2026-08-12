#include <windows.h>

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    MessageBoxW(nullptr, L"Clean MSVC control", L"FridaScope", MB_OK | MB_ICONINFORMATION);
    return 0;
}
