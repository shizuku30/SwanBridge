#include <windows.h>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Storage.h>
#include <filesystem>

using namespace winrt;

int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    try
    {
        init_apartment();
        const auto package = Windows::ApplicationModel::Package::Current();
        const std::filesystem::path location(package.InstalledLocation().Path().c_str());
        const auto script = location / L"ManageProfiles.ps1";
        const auto state = Windows::Storage::ApplicationData::Current().LocalFolder().Path();
        wchar_t system[MAX_PATH];
        const auto length = GetSystemDirectoryW(system, ARRAYSIZE(system));
        if (!length || length >= ARRAYSIZE(system)) return 1;
        const auto powershell = std::filesystem::path(system) / L"WindowsPowerShell/v1.0/powershell.exe";
        const auto quoted = [](std::wstring_view value) { return L"\"" + std::wstring(value) + L"\""; };
        // Profile names and data travel in the request file, never on a command line.
        std::wstring command = quoted(powershell.native()) +
            L" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File " + quoted(script.native()) +
            L" -StateRoot " + quoted(state) + L" -Family " + quoted(package.Id().FamilyName());
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(powershell.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
            nullptr, location.c_str(), &startup, &process)) return 1;
        const handle worker{process.hProcess}, thread{process.hThread};
        if (WaitForSingleObject(worker.get(), 45000) != WAIT_OBJECT_0) return 1;
        DWORD status = 1;
        return GetExitCodeProcess(worker.get(), &status) && status == 0 ? 0 : 1;
    }
    catch (...) { return 1; }
}
