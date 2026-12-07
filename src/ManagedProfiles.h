#pragma once
#include <chrono>
#include <exception>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Data.Xml.Dom.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Storage.h>

namespace swanbridge
{
    struct ManagedProfile
    {
        winrt::hstring name, id, state, configuration;
    };

    inline winrt::Windows::Data::Xml::Dom::XmlDocument ProfileRequest(winrt::hstring const& action)
    {
        winrt::Windows::Data::Xml::Dom::XmlDocument request;
        const auto root = request.CreateElement(L"ProfileRequest");
        root.SetAttribute(L"version", L"1"); root.SetAttribute(L"action", action);
        request.AppendChild(root);
        return request;
    }

    inline winrt::Windows::Foundation::IAsyncOperation<winrt::Windows::Data::Xml::Dom::XmlDocument>
    RunProfileManager(winrt::Windows::Data::Xml::Dom::XmlDocument request)
    {
        using namespace winrt;
        using namespace Windows::Data::Xml::Dom;
        using namespace Windows::Storage;
        using namespace std::chrono_literals;

        guid id;
        check_hresult(CoCreateGuid(reinterpret_cast<GUID*>(&id)));
        const auto token = to_hstring(id);
        const auto queue = co_await ApplicationData::Current().LocalFolder().CreateFolderAsync(L"ProfileManagement", CreationCollisionOption::OpenIfExists);
        const auto pending = token + L".request";
        const auto response = token + L".result";
        StorageFile file{nullptr};
        XmlDocument result{nullptr};
        std::exception_ptr failure;
        try
        {
            file = co_await queue.CreateFileAsync(token + L".writing", CreationCollisionOption::FailIfExists);
            co_await FileIO::WriteTextAsync(file, request.GetXml());
            co_await file.RenameAsync(pending, NameCollisionOption::FailIfExists);
            co_await Windows::ApplicationModel::FullTrustProcessLauncher::LaunchFullTrustProcessForCurrentAppAsync();
            const auto deadline = std::chrono::steady_clock::now() + 35s;
            while (std::chrono::steady_clock::now() < deadline)
            {
                if (const auto item = co_await queue.TryGetItemAsync(response))
                {
                    const auto text = co_await FileIO::ReadTextAsync(item.as<StorageFile>());
                    co_await item.DeleteAsync(StorageDeleteOption::PermanentDelete);
                    XmlLoadSettings load;
                    load.ProhibitDtd(true); load.ResolveExternals(false); load.MaxElementDepth(6);
                    result = XmlDocument(); result.LoadXml(text, load);
                    if (result.DocumentElement().TagName() != L"ProfileResult" || result.DocumentElement().GetAttribute(L"version") != L"1")
                        throw hresult_invalid_argument();
                    co_return result;
                }
                co_await resume_after(100ms);
            }
        }
        catch (...) { failure = std::current_exception(); }
        // Cancel an unclaimed request; a worker that already claimed it may have committed.
        try { if (file) co_await file.DeleteAsync(StorageDeleteOption::PermanentDelete); } catch (...) {}
        if (failure) std::rethrow_exception(failure);
        throw hresult_error(HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    }
}
