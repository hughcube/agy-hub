//go:build windows

package probe

import "golang.org/x/sys/windows/registry"

const winInetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func readWindowsSystemProxy(targetURL string) string {
	k, err := registry.OpenKey(registry.CURRENT_USER, winInetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()

	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || enabled != 1 {
		return ""
	}
	proxyServer, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return ""
	}
	proxyOverride, _, _ := k.GetStringValue("ProxyOverride")
	return parseWindowsRegistryProxy(targetURL, proxyServer, proxyOverride)
}
